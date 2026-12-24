package abox

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

func (t *TierABoxIndex) openEntityMapLeaf(idx int) (*ABoxEntityMapEntry, error) {
	if idx < 0 || idx >= len(t.EntitySlices) {
		return nil, fmt.Errorf("abox: entity map index %d out of range [0,%d)", idx, len(t.EntitySlices))
	}
	var mp *merkle.MerkleProof
	var err error
	if t.entityMapTree != nil {
		mp, err = t.entityMapTree.Proof(idx)
	} else {
		mp, err = merkle.ComputeMerkleProof(t.EntityMapLeaves, idx)
	}
	if err != nil {
		return nil, err
	}
	es := &t.EntitySlices[idx]
	return &ABoxEntityMapEntry{
		Index:         idx,
		EntityKeyHash: es.keyHashHex,
		EntitySubRoot: core.ToHex(es.subRoot),
		EntityCount:   len(es.entries),
		LeafHex:       core.ToHex(t.EntityMapLeaves[idx]),
		Proof:         mp,
	}, nil
}

func openEntitySubTreeLeaf(_ int, es *entitySliceData, idx int) (*ABoxLeafOpening, error) {
	if idx < 0 || idx >= len(es.entries) {
		return nil, fmt.Errorf("abox: entity slice leaf index %d out of range [0,%d)", idx, len(es.entries))
	}
	var mp *merkle.MerkleProof
	var err error
	if es.subTree != nil {
		mp, err = es.subTree.Proof(idx)
	} else {
		mp, err = merkle.ComputeMerkleProof(es.subTreeLeaves, idx)
	}
	if err != nil {
		return nil, err
	}
	return &ABoxLeafOpening{
		Index:   idx,
		Entry:   es.entries[idx],
		LeafHex: core.ToHex(es.subTreeLeaves[idx]),
		Proof:   mp,
	}, nil
}

// BuildABoxSubPrefix constructs the canonical trailing-zero-delimited OrderKey prefix
// `predicate || 0x00 || boundArg0 || 0x00 [|| subArg_i || 0x00 ...]` for multi-arg sub-prefix matching.
func BuildABoxSubPrefix(predicate, boundArg0 string, subPrefixArgs ...string) []byte {
	all := make([]string, 0, 1+len(subPrefixArgs))
	all = append(all, strings.TrimSpace(boundArg0))
	for _, s := range subPrefixArgs {
		all = append(all, strings.TrimSpace(s))
	}
	base := BuildABoxOrderKey(predicate, all...)
	return append(base, 0x00)
}

// ProvePrefixSlice proves 100% completeness of all facts matching `(predicate, boundArg0, subPrefixArgs...)`
// in this tier in O(k + log M) size with zero cross-entity plaintext or neighbor-ID leakage.
//nolint:gocognit,nestif,funlen // unchanged code moved from core/ during package split
func (t *TierABoxIndex) ProvePrefixSlice(
	tierInc ABoxTierInclusionProof,
	predicate, boundArg0 string,
	subPrefixArgs ...string,
) (*ABoxPrefixSliceProof, error) {
	pred := strings.TrimSpace(predicate)
	arg0 := strings.TrimSpace(boundArg0)
	if pred == "" || arg0 == "" {
		return nil, errors.New("abox: predicate and boundArg0 are required for prefix-slice proof")
	}
	cleanSub := make([]string, 0, len(subPrefixArgs))
	for _, s := range subPrefixArgs {
		cleanSub = append(cleanSub, strings.TrimSpace(s))
	}
	wantHash := ComputeABoxEntityKeyHash(pred, arg0)
	idx := sort.Search(len(t.EntitySlices), func(i int) bool {
		return bytes.Compare(t.EntitySlices[i].keyHash, wantHash) >= 0
	})

	proof := &ABoxPrefixSliceProof{
		Tier:          t.Tier,
		Predicate:     pred,
		BoundArg0:     arg0,
		SubPrefixArgs: slices.Clone(cleanSub),
		TierProof:     tierInc,
	}

	// Case A: (predicate, boundArg0) has 0 entries in this tier.
	if idx >= len(t.EntitySlices) || !bytes.Equal(t.EntitySlices[idx].keyHash, wantHash) {
		proof.EntityAbsent = true
		proof.StartIdx = 0
		proof.EndIdx = -1
		var err error
		if idx > 0 {
			if proof.LeftEntity, err = t.openEntityMapLeaf(idx - 1); err != nil {
				return nil, err
			}
		}
		if idx < len(t.EntitySlices) {
			if proof.RightEntity, err = t.openEntityMapLeaf(idx); err != nil {
				return nil, err
			}
		}
		return proof, nil
	}

	// Case B: Entity exists in EntityMap; open its bucket and slice [StartIdx..EndIdx] inside EntitySubRoot.
	es := &t.EntitySlices[idx]
	entOpen, err := t.openEntityMapLeaf(idx)
	if err != nil {
		return nil, err
	}
	proof.EntityOpening = entOpen

	if len(cleanSub) == 0 {
		proof.StartIdx = 0
		proof.EndIdx = len(es.entries) - 1
		proof.Entries = make([]ABoxLeafOpening, len(es.entries))
		for j := range es.entries {
			op, oErr := openEntitySubTreeLeaf(t.Tier, es, j)
			if oErr != nil {
				return nil, oErr
			}
			proof.Entries[j] = *op
		}
		return proof, nil
	}

	subPrefix := BuildABoxSubPrefix(pred, arg0, cleanSub...)
	start := sort.Search(len(es.entries), func(i int) bool {
		return bytes.Compare(es.entries[i].OrderKey, subPrefix) >= 0
	})
	end := start - 1
	for i := start; i < len(es.entries); i++ {
		if !bytes.HasPrefix(es.entries[i].OrderKey, subPrefix) {
			break
		}
		end = i
	}
	proof.StartIdx = start
	proof.EndIdx = end
	if start > 0 {
		if proof.LeftBoundary, err = openEntitySubTreeLeaf(t.Tier, es, start-1); err != nil {
			return nil, err
		}
	}
	for j := start; j <= end; j++ {
		op, oErr := openEntitySubTreeLeaf(t.Tier, es, j)
		if oErr != nil {
			return nil, oErr
		}
		proof.Entries = append(proof.Entries, *op)
	}
	rightIdx := end + 1
	if start > end {
		rightIdx = start
	}
	if rightIdx < len(es.entries) {
		if proof.RightBoundary, err = openEntitySubTreeLeaf(t.Tier, es, rightIdx); err != nil {
			return nil, err
		}
	}
	return proof, nil
}

// ProveAllTiersPrefixSlice emits zero-leakage ABoxPrefixSliceProofs across every tier in ShardABoxIndex.
func (s *ShardABoxIndex) ProveAllTiersPrefixSlice(predicate, boundArg0 string, subPrefixArgs ...string) ([]ABoxPrefixSliceProof, error) {
	if s == nil {
		return nil, nil
	}
	out := make([]ABoxPrefixSliceProof, 0, len(s.TierOrder))
	for _, tier := range s.TierOrder {
		tInc, err := s.ProveTierInclusion(tier)
		if err != nil {
			return nil, err
		}
		sp, err := s.Tiers[tier].ProvePrefixSlice(*tInc, predicate, boundArg0, subPrefixArgs...)
		if err != nil {
			return nil, err
		}
		out = append(out, *sp)
	}
	return out, nil
}

func verifyEntityMapLeafOpening(op *ABoxEntityMapEntry, tier, entityMapCount int, emRoot []byte) ([]byte, []byte, error) {
	if op == nil || op.Proof == nil {
		return nil, nil, errors.New("abox: missing entity map opening")
	}
	if op.Index < 0 || op.Index >= entityMapCount || op.EntityCount <= 0 {
		return nil, nil, fmt.Errorf("abox: entity map index %d / count %d invalid", op.Index, op.EntityCount)
	}
	kh, err := hex.DecodeString(strings.TrimSpace(op.EntityKeyHash))
	if err != nil || len(kh) != 32 {
		return nil, nil, errors.New("abox: invalid entityKeyHash")
	}
	subRoot, err := hex.DecodeString(strings.TrimSpace(op.EntitySubRoot))
	if err != nil || len(subRoot) != 32 {
		return nil, nil, errors.New("abox: invalid entitySubRoot")
	}
	if len(op.Proof.Siblings) != merkle.HeightForLeafCount(entityMapCount) {
		return nil, nil, errors.New("abox: invalid entity map Merkle proof height")
	}
	leaf := computeABoxEntityMapLeaf(tier, op.Index, kh, subRoot, op.EntityCount)
	if op.LeafHex != "" && !strings.EqualFold(op.LeafHex, core.ToHex(leaf)) {
		return nil, nil, errors.New("abox: entity map leaf hash mismatch")
	}
	if !merkle.VerifyProof(leaf, op.Proof, emRoot) {
		return nil, nil, errors.New("abox: entity map Merkle inclusion proof failed")
	}
	return kh, subRoot, nil
}

func verifyAbsentEntitySlice(proof *ABoxPrefixSliceProof, tc ABoxTierCommitment, emRoot, wantKeyHash []byte) error {
	if len(proof.Entries) != 0 || proof.EntityOpening != nil || proof.LeftBoundary != nil || proof.RightBoundary != nil {
		return errors.New("abox: absent entity slice proof must carry zero entries and boundaries")
	}
	if tc.EntityMapCount == 0 {
		if !bytes.Equal(emRoot, zeroRoot32()) || proof.LeftEntity != nil || proof.RightEntity != nil {
			return errors.New("abox: empty entity map mismatch")
		}
		return nil
	}
	if proof.LeftEntity == nil && proof.RightEntity == nil {
		return errors.New("abox: non-empty entity map requires neighbor opening")
	}
	if proof.LeftEntity != nil {
		lkh, _, err := verifyEntityMapLeafOpening(proof.LeftEntity, tc.Tier, tc.EntityMapCount, emRoot)
		if err != nil {
			return err
		}
		if bytes.Compare(lkh, wantKeyHash) >= 0 {
			return errors.New("abox: left entity keyHash is not strictly less than target")
		}
	}
	if proof.RightEntity != nil {
		rkh, _, err := verifyEntityMapLeafOpening(proof.RightEntity, tc.Tier, tc.EntityMapCount, emRoot)
		if err != nil {
			return err
		}
		if bytes.Compare(wantKeyHash, rkh) >= 0 {
			return errors.New("abox: right entity keyHash is not strictly greater than target")
		}
	}
	switch {
	case proof.LeftEntity == nil:
		if proof.RightEntity.Index != 0 {
			return errors.New("abox: absent left-boundary entity proof requires right.Index == 0")
		}
	case proof.RightEntity == nil:
		if proof.LeftEntity.Index != tc.EntityMapCount-1 {
			return errors.New("abox: absent right-boundary entity proof requires left.Index == EntityMapCount-1")
		}
	default:
		if proof.LeftEntity.Index+1 != proof.RightEntity.Index {
			return errors.New("abox: non-adjacent entity map neighbor indices")
		}
	}
	return nil
}

func verifyEntityExactPrefix(entry ABoxEntry, wantPred, wantArg0 string) error {
	pred, arg0, ok := ExtractABoxOrderKeyArg0(entry.OrderKey)
	if !ok || pred != wantPred || arg0 != wantArg0 || strings.TrimSpace(entry.Predicate) != wantPred {
		return fmt.Errorf("abox: entry (%q) does not belong to (%s, %s)", entry.Atom, wantPred, wantArg0)
	}
	return nil
}

//nolint:gocognit,nestif,revive // unchanged code moved from core/ during package split
func verifySubPrefixBoundaries(
	proof *ABoxPrefixSliceProof,
	tier, entCount int,
	subRoot, subPrefix []byte,
	wantPred, wantArg0 string,
) error {
	if proof.StartIdx < 0 || proof.StartIdx > entCount {
		return fmt.Errorf("abox: startIdx %d out of [0,%d]", proof.StartIdx, entCount)
	}
	expectedLen := 0
	if proof.EndIdx >= proof.StartIdx {
		if proof.EndIdx >= entCount {
			return fmt.Errorf("abox: endIdx %d >= entityCount %d", proof.EndIdx, entCount)
		}
		expectedLen = proof.EndIdx - proof.StartIdx + 1
	} else if proof.EndIdx != proof.StartIdx-1 {
		return fmt.Errorf("abox: empty sub-prefix slice requires endIdx == startIdx-1 (%d vs %d)", proof.EndIdx, proof.StartIdx)
	}
	if len(proof.Entries) != expectedLen {
		return fmt.Errorf("abox: sub-prefix slice count mismatch (got %d, expected %d)", len(proof.Entries), expectedLen)
	}
	if proof.StartIdx == 0 {
		if proof.LeftBoundary != nil {
			return errors.New("abox: startIdx==0 must not carry leftBoundary")
		}
	} else {
		if proof.LeftBoundary == nil || proof.LeftBoundary.Index != proof.StartIdx-1 {
			return errors.New("abox: missing or non-adjacent leftBoundary in entity subtree")
		}
		if err := verifyOrderedLeafOpening(proof.LeftBoundary, tier, entCount, subRoot); err != nil {
			return fmt.Errorf("abox: invalid sub-prefix leftBoundary: %w", err)
		}
		if err := verifyEntityExactPrefix(proof.LeftBoundary.Entry, wantPred, wantArg0); err != nil {
			return err
		}
		if bytes.Compare(proof.LeftBoundary.Entry.OrderKey, subPrefix) >= 0 || bytes.HasPrefix(proof.LeftBoundary.Entry.OrderKey, subPrefix) {
			return errors.New("abox: leftBoundary orderKey does not strictly precede sub-prefix")
		}
	}
	for j := range proof.Entries {
		op := &proof.Entries[j]
		if op.Index != proof.StartIdx+j {
			return fmt.Errorf("abox: non-contiguous entry index at %d (got %d, want %d)", j, op.Index, proof.StartIdx+j)
		}
		if err := verifyOrderedLeafOpening(op, tier, entCount, subRoot); err != nil {
			return fmt.Errorf("abox: invalid sub-prefix entry %d: %w", j, err)
		}
		if err := verifyEntityExactPrefix(op.Entry, wantPred, wantArg0); err != nil {
			return err
		}
		if !bytes.HasPrefix(op.Entry.OrderKey, subPrefix) {
			return fmt.Errorf("abox: entry %d does not match sub-prefix", j)
		}
		if j > 0 && bytes.Compare(proof.Entries[j-1].Entry.OrderKey, op.Entry.OrderKey) >= 0 {
			return errors.New("abox: sub-prefix entries not strictly sorted")
		}
	}
	wantRightIdx := proof.EndIdx + 1
	if expectedLen == 0 {
		wantRightIdx = proof.StartIdx
	}
	if wantRightIdx == entCount {
		if proof.RightBoundary != nil {
			return errors.New("abox: right-end slice must not carry rightBoundary")
		}
	} else {
		if proof.RightBoundary == nil || proof.RightBoundary.Index != wantRightIdx {
			return errors.New("abox: missing or non-adjacent rightBoundary in entity subtree")
		}
		if err := verifyOrderedLeafOpening(proof.RightBoundary, tier, entCount, subRoot); err != nil {
			return fmt.Errorf("abox: invalid sub-prefix rightBoundary: %w", err)
		}
		if err := verifyEntityExactPrefix(proof.RightBoundary.Entry, wantPred, wantArg0); err != nil {
			return err
		}
		if bytes.Compare(proof.RightBoundary.Entry.OrderKey, subPrefix) <= 0 || bytes.HasPrefix(proof.RightBoundary.Entry.OrderKey, subPrefix) {
			return errors.New("abox: rightBoundary orderKey does not strictly follow sub-prefix")
		}
	}
	return nil
}

// VerifyABoxPrefixSliceProof verifies offline that an ABoxPrefixSliceProof is 100% complete and untampered
// under `expectedTopABoxRootHex` (and optional `expectedTierRootHex`).
//nolint:gocognit,nestif // unchanged code moved from core/ during package split
func VerifyABoxPrefixSliceProof(proof *ABoxPrefixSliceProof, expectedTopABoxRootHex string) error {
	if proof == nil {
		return errors.New("abox: nil prefix-slice proof")
	}
	pred := strings.TrimSpace(proof.Predicate)
	arg0 := strings.TrimSpace(proof.BoundArg0)
	if pred == "" || arg0 == "" {
		return errors.New("abox: prefix-slice proof missing predicate or boundArg0")
	}
	if strings.TrimSpace(expectedTopABoxRootHex) != "" {
		if err := VerifyABoxTierInclusion(&proof.TierProof, expectedTopABoxRootHex); err != nil {
			return err
		}
	}
	tc := proof.TierProof.Commitment
	if tc.Tier != proof.Tier {
		return fmt.Errorf("abox: prefix-slice tier %d != commitment tier %d", proof.Tier, tc.Tier)
	}
	if strings.TrimSpace(tc.EntityMapRootHex) == "" && tc.EntityMapCount > 0 {
		return errors.New("abox: tier commitment missing entityMapRootHex")
	}
	_, _, emRoot, err := verifyTierCommitmentHeader(tc, "")
	if err != nil {
		return err
	}
	wantKeyHash := ComputeABoxEntityKeyHash(pred, arg0)
	if proof.EntityAbsent {
		return verifyAbsentEntitySlice(proof, tc, emRoot, wantKeyHash)
	}

	if proof.EntityOpening == nil {
		return errors.New("abox: present prefix-slice proof missing entityOpening")
	}
	kh, subRoot, err := verifyEntityMapLeafOpening(proof.EntityOpening, tc.Tier, tc.EntityMapCount, emRoot)
	if err != nil {
		return err
	}
	if !bytes.Equal(kh, wantKeyHash) {
		return errors.New("abox: entityOpening keyHash does not match (predicate, boundArg0)")
	}
	entCount := proof.EntityOpening.EntityCount

	if len(proof.SubPrefixArgs) == 0 {
		if proof.LeftBoundary != nil || proof.RightBoundary != nil {
			return errors.New("abox: full-entity prefix slice must not carry sub-boundaries")
		}
		if proof.StartIdx != 0 || proof.EndIdx != entCount-1 || len(proof.Entries) != entCount {
			return fmt.Errorf("abox: omitted or extra entity entries (got %d, committed %d)", len(proof.Entries), entCount)
		}
		for j := range proof.Entries {
			op := &proof.Entries[j]
			if op.Index != j {
				return fmt.Errorf("abox: entity entry index %d != %d", op.Index, j)
			}
			if err := verifyOrderedLeafOpening(op, tc.Tier, entCount, subRoot); err != nil {
				return fmt.Errorf("abox: invalid entity entry %d: %w", j, err)
			}
			if err := verifyEntityExactPrefix(op.Entry, pred, arg0); err != nil {
				return err
			}
			if j > 0 && bytes.Compare(proof.Entries[j-1].Entry.OrderKey, op.Entry.OrderKey) >= 0 {
				return errors.New("abox: entity entries must be strictly sorted by OrderKey")
			}
		}
		return nil
	}

	subPrefix := BuildABoxSubPrefix(pred, arg0, proof.SubPrefixArgs...)
	return verifySubPrefixBoundaries(proof, tc.Tier, entCount, subRoot, subPrefix, pred, arg0)
}
