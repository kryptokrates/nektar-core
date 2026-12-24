package abox

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

func (t *TierABoxIndex) Commitment() ABoxTierCommitment {
	return ABoxTierCommitment{
		Tier:             t.Tier,
		OrderedRootHex:   core.ToHex(t.OrderedRoot),
		OrderedCount:     len(t.Entries),
		PredMapRootHex:   core.ToHex(t.PredMapRoot),
		PredMapCount:     len(t.PredPartitions),
		EntityMapRootHex: core.ToHex(t.EntityMapRoot),
		EntityMapCount:   len(t.EntitySlices),
		TierRootHex:      core.ToHex(t.TierRoot),
	}
}

func (t *TierABoxIndex) openOrderedLeaf(idx int) (*ABoxLeafOpening, error) {
	if idx < 0 || idx >= len(t.Entries) {
		return nil, fmt.Errorf("abox: ordered index %d out of range [0,%d)", idx, len(t.Entries))
	}
	var mp *merkle.MerkleProof
	var err error
	if t.orderedTree != nil {
		mp, err = t.orderedTree.Proof(idx)
	} else {
		mp, err = merkle.ComputeMerkleProof(t.OrderedLeaves, idx)
	}
	if err != nil {
		return nil, err
	}
	return &ABoxLeafOpening{
		Index:   idx,
		Entry:   t.Entries[idx],
		LeafHex: core.ToHex(t.OrderedLeaves[idx]),
		Proof:   mp,
	}, nil
}

func (t *TierABoxIndex) openPredMapLeaf(idx int) (*PredMapLeafOpening, error) {
	if idx < 0 || idx >= len(t.PredPartitions) {
		return nil, fmt.Errorf("abox: predmap index %d out of range [0,%d)", idx, len(t.PredPartitions))
	}
	var mp *merkle.MerkleProof
	var err error
	if t.predMapTree != nil {
		mp, err = t.predMapTree.Proof(idx)
	} else {
		mp, err = merkle.ComputeMerkleProof(t.PredMapLeaves, idx)
	}
	if err != nil {
		return nil, err
	}
	part := t.PredPartitions[idx]
	return &PredMapLeafOpening{
		Index:            idx,
		Predicate:        part.predicate,
		PartitionRootHex: core.ToHex(part.partRoot),
		Count:            len(part.entries),
		Proof:            mp,
	}, nil
}

// ProveMembership returns a Merkle membership proof for orderKey in this tier.
func (t *TierABoxIndex) ProveMembership(orderKey []byte) (*ABoxMembershipProof, error) {
	idx := sort.Search(len(t.Entries), func(i int) bool {
		return bytes.Compare(t.Entries[i].OrderKey, orderKey) >= 0
	})
	if idx >= len(t.Entries) || !bytes.Equal(t.Entries[idx].OrderKey, orderKey) {
		return nil, errors.New("abox: key not found in tier")
	}
	op, err := t.openOrderedLeaf(idx)
	if err != nil {
		return nil, err
	}
	return &ABoxMembershipProof{
		TierCommitment: t.Commitment(),
		Opening:        *op,
	}, nil
}

// ProveNonMembership returns an adjacent-leaf (or boundary/empty) cryptographic non-membership proof.
func (t *TierABoxIndex) ProveNonMembership(targetOrderKey []byte) (*ABoxNonMembershipProof, error) {
	if len(targetOrderKey) == 0 {
		return nil, errors.New("abox: empty targetOrderKey")
	}
	idx := sort.Search(len(t.Entries), func(i int) bool {
		return bytes.Compare(t.Entries[i].OrderKey, targetOrderKey) >= 0
	})
	if idx < len(t.Entries) && bytes.Equal(t.Entries[idx].OrderKey, targetOrderKey) {
		return nil, errors.New("abox: cannot prove non-membership of present key")
	}
	proof := &ABoxNonMembershipProof{
		TierCommitment: t.Commitment(),
		TargetOrderKey: slices.Clone(targetOrderKey),
	}
	var err error
	if idx > 0 {
		if proof.Left, err = t.openOrderedLeaf(idx - 1); err != nil {
			return nil, err
		}
	}
	if idx < len(t.Entries) {
		if proof.Right, err = t.openOrderedLeaf(idx); err != nil {
			return nil, err
		}
	}
	return proof, nil
}

// ProveNoNewerEpoch proves via a single right-adjacent leaf (or rightmost boundary / empty tier) that
// NO entry exists in this tier with `(predicate, key)` and epoch > `epoch` (strictGT=true, e.g. asserted_fact)
// or epoch >= `epoch` (strictGT=false, e.g. retracted_key).
func (t *TierABoxIndex) ProveNoNewerEpoch(predicate, key string, epoch uint64, strictGT bool) (*ABoxNoNewerEpochProof, error) {
	pred := strings.TrimSpace(predicate)
	k := strings.TrimSpace(key)
	if pred == "" || k == "" {
		return nil, errors.New("abox: predicate and key are required")
	}
	minForbidden := epoch
	if strictGT {
		if epoch == math.MaxUint64 {
			return &ABoxNoNewerEpochProof{
				TierCommitment:    t.Commitment(),
				Predicate:         pred,
				Key:               k,
				Epoch:             epoch,
				StrictGT:          true,
				MinForbiddenEpoch: math.MaxUint64,
			}, nil
		}
		minForbidden = epoch + 1
	}
	seekKey := BuildRevisionSeekKey(pred, k, minForbidden)
	prefix := BuildRevisionPrefix(pred, k)

	idx := sort.Search(len(t.Entries), func(i int) bool {
		return bytes.Compare(t.Entries[i].OrderKey, seekKey) >= 0
	})
	if idx < len(t.Entries) && bytes.HasPrefix(t.Entries[idx].OrderKey, prefix) {
		return nil, fmt.Errorf("abox: newer revision exists for (%s, %s) at/above epoch %d", pred, k, minForbidden)
	}
	proof := &ABoxNoNewerEpochProof{
		TierCommitment:    t.Commitment(),
		Predicate:         pred,
		Key:               k,
		Epoch:             epoch,
		StrictGT:          strictGT,
		MinForbiddenEpoch: minForbidden,
	}
	var err error
	if idx > 0 {
		if proof.Left, err = t.openOrderedLeaf(idx - 1); err != nil {
			return nil, err
		}
	}
	if idx < len(t.Entries) {
		if proof.Right, err = t.openOrderedLeaf(idx); err != nil {
			return nil, err
		}
	}
	return proof, nil
}

// ProvePredicatePartition produces a complete predicate-partition proof (all Count entries or cryptographic absence).
func (t *TierABoxIndex) ProvePredicatePartition(predicate string) (*PredicatePartitionProof, error) {
	pred := strings.TrimSpace(predicate)
	if pred == "" {
		return nil, errors.New("abox: empty predicate")
	}
	idx := sort.Search(len(t.PredPartitions), func(i int) bool {
		return t.PredPartitions[i].predicate >= pred
	})
	if idx < len(t.PredPartitions) && t.PredPartitions[idx].predicate == pred {
		op, err := t.openPredMapLeaf(idx)
		if err != nil {
			return nil, err
		}
		entriesCopy := make([]ABoxEntry, len(t.PredPartitions[idx].entries))
		copy(entriesCopy, t.PredPartitions[idx].entries)
		return &PredicatePartitionProof{
			TierCommitment: t.Commitment(),
			Predicate:      pred,
			Absent:         false,
			PredOpening:    op,
			Entries:        entriesCopy,
		}, nil
	}
	proof := &PredicatePartitionProof{
		TierCommitment: t.Commitment(),
		Predicate:      pred,
		Absent:         true,
	}
	var err error
	if idx > 0 {
		if proof.LeftPred, err = t.openPredMapLeaf(idx - 1); err != nil {
			return nil, err
		}
	}
	if idx < len(t.PredPartitions) {
		if proof.RightPred, err = t.openPredMapLeaf(idx); err != nil {
			return nil, err
		}
	}
	return proof, nil
}

// ShardABoxIndex aggregates independent per-tier ABox indices into one top-level ABoxRoot.
type ShardABoxIndex struct {
	Tiers     map[int]*TierABoxIndex
	TierOrder []int
	TopLeaves [][]byte
	TopRoot   []byte
	topTree   *merkle.MerkleTree
}

// BuildShardABoxIndex builds per-tier ordered ABox indices and aggregates them into top-level ABoxRoot.
func BuildShardABoxIndex(entriesByTier map[int][]ABoxEntry) (*ShardABoxIndex, error) {
	tierNums := make([]int, 0, len(entriesByTier))
	for tier := range entriesByTier {
		tierNums = append(tierNums, tier)
	}
	sort.Ints(tierNums)

	tiers := make(map[int]*TierABoxIndex, len(tierNums))
	topLeaves := make([][]byte, 0, len(tierNums))
	for i, tier := range tierNums {
		tIdx, err := BuildTierABoxIndex(tier, entriesByTier[tier])
		if err != nil {
			return nil, err
		}
		tiers[tier] = tIdx
		topLeaves = append(topLeaves, computeABoxTopLeaf(i, tier, tIdx.TierRoot))
	}
	topRoot := zeroRoot32()
	var topTree *merkle.MerkleTree
	if len(topLeaves) > 0 {
		tr, err := merkle.BuildTree(topLeaves)
		if err != nil {
			return nil, fmt.Errorf("abox: build shard top tree: %w", err)
		}
		topTree = tr
		topRoot = tr.Root
	}
	return &ShardABoxIndex{
		Tiers:     tiers,
		TierOrder: tierNums,
		TopLeaves: topLeaves,
		TopRoot:   topRoot,
		topTree:   topTree,
	}, nil
}

// OverlayTierABoxIndex returns a new ShardABoxIndex that rebuilds ONLY `tier` with `entries`
// while reusing all other immutable per-tier indices from `base` without re-sorting or re-hashing them.
func OverlayTierABoxIndex(base *ShardABoxIndex, tier int, entries []ABoxEntry) (*ShardABoxIndex, error) {
	tIdx, err := BuildTierABoxIndex(tier, entries)
	if err != nil {
		return nil, err
	}
	var baseCount int
	if base != nil {
		baseCount = len(base.Tiers)
	}
	tiers := make(map[int]*TierABoxIndex, baseCount+1)
	if base != nil {
		for t, existing := range base.Tiers {
			if t != tier {
				tiers[t] = existing
			}
		}
	}
	tiers[tier] = tIdx

	tierNums := make([]int, 0, len(tiers))
	for t := range tiers {
		tierNums = append(tierNums, t)
	}
	sort.Ints(tierNums)

	topLeaves := make([][]byte, 0, len(tierNums))
	for i, t := range tierNums {
		topLeaves = append(topLeaves, computeABoxTopLeaf(i, t, tiers[t].TierRoot))
	}
	topRoot := zeroRoot32()
	var topTree *merkle.MerkleTree
	if len(topLeaves) > 0 {
		tr, err := merkle.BuildTree(topLeaves)
		if err != nil {
			return nil, fmt.Errorf("abox: build overlay top tree: %w", err)
		}
		topTree = tr
		topRoot = tr.Root
	}
	return &ShardABoxIndex{
		Tiers:     tiers,
		TierOrder: tierNums,
		TopLeaves: topLeaves,
		TopRoot:   topRoot,
		topTree:   topTree,
	}, nil
}

// TopRootHex returns the 64-char hex top-level ABoxRoot.
func (s *ShardABoxIndex) TopRootHex() string {
	if s == nil {
		return core.ToHex(zeroRoot32())
	}
	return core.ToHex(s.TopRoot)
}

// ProveTierInclusion proves a single tier's commitment belongs to TopRoot without exposing other tiers.
func (s *ShardABoxIndex) ProveTierInclusion(tier int) (*ABoxTierInclusionProof, error) {
	idx := sort.SearchInts(s.TierOrder, tier)
	if idx >= len(s.TierOrder) || s.TierOrder[idx] != tier {
		return nil, fmt.Errorf("abox: tier %d not present in shard index", tier)
	}
	var mp *merkle.MerkleProof
	var err error
	if s.topTree != nil {
		mp, err = s.topTree.Proof(idx)
	} else {
		mp, err = merkle.ComputeMerkleProof(s.TopLeaves, idx)
	}
	if err != nil {
		return nil, err
	}
	return &ABoxTierInclusionProof{
		Index:      idx,
		TierCount:  len(s.TierOrder),
		Commitment: s.Tiers[tier].Commitment(),
		Proof:      mp,
	}, nil
}

func verifyTierCommitmentHeader(tc ABoxTierCommitment, expectedTierRootHex string) ([]byte, []byte, []byte, error) {
	ordRoot, err := hex.DecodeString(strings.TrimSpace(tc.OrderedRootHex))
	if err != nil || len(ordRoot) != 32 {
		return nil, nil, nil, errors.New("abox: invalid orderedRootHex")
	}
	pmRoot, err := hex.DecodeString(strings.TrimSpace(tc.PredMapRootHex))
	if err != nil || len(pmRoot) != 32 {
		return nil, nil, nil, errors.New("abox: invalid predMapRootHex")
	}
	if tc.Tier < 0 || tc.OrderedCount < 0 || tc.PredMapCount < 0 || tc.EntityMapCount < 0 {
		return nil, nil, nil, errors.New("abox: negative tier commitment count")
	}
	var emRoot []byte
	var recomputed []byte
	if strings.TrimSpace(tc.EntityMapRootHex) == "" && tc.EntityMapCount == 0 {
		// Backward compatibility for v1 tier commitments without EntityMapRootHex.
		emRoot = zeroRoot32()
		recomputed = computeABoxTierRootV1(tc.Tier, ordRoot, tc.OrderedCount, pmRoot, tc.PredMapCount)
		if !strings.EqualFold(core.ToHex(recomputed), strings.TrimSpace(tc.TierRootHex)) {
			recomputed = computeABoxTierRoot(tc.Tier, ordRoot, tc.OrderedCount, pmRoot, tc.PredMapCount, emRoot, 0)
		}
	} else {
		emRoot, err = hex.DecodeString(strings.TrimSpace(tc.EntityMapRootHex))
		if err != nil || len(emRoot) != 32 {
			return nil, nil, nil, errors.New("abox: invalid entityMapRootHex")
		}
		recomputed = computeABoxTierRoot(tc.Tier, ordRoot, tc.OrderedCount, pmRoot, tc.PredMapCount, emRoot, tc.EntityMapCount)
	}
	recompHex := core.ToHex(recomputed)
	if !strings.EqualFold(recompHex, strings.TrimSpace(tc.TierRootHex)) {
		return nil, nil, nil, errors.New("abox: tier commitment root mismatch")
	}
	if strings.TrimSpace(expectedTierRootHex) != "" && !strings.EqualFold(recompHex, strings.TrimSpace(expectedTierRootHex)) {
		return nil, nil, nil, fmt.Errorf("abox: tier root %s != expected %s", recompHex, expectedTierRootHex)
	}
	return ordRoot, pmRoot, emRoot, nil
}

func verifyOrderedLeafOpening(op *ABoxLeafOpening, tier, count int, ordRoot []byte) error {
	if op == nil || op.Proof == nil {
		return errors.New("abox: missing ordered leaf opening")
	}
	if op.Index < 0 || op.Index >= count {
		return fmt.Errorf("abox: leaf index %d out of range [0,%d)", op.Index, count)
	}
	if op.Entry.Tier != tier {
		return fmt.Errorf("abox: leaf tier %d != commitment tier %d", op.Entry.Tier, tier)
	}
	if len(op.Proof.Siblings) != merkle.HeightForLeafCount(count) {
		return fmt.Errorf("abox: invalid Merkle proof height %d for count %d", len(op.Proof.Siblings), count)
	}
	leaf := computeABoxOrderedLeaf(tier, op.Index, op.Entry)
	if op.LeafHex != "" && !strings.EqualFold(op.LeafHex, core.ToHex(leaf)) {
		return errors.New("abox: ordered leaf hash mismatch")
	}
	if !merkle.VerifyProof(leaf, op.Proof, ordRoot) {
		return errors.New("abox: ordered Merkle inclusion proof failed")
	}
	return nil
}

func verifyPredMapLeafOpening(op *PredMapLeafOpening, tier, predCount int, pmRoot []byte) error {
	if op == nil || op.Proof == nil {
		return errors.New("abox: missing predicate map opening")
	}
	if op.Index < 0 || op.Index >= predCount || op.Count <= 0 {
		return fmt.Errorf("abox: predicate map index %d / count %d invalid", op.Index, op.Count)
	}
	partRoot, err := hex.DecodeString(strings.TrimSpace(op.PartitionRootHex))
	if err != nil || len(partRoot) != 32 {
		return errors.New("abox: invalid partitionRootHex")
	}
	if len(op.Proof.Siblings) != merkle.HeightForLeafCount(predCount) {
		return errors.New("abox: invalid predicate map Merkle proof height")
	}
	leaf := computeABoxPredMapLeaf(tier, op.Index, op.Predicate, partRoot, op.Count)
	if !merkle.VerifyProof(leaf, op.Proof, pmRoot) {
		return errors.New("abox: predicate map Merkle inclusion proof failed")
	}
	return nil
}

// VerifyABoxTierInclusion verifies that a per-tier commitment is committed under expectedTopRootHex.
func VerifyABoxTierInclusion(proof *ABoxTierInclusionProof, expectedTopRootHex string) error {
	if proof == nil || proof.Proof == nil {
		return errors.New("abox: nil tier inclusion proof")
	}
	topRoot, err := hex.DecodeString(strings.TrimSpace(expectedTopRootHex))
	if err != nil || len(topRoot) != 32 {
		return errors.New("abox: invalid expected top ABoxRoot")
	}
	if proof.TierCount <= 0 || proof.Index < 0 || proof.Index >= proof.TierCount {
		return errors.New("abox: invalid tier inclusion bounds")
	}
	if _, _, _, err := verifyTierCommitmentHeader(proof.Commitment, ""); err != nil {
		return err
	}
	if len(proof.Proof.Siblings) != merkle.HeightForLeafCount(proof.TierCount) {
		return errors.New("abox: invalid top-tree Merkle proof height")
	}
	tierRoot, _ := hex.DecodeString(proof.Commitment.TierRootHex)
	leaf := computeABoxTopLeaf(proof.Index, proof.Commitment.Tier, tierRoot)
	if !merkle.VerifyProof(leaf, proof.Proof, topRoot) {
		return errors.New("abox: top-tree tier inclusion proof failed")
	}
	return nil
}

// VerifyABoxMembershipProof verifies offline that an ABoxEntry is in expectedTierRootHex.
func VerifyABoxMembershipProof(proof *ABoxMembershipProof, expectedTierRootHex string) error {
	if proof == nil {
		return errors.New("abox: nil membership proof")
	}
	ordRoot, _, _, err := verifyTierCommitmentHeader(proof.TierCommitment, expectedTierRootHex)
	if err != nil {
		return err
	}
	return verifyOrderedLeafOpening(&proof.Opening, proof.TierCommitment.Tier, proof.TierCommitment.OrderedCount, ordRoot)
}

func verifyAdjacentOrderedBounds(tc ABoxTierCommitment, ordRoot []byte, left, right *ABoxLeafOpening) error {
	count := tc.OrderedCount
	if count == 0 {
		if !bytes.Equal(ordRoot, zeroRoot32()) {
			return errors.New("abox: empty tier must have zero orderedRoot")
		}
		if left != nil || right != nil {
			return errors.New("abox: empty tier must not carry neighbor openings")
		}
		return nil
	}
	if left == nil && right == nil {
		return errors.New("abox: non-empty tier requires left or right boundary opening")
	}
	if left != nil {
		if err := verifyOrderedLeafOpening(left, tc.Tier, count, ordRoot); err != nil {
			return fmt.Errorf("abox: invalid left neighbor: %w", err)
		}
	}
	if right != nil {
		if err := verifyOrderedLeafOpening(right, tc.Tier, count, ordRoot); err != nil {
			return fmt.Errorf("abox: invalid right neighbor: %w", err)
		}
	}
	switch {
	case left == nil && right != nil:
		if right.Index != 0 {
			return fmt.Errorf("abox: left-boundary proof must have right.Index == 0, got %d", right.Index)
		}
	case left != nil && right == nil:
		if left.Index != count-1 {
			return fmt.Errorf("abox: right-boundary proof must have left.Index == %d, got %d", count-1, left.Index)
		}
	default:
		if left.Index+1 != right.Index {
			return fmt.Errorf("abox: non-adjacent neighbor indices (%d, %d)", left.Index, right.Index)
		}
	}
	return nil
}
