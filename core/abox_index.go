package core

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
)

// ABoxEntry represents one committed ground atom stored inside a per-tier ordered Merkle ABox tree.
// OrderKey determines exact lexicographical sort order inside the tier tree; for monotonic epoch
// predicates (`asserted_fact`, `retracted_key`), OrderKey uses fixed-width 8-byte big-endian Epoch
// so range non-membership collapses to a single right-adjacent leaf check.
type ABoxEntry struct {
	Tier      int    `json:"tier"`
	Predicate string `json:"predicate"`
	OrderKey  []byte `json:"orderKey"`
	Atom      string `json:"atom"`
	FactHDP   string `json:"factHdp,omitempty"`
}

// BuildABoxOrderKey constructs a canonical zero-delimited sort key for general ground atoms:
// `predicate_bytes || 0x00 || arg_0 || 0x00 || ...`
func BuildABoxOrderKey(predicate string, args ...string) []byte {
	pred := strings.TrimSpace(predicate)
	size := len(pred)
	for _, a := range args {
		size += 1 + len(a)
	}
	buf := make([]byte, 0, size)
	buf = append(buf, pred...)
	for _, a := range args {
		buf = append(buf, 0x00)
		buf = append(buf, a...)
	}
	return buf
}

// BuildRevisionOrderKey constructs the canonical fixed-width big-endian sort key for monotonic
// epoch-revisioned facts (`asserted_fact(Key, Val, Epoch)` / `retracted_key(Key, Epoch)`):
// `predicate_bytes || 0x00 || canonical_key_bytes || 0x00 || uint64_be(Epoch) || 0x00 || canonical_val_bytes`
func BuildRevisionOrderKey(predicate, key string, epoch uint64, val string) []byte {
	pred := strings.TrimSpace(predicate)
	k := strings.TrimSpace(key)
	v := strings.TrimSpace(val)
	buf := make([]byte, 0, len(pred)+1+len(k)+1+8+1+len(v))
	buf = append(buf, pred...)
	buf = append(buf, 0x00)
	buf = append(buf, k...)
	buf = append(buf, 0x00)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], epoch)
	buf = append(buf, ep[:]...)
	buf = append(buf, 0x00)
	buf = append(buf, v...)
	return buf
}

// BuildRevisionPrefix returns `predicate_bytes || 0x00 || canonical_key_bytes || 0x00`.
func BuildRevisionPrefix(predicate, key string) []byte {
	pred := strings.TrimSpace(predicate)
	k := strings.TrimSpace(key)
	buf := make([]byte, 0, len(pred)+1+len(k)+1)
	buf = append(buf, pred...)
	buf = append(buf, 0x00)
	buf = append(buf, k...)
	buf = append(buf, 0x00)
	return buf
}

// BuildRevisionSeekKey returns `predicate_bytes || 0x00 || canonical_key_bytes || 0x00 || uint64_be(epoch)`
// used as the lower-bound target when proving no entry exists at or above `epoch`.
func BuildRevisionSeekKey(predicate, key string, epoch uint64) []byte {
	prefix := BuildRevisionPrefix(predicate, key)
	buf := make([]byte, 0, len(prefix)+8)
	buf = append(buf, prefix...)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], epoch)
	buf = append(buf, ep[:]...)
	return buf
}

func zeroRoot32() []byte {
	return make([]byte, 32)
}

func decodeOpt32Hex(h string) []byte {
	raw, err := hex.DecodeString(strings.TrimSpace(h))
	if err != nil || len(raw) != 32 {
		return make([]byte, 32)
	}
	return raw
}

func computeABoxOrderedLeaf(tier, idx int, e ABoxEntry) []byte {
	return DSHA256(Concat(
		TagABoxLeafV1,
		U32LE(uint32(tier)),
		U32LE(uint32(idx)),
		Field(e.OrderKey),
		Field([]byte(e.Atom)),
		decodeOpt32Hex(e.FactHDP),
	))
}

func computeABoxPartLeaf(tier, idx int, e ABoxEntry) []byte {
	return DSHA256(Concat(
		TagABoxPartLeafV1,
		U32LE(uint32(tier)),
		U32LE(uint32(idx)),
		Field(e.OrderKey),
		Field([]byte(e.Atom)),
		decodeOpt32Hex(e.FactHDP),
	))
}

func computeABoxPredMapLeaf(tier, idx int, pred string, partRoot []byte, count int) []byte {
	return DSHA256(Concat(
		TagABoxPredMapV1,
		U32LE(uint32(tier)),
		U32LE(uint32(idx)),
		Field([]byte(pred)),
		padRoot32(partRoot),
		U32LE(uint32(count)),
	))
}

func computeABoxTierRootV1(tier int, orderedRoot []byte, orderedCount int, predMapRoot []byte, predMapCount int) []byte {
	return DSHA256(Concat(
		TagABoxTierV1,
		U32LE(uint32(tier)),
		padRoot32(orderedRoot),
		U32LE(uint32(orderedCount)),
		padRoot32(predMapRoot),
		U32LE(uint32(predMapCount)),
	))
}

func computeABoxTierRoot(tier int, orderedRoot []byte, orderedCount int, predMapRoot []byte, predMapCount int, entityMapRoot []byte, entityMapCount int) []byte {
	return DSHA256(Concat(
		TagABoxTierV2,
		U32LE(uint32(tier)),
		padRoot32(orderedRoot),
		U32LE(uint32(orderedCount)),
		padRoot32(predMapRoot),
		U32LE(uint32(predMapCount)),
		padRoot32(entityMapRoot),
		U32LE(uint32(entityMapCount)),
	))
}

// ComputeABoxEntityKeyHash computes the 32-byte domain-separated digest for `(predicate, arg0)`
// so adjacent non-membership openings in EntityMapRoot leak zero neighboring entity identifiers.
func ComputeABoxEntityKeyHash(predicate, arg0 string) []byte {
	return SHA256(Concat(
		TagABoxEntityKeyV1,
		Field([]byte(strings.TrimSpace(predicate))),
		Field([]byte(strings.TrimSpace(arg0))),
	))
}

func computeABoxEntityMapLeaf(tier, idx int, keyHash32, subRoot []byte, count int) []byte {
	return DSHA256(Concat(
		TagABoxEntityMapV1,
		U32LE(uint32(tier)),
		U32LE(uint32(idx)),
		padRoot32(keyHash32),
		padRoot32(subRoot),
		U32LE(uint32(count)),
	))
}

// ExtractABoxOrderKeyArg0 extracts `(predicate, arg0)` from a canonical `pred || 0x00 || arg0 [|| 0x00 ...]` OrderKey.
func ExtractABoxOrderKeyArg0(orderKey []byte) (string, string, bool) {
	sep0 := bytes.IndexByte(orderKey, 0x00)
	if sep0 <= 0 || sep0+1 >= len(orderKey) {
		return "", "", false
	}
	pred := string(orderKey[:sep0])
	rest := orderKey[sep0+1:]
	before, _, ok := bytes.Cut(rest, []byte{0x00})
	var arg0 string
	if !ok {
		arg0 = string(rest)
	} else {
		arg0 = string(before)
	}
	if arg0 == "" {
		return "", "", false
	}
	return pred, arg0, true
}

func computeABoxTopLeaf(idx, tier int, tierRoot []byte) []byte {
	return DSHA256(Concat(
		TagABoxTopV1,
		U32LE(uint32(idx)),
		U32LE(uint32(tier)),
		padRoot32(tierRoot),
	))
}

func padRoot32(b []byte) []byte {
	if len(b) == 32 {
		return b
	}
	out := make([]byte, 32)
	copy(out, b)
	return out
}

// ABoxLeafOpening is one Merkle-proven leaf inside a per-tier ordered ABox tree.
type ABoxLeafOpening struct {
	Index   int          `json:"index"`
	Entry   ABoxEntry    `json:"entry"`
	LeafHex string       `json:"leafHex"`
	Proof   *MerkleProof `json:"proof"`
}

// ABoxTierCommitment commits the three per-tier Merkle roots (ordered ABox, predicate map, and hashed entity map) into TierRoot.
type ABoxTierCommitment struct {
	Tier             int    `json:"tier"`
	OrderedRootHex   string `json:"orderedRootHex"`
	OrderedCount     int    `json:"orderedCount"`
	PredMapRootHex   string `json:"predMapRootHex"`
	PredMapCount     int    `json:"predMapCount"`
	EntityMapRootHex string `json:"entityMapRootHex,omitempty"`
	EntityMapCount   int    `json:"entityMapCount,omitempty"`
	TierRootHex      string `json:"tierRootHex"`
}

// ABoxEntityMapEntry commits the sorted Merkle subtree of all facts sharing (Predicate, BoundArg0) at Tier.
type ABoxEntityMapEntry struct {
	Index         int          `json:"index"`
	EntityKeyHash string       `json:"entityKeyHash"`
	EntitySubRoot string       `json:"entitySubRoot"`
	EntityCount   int          `json:"entityCount"`
	LeafHex       string       `json:"leafHex"`
	Proof         *MerkleProof `json:"proof"`
}

// ABoxPrefixSliceProof proves 100% completeness of all ground atoms matching (Predicate, BoundArg0, SubPrefixArgs...)
// at Tier in O(k + log M) size with zero cross-entity plaintext or neighbor-ID leakage.
type ABoxPrefixSliceProof struct {
	Tier          int                    `json:"tier"`
	Predicate     string                 `json:"predicate"`
	BoundArg0     string                 `json:"boundArg0"`
	SubPrefixArgs []string               `json:"subPrefixArgs,omitempty"`
	TierProof     ABoxTierInclusionProof `json:"tierProof"`
	EntityAbsent  bool                   `json:"entityAbsent,omitempty"`
	LeftEntity    *ABoxEntityMapEntry    `json:"leftEntity,omitempty"`
	RightEntity   *ABoxEntityMapEntry    `json:"rightEntity,omitempty"`
	EntityOpening *ABoxEntityMapEntry    `json:"entityOpening,omitempty"`
	StartIdx      int                    `json:"startIdx"`
	EndIdx        int                    `json:"endIdx"`
	LeftBoundary  *ABoxLeafOpening       `json:"leftBoundary,omitempty"`
	Entries       []ABoxLeafOpening      `json:"entries,omitempty"`
	RightBoundary *ABoxLeafOpening       `json:"rightBoundary,omitempty"`
}

// ABoxTierInclusionProof proves a per-tier commitment belongs to the shard's top-level ABoxRoot
// without exposing any leaves or neighbors from higher clearance tiers.
type ABoxTierInclusionProof struct {
	Index      int                `json:"index"`
	TierCount  int                `json:"tierCount"`
	Commitment ABoxTierCommitment `json:"commitment"`
	Proof      *MerkleProof       `json:"proof"`
}

// ABoxMembershipProof proves an ABoxEntry is committed in a specific tier's ordered ABox tree.
type ABoxMembershipProof struct {
	TierCommitment ABoxTierCommitment `json:"tierCommitment"`
	Opening        ABoxLeafOpening    `json:"opening"`
}

// ABoxNonMembershipProof proves TargetOrderKey is absent from a specific tier's ordered ABox tree
// via exact adjacent-leaf proofs (or empty-tree / boundary proofs).
type ABoxNonMembershipProof struct {
	TierCommitment ABoxTierCommitment `json:"tierCommitment"`
	TargetOrderKey []byte             `json:"targetOrderKey"`
	Left           *ABoxLeafOpening   `json:"left,omitempty"`
	Right          *ABoxLeafOpening   `json:"right,omitempty"`
}

// ABoxNoNewerEpochProof proves no entry exists in a tier with `(Predicate, Key)` and `Epoch >= MinForbiddenEpoch`
// (collapsing `!has_newer_revision(Key, E)` to checking a single right-adjacent leaf or boundary).
type ABoxNoNewerEpochProof struct {
	TierCommitment    ABoxTierCommitment `json:"tierCommitment"`
	Predicate         string             `json:"predicate"`
	Key               string             `json:"key"`
	Epoch             uint64             `json:"epoch"`
	StrictGT          bool               `json:"strictGt"`
	MinForbiddenEpoch uint64             `json:"minForbiddenEpoch"`
	Left              *ABoxLeafOpening   `json:"left,omitempty"`
	Right             *ABoxLeafOpening   `json:"right,omitempty"`
}

// PredMapLeafOpening proves one `(predicate -> partitionRoot, count)` entry in a tier's PredicateMapRoot.
type PredMapLeafOpening struct {
	Index            int          `json:"index"`
	Predicate        string       `json:"predicate"`
	PartitionRootHex string       `json:"partitionRootHex"`
	Count            int          `json:"count"`
	Proof            *MerkleProof `json:"proof"`
}

// PredicatePartitionProof proves either:
//  1. Absent=true: `Predicate` has zero committed atoms in this tier (proven via adjacent leaves in PredMapRoot), OR
//  2. Absent=false: `Entries` is the COMPLETE set of all `Count` committed atoms of `Predicate` in this tier,
//     reconstructing `PartitionRoot` identically so zero `revoked`/`forbid` atoms can be omitted.
type PredicatePartitionProof struct {
	TierCommitment ABoxTierCommitment  `json:"tierCommitment"`
	Predicate      string              `json:"predicate"`
	Absent         bool                `json:"absent"`
	PredOpening    *PredMapLeafOpening `json:"predOpening,omitempty"`
	LeftPred       *PredMapLeafOpening `json:"leftPred,omitempty"`
	RightPred      *PredMapLeafOpening `json:"rightPred,omitempty"`
	Entries        []ABoxEntry         `json:"entries,omitempty"`
}

type predPartitionData struct {
	predicate string
	entries   []ABoxEntry
	partRoot  []byte
}

type entitySliceData struct {
	keyHash       []byte
	keyHashHex    string
	predicate     string
	arg0          string
	entries       []ABoxEntry
	subTreeLeaves [][]byte
	subTree       *MerkleTree
	subRoot       []byte
}

// TierABoxIndex is an immutable per-tier ordered Merkle ABox index + per-predicate partition map + hashed entity-slice map.
type TierABoxIndex struct {
	Tier            int
	Entries         []ABoxEntry
	OrderedLeaves   [][]byte
	OrderedRoot     []byte
	orderedTree     *MerkleTree
	PredPartitions  []predPartitionData
	PredMapLeaves   [][]byte
	PredMapRoot     []byte
	predMapTree     *MerkleTree
	EntitySlices    []entitySliceData
	EntityMapLeaves [][]byte
	EntityMapRoot   []byte
	entityMapTree   *MerkleTree
	TierRoot        []byte
}

// BuildTierABoxIndex builds a canonical per-tier ordered Merkle ABox index and predicate-partition tree.
func BuildTierABoxIndex(tier int, entries []ABoxEntry) (*TierABoxIndex, error) {
	if tier < 0 {
		return nil, fmt.Errorf("abox: negative tier %d", tier)
	}
	dedup := make(map[string]ABoxEntry, len(entries))
	for _, raw := range entries {
		e := raw
		e.Tier = tier
		e.Predicate = strings.TrimSpace(e.Predicate)
		e.Atom = strings.TrimSpace(e.Atom)
		if len(e.OrderKey) == 0 {
			e.OrderKey = BuildABoxOrderKey(e.Predicate, e.Atom)
		} else {
			e.OrderKey = slices.Clone(e.OrderKey)
		}
		dedup[string(e.OrderKey)] = e
	}
	sorted := make([]ABoxEntry, 0, len(dedup))
	for _, e := range dedup {
		sorted = append(sorted, e)
	}
	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i].OrderKey, sorted[j].OrderKey) < 0
	})

	orderedLeaves := make([][]byte, len(sorted))
	orderedRoot := zeroRoot32()
	var orderedTree *MerkleTree
	if len(sorted) > 0 {
		for i, e := range sorted {
			orderedLeaves[i] = computeABoxOrderedLeaf(tier, i, e)
		}
		tr, err := BuildTree(orderedLeaves)
		if err != nil {
			return nil, fmt.Errorf("abox: build ordered tree tier=%d: %w", tier, err)
		}
		orderedTree = tr
		orderedRoot = tr.Root
	}

	byPred := make(map[string][]ABoxEntry)
	for _, e := range sorted {
		if e.Predicate != "" {
			byPred[e.Predicate] = append(byPred[e.Predicate], e)
		}
	}
	predNames := make([]string, 0, len(byPred))
	for p := range byPred {
		predNames = append(predNames, p)
	}
	sort.Strings(predNames)

	partitions := make([]predPartitionData, 0, len(predNames))
	predMapLeaves := make([][]byte, 0, len(predNames))
	predMapRoot := zeroRoot32()
	for i, p := range predNames {
		pEntries := byPred[p]
		pLeaves := make([][]byte, len(pEntries))
		for j, pe := range pEntries {
			pLeaves[j] = computeABoxPartLeaf(tier, j, pe)
		}
		pTree, err := BuildTree(pLeaves)
		if err != nil {
			return nil, fmt.Errorf("abox: build predicate partition %q tier=%d: %w", p, tier, err)
		}
		partitions = append(partitions, predPartitionData{
			predicate: p,
			entries:   pEntries,
			partRoot:  pTree.Root,
		})
		predMapLeaves = append(predMapLeaves, computeABoxPredMapLeaf(tier, i, p, pTree.Root, len(pEntries)))
	}
	var predMapTree *MerkleTree
	if len(predMapLeaves) > 0 {
		pmTree, err := BuildTree(predMapLeaves)
		if err != nil {
			return nil, fmt.Errorf("abox: build predicate map tier=%d: %w", tier, err)
		}
		predMapTree = pmTree
		predMapRoot = pmTree.Root
	}

	entitySlices, entityMapLeaves, entityMapRoot, entityMapTree, err := buildTierEntityMap(tier, sorted)
	if err != nil {
		return nil, err
	}

	tierRoot := computeABoxTierRoot(tier, orderedRoot, len(sorted), predMapRoot, len(partitions), entityMapRoot, len(entitySlices))
	return &TierABoxIndex{
		Tier:            tier,
		Entries:         sorted,
		OrderedLeaves:   orderedLeaves,
		OrderedRoot:     orderedRoot,
		orderedTree:     orderedTree,
		PredPartitions:  partitions,
		PredMapLeaves:   predMapLeaves,
		PredMapRoot:     predMapRoot,
		predMapTree:     predMapTree,
		EntitySlices:    entitySlices,
		EntityMapLeaves: entityMapLeaves,
		EntityMapRoot:   entityMapRoot,
		entityMapTree:   entityMapTree,
		TierRoot:        tierRoot,
	}, nil
}

func buildTierEntityMap(tier int, sorted []ABoxEntry) ([]entitySliceData, [][]byte, []byte, *MerkleTree, error) {
	type entityBucket struct {
		pred    string
		arg0    string
		keyHash []byte
		entries []ABoxEntry
	}
	buckets := make(map[string]*entityBucket)
	for _, e := range sorted {
		pred, arg0, ok := ExtractABoxOrderKeyArg0(e.OrderKey)
		if !ok {
			continue
		}
		kh := ComputeABoxEntityKeyHash(pred, arg0)
		khHex := ToHex(kh)
		b, exists := buckets[khHex]
		if !exists {
			b = &entityBucket{pred: pred, arg0: arg0, keyHash: kh}
			buckets[khHex] = b
		}
		b.entries = append(b.entries, e)
	}
	slicesList := make([]entitySliceData, 0, len(buckets))
	for khHex, b := range buckets {
		slicesList = append(slicesList, entitySliceData{
			keyHash:    b.keyHash,
			keyHashHex: khHex,
			predicate:  b.pred,
			arg0:       b.arg0,
			entries:    b.entries,
		})
	}
	sort.Slice(slicesList, func(i, j int) bool {
		return bytes.Compare(slicesList[i].keyHash, slicesList[j].keyHash) < 0
	})
	entityMapLeaves := make([][]byte, 0, len(slicesList))
	entityMapRoot := zeroRoot32()
	for i := range slicesList {
		sd := &slicesList[i]
		sd.subTreeLeaves = make([][]byte, len(sd.entries))
		for j, se := range sd.entries {
			sd.subTreeLeaves[j] = computeABoxOrderedLeaf(tier, j, se)
		}
		sTree, err := BuildTree(sd.subTreeLeaves)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("abox: build entity slice (%s) tier=%d: %w", sd.predicate, tier, err)
		}
		sd.subTree = sTree
		sd.subRoot = sTree.Root
		entityMapLeaves = append(entityMapLeaves, computeABoxEntityMapLeaf(tier, i, sd.keyHash, sd.subRoot, len(sd.entries)))
	}
	var entityMapTree *MerkleTree
	if len(entityMapLeaves) > 0 {
		emTree, err := BuildTree(entityMapLeaves)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("abox: build entity map tier=%d: %w", tier, err)
		}
		entityMapTree = emTree
		entityMapRoot = emTree.Root
	}
	return slicesList, entityMapLeaves, entityMapRoot, entityMapTree, nil
}

// Commitment returns the public commitment header for this tier.
func (t *TierABoxIndex) Commitment() ABoxTierCommitment {
	return ABoxTierCommitment{
		Tier:             t.Tier,
		OrderedRootHex:   ToHex(t.OrderedRoot),
		OrderedCount:     len(t.Entries),
		PredMapRootHex:   ToHex(t.PredMapRoot),
		PredMapCount:     len(t.PredPartitions),
		EntityMapRootHex: ToHex(t.EntityMapRoot),
		EntityMapCount:   len(t.EntitySlices),
		TierRootHex:      ToHex(t.TierRoot),
	}
}

func (t *TierABoxIndex) openOrderedLeaf(idx int) (*ABoxLeafOpening, error) {
	if idx < 0 || idx >= len(t.Entries) {
		return nil, fmt.Errorf("abox: ordered index %d out of range [0,%d)", idx, len(t.Entries))
	}
	var mp *MerkleProof
	var err error
	if t.orderedTree != nil {
		mp, err = t.orderedTree.Proof(idx)
	} else {
		mp, err = ComputeMerkleProof(t.OrderedLeaves, idx)
	}
	if err != nil {
		return nil, err
	}
	return &ABoxLeafOpening{
		Index:   idx,
		Entry:   t.Entries[idx],
		LeafHex: ToHex(t.OrderedLeaves[idx]),
		Proof:   mp,
	}, nil
}

func (t *TierABoxIndex) openPredMapLeaf(idx int) (*PredMapLeafOpening, error) {
	if idx < 0 || idx >= len(t.PredPartitions) {
		return nil, fmt.Errorf("abox: predmap index %d out of range [0,%d)", idx, len(t.PredPartitions))
	}
	var mp *MerkleProof
	var err error
	if t.predMapTree != nil {
		mp, err = t.predMapTree.Proof(idx)
	} else {
		mp, err = ComputeMerkleProof(t.PredMapLeaves, idx)
	}
	if err != nil {
		return nil, err
	}
	part := t.PredPartitions[idx]
	return &PredMapLeafOpening{
		Index:            idx,
		Predicate:        part.predicate,
		PartitionRootHex: ToHex(part.partRoot),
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
	topTree   *MerkleTree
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
	var topTree *MerkleTree
	if len(topLeaves) > 0 {
		tr, err := BuildTree(topLeaves)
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
	var topTree *MerkleTree
	if len(topLeaves) > 0 {
		tr, err := BuildTree(topLeaves)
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
		return ToHex(zeroRoot32())
	}
	return ToHex(s.TopRoot)
}

// ProveTierInclusion proves a single tier's commitment belongs to TopRoot without exposing other tiers.
func (s *ShardABoxIndex) ProveTierInclusion(tier int) (*ABoxTierInclusionProof, error) {
	idx := sort.SearchInts(s.TierOrder, tier)
	if idx >= len(s.TierOrder) || s.TierOrder[idx] != tier {
		return nil, fmt.Errorf("abox: tier %d not present in shard index", tier)
	}
	var mp *MerkleProof
	var err error
	if s.topTree != nil {
		mp, err = s.topTree.Proof(idx)
	} else {
		mp, err = ComputeMerkleProof(s.TopLeaves, idx)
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
		if !strings.EqualFold(ToHex(recomputed), strings.TrimSpace(tc.TierRootHex)) {
			recomputed = computeABoxTierRoot(tc.Tier, ordRoot, tc.OrderedCount, pmRoot, tc.PredMapCount, emRoot, 0)
		}
	} else {
		emRoot, err = hex.DecodeString(strings.TrimSpace(tc.EntityMapRootHex))
		if err != nil || len(emRoot) != 32 {
			return nil, nil, nil, errors.New("abox: invalid entityMapRootHex")
		}
		recomputed = computeABoxTierRoot(tc.Tier, ordRoot, tc.OrderedCount, pmRoot, tc.PredMapCount, emRoot, tc.EntityMapCount)
	}
	recompHex := ToHex(recomputed)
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
	if len(op.Proof.Siblings) != HeightForLeafCount(count) {
		return fmt.Errorf("abox: invalid Merkle proof height %d for count %d", len(op.Proof.Siblings), count)
	}
	leaf := computeABoxOrderedLeaf(tier, op.Index, op.Entry)
	if op.LeafHex != "" && !strings.EqualFold(op.LeafHex, ToHex(leaf)) {
		return errors.New("abox: ordered leaf hash mismatch")
	}
	if !VerifyProof(leaf, op.Proof, ordRoot) {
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
	if len(op.Proof.Siblings) != HeightForLeafCount(predCount) {
		return errors.New("abox: invalid predicate map Merkle proof height")
	}
	leaf := computeABoxPredMapLeaf(tier, op.Index, op.Predicate, partRoot, op.Count)
	if !VerifyProof(leaf, op.Proof, pmRoot) {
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
	if len(proof.Proof.Siblings) != HeightForLeafCount(proof.TierCount) {
		return errors.New("abox: invalid top-tree Merkle proof height")
	}
	tierRoot, _ := hex.DecodeString(proof.Commitment.TierRootHex)
	leaf := computeABoxTopLeaf(proof.Index, proof.Commitment.Tier, tierRoot)
	if !VerifyProof(leaf, proof.Proof, topRoot) {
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

// VerifyABoxNonMembershipProof verifies offline that TargetOrderKey does NOT exist in expectedTierRootHex.
func VerifyABoxNonMembershipProof(proof *ABoxNonMembershipProof, expectedTierRootHex string) error {
	if proof == nil || len(proof.TargetOrderKey) == 0 {
		return errors.New("abox: invalid non-membership proof")
	}
	ordRoot, _, _, err := verifyTierCommitmentHeader(proof.TierCommitment, expectedTierRootHex)
	if err != nil {
		return err
	}
	if err := verifyAdjacentOrderedBounds(proof.TierCommitment, ordRoot, proof.Left, proof.Right); err != nil {
		return err
	}
	if proof.Left != nil && bytes.Compare(proof.Left.Entry.OrderKey, proof.TargetOrderKey) >= 0 {
		return errors.New("abox: left neighbor orderKey is not strictly less than target")
	}
	if proof.Right != nil && bytes.Compare(proof.TargetOrderKey, proof.Right.Entry.OrderKey) >= 0 {
		return errors.New("abox: right neighbor orderKey is not strictly greater than target")
	}
	return nil
}

// VerifyNoNewerEpochProof verifies offline that NO entry exists in expectedTierRootHex with
// `(Predicate, Key)` and `Epoch > Epoch` (strictGT) or `Epoch >= Epoch` (!strictGT).
func VerifyNoNewerEpochProof(proof *ABoxNoNewerEpochProof, expectedTierRootHex string) error {
	if proof == nil || strings.TrimSpace(proof.Predicate) == "" || strings.TrimSpace(proof.Key) == "" {
		return errors.New("abox: invalid no-newer-epoch proof")
	}
	ordRoot, _, _, err := verifyTierCommitmentHeader(proof.TierCommitment, expectedTierRootHex)
	if err != nil {
		return err
	}
	if proof.StrictGT && proof.Epoch == math.MaxUint64 {
		return nil
	}
	wantMin := proof.Epoch
	if proof.StrictGT {
		wantMin = proof.Epoch + 1
	}
	if proof.MinForbiddenEpoch != wantMin {
		return fmt.Errorf("abox: minForbiddenEpoch %d != expected %d", proof.MinForbiddenEpoch, wantMin)
	}
	if err := verifyAdjacentOrderedBounds(proof.TierCommitment, ordRoot, proof.Left, proof.Right); err != nil {
		return err
	}
	seekKey := BuildRevisionSeekKey(proof.Predicate, proof.Key, wantMin)
	prefix := BuildRevisionPrefix(proof.Predicate, proof.Key)

	if proof.Left != nil && bytes.Compare(proof.Left.Entry.OrderKey, seekKey) >= 0 {
		return errors.New("abox: left neighbor is at or above minForbiddenEpoch")
	}
	if proof.Right != nil {
		if bytes.Compare(proof.Right.Entry.OrderKey, seekKey) < 0 {
			return errors.New("abox: right neighbor is below minForbiddenEpoch")
		}
		if bytes.HasPrefix(proof.Right.Entry.OrderKey, prefix) {
			return errors.New("abox: right-adjacent entry IS a newer revision for the same (predicate, key)")
		}
	}
	return nil
}

// VerifyPredicatePartitionProof verifies offline that a PredicatePartitionProof delivers either
// cryptographic absence OR the complete, exact set of all committed atoms for `Predicate` in expectedTierRootHex.
func VerifyPredicatePartitionProof(proof *PredicatePartitionProof, expectedTierRootHex string) error {
	if proof == nil || strings.TrimSpace(proof.Predicate) == "" {
		return errors.New("abox: invalid predicate partition proof")
	}
	_, pmRoot, _, err := verifyTierCommitmentHeader(proof.TierCommitment, expectedTierRootHex)
	if err != nil {
		return err
	}
	pred := strings.TrimSpace(proof.Predicate)
	tc := proof.TierCommitment
	if proof.Absent {
		if len(proof.Entries) != 0 || proof.PredOpening != nil {
			return errors.New("abox: absent predicate proof must carry zero entries")
		}
		if tc.PredMapCount == 0 {
			if !bytes.Equal(pmRoot, zeroRoot32()) || proof.LeftPred != nil || proof.RightPred != nil {
				return errors.New("abox: empty predicate map mismatch")
			}
			return nil
		}
		if proof.LeftPred == nil && proof.RightPred == nil {
			return errors.New("abox: non-empty predicate map requires neighbor opening")
		}
		if proof.LeftPred != nil {
			if err := verifyPredMapLeafOpening(proof.LeftPred, tc.Tier, tc.PredMapCount, pmRoot); err != nil {
				return err
			}
			if proof.LeftPred.Predicate >= pred {
				return errors.New("abox: left predicate is not strictly less than target")
			}
		}
		if proof.RightPred != nil {
			if err := verifyPredMapLeafOpening(proof.RightPred, tc.Tier, tc.PredMapCount, pmRoot); err != nil {
				return err
			}
			if proof.RightPred.Predicate <= pred {
				return errors.New("abox: right predicate is not strictly greater than target")
			}
		}
		switch {
		case proof.LeftPred == nil:
			if proof.RightPred.Index != 0 {
				return errors.New("abox: absent left-boundary predicate proof requires right.Index == 0")
			}
		case proof.RightPred == nil:
			if proof.LeftPred.Index != tc.PredMapCount-1 {
				return errors.New("abox: absent right-boundary predicate proof requires left.Index == PredMapCount-1")
			}
		default:
			if proof.LeftPred.Index+1 != proof.RightPred.Index {
				return errors.New("abox: non-adjacent predicate map indices")
			}
		}
		return nil
	}

	if proof.PredOpening == nil || proof.PredOpening.Predicate != pred {
		return errors.New("abox: missing or mismatched predicate map opening")
	}
	if err := verifyPredMapLeafOpening(proof.PredOpening, tc.Tier, tc.PredMapCount, pmRoot); err != nil {
		return err
	}
	if len(proof.Entries) != proof.PredOpening.Count {
		return fmt.Errorf("abox: predicate partition omitted atoms (got %d, committed %d)", len(proof.Entries), proof.PredOpening.Count)
	}
	leaves := make([][]byte, len(proof.Entries))
	for i, e := range proof.Entries {
		if e.Tier != tc.Tier || strings.TrimSpace(e.Predicate) != pred {
			return fmt.Errorf("abox: partition entry %d tier/predicate mismatch", i)
		}
		if i > 0 && bytes.Compare(proof.Entries[i-1].OrderKey, e.OrderKey) >= 0 {
			return errors.New("abox: partition entries must be strictly sorted by OrderKey")
		}
		leaves[i] = computeABoxPartLeaf(tc.Tier, i, e)
	}
	tree, err := BuildTree(leaves)
	if err != nil {
		return err
	}
	if !strings.EqualFold(ToHex(tree.Root), proof.PredOpening.PartitionRootHex) {
		return errors.New("abox: predicate partition root mismatch (forged or altered atoms)")
	}
	return nil
}
