package abox

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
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
	return core.DSHA256(core.Concat(
		core.TagABoxLeafV1,
		core.U32LE(uint32(max(tier, 0))), // #nosec G115 -- non-negative tier bounded 0..100
		core.U32LE(uint32(max(idx, 0))),  // #nosec G115 -- non-negative slice index
		core.Field(e.OrderKey),
		core.Field([]byte(e.Atom)),
		decodeOpt32Hex(e.FactHDP),
	))
}

func computeABoxPartLeaf(tier, idx int, e ABoxEntry) []byte {
	return core.DSHA256(core.Concat(
		core.TagABoxPartLeafV1,
		core.U32LE(uint32(max(tier, 0))), // #nosec G115 -- non-negative tier bounded 0..100
		core.U32LE(uint32(max(idx, 0))),  // #nosec G115 -- non-negative slice index
		core.Field(e.OrderKey),
		core.Field([]byte(e.Atom)),
		decodeOpt32Hex(e.FactHDP),
	))
}

func computeABoxPredMapLeaf(tier, idx int, pred string, partRoot []byte, count int) []byte {
	return core.DSHA256(core.Concat(
		core.TagABoxPredMapV1,
		core.U32LE(uint32(max(tier, 0))),  // #nosec G115 -- non-negative tier bounded 0..100
		core.U32LE(uint32(max(idx, 0))),   // #nosec G115 -- non-negative slice index
		core.Field([]byte(pred)),
		padRoot32(partRoot),
		core.U32LE(uint32(max(count, 0))), // #nosec G115 -- non-negative count
	))
}

func computeABoxTierRootV1(tier int, orderedRoot []byte, orderedCount int, predMapRoot []byte, predMapCount int) []byte {
	return core.DSHA256(core.Concat(
		core.TagABoxTierV1,
		core.U32LE(uint32(max(tier, 0))),         // #nosec G115 -- non-negative tier bounded 0..100
		padRoot32(orderedRoot),
		core.U32LE(uint32(max(orderedCount, 0))), // #nosec G115 -- non-negative count
		padRoot32(predMapRoot),
		core.U32LE(uint32(max(predMapCount, 0))), // #nosec G115 -- non-negative count
	))
}

//nolint:revive // argument-limit: matches fixed TagABoxTierV2 wire preimage fields
func computeABoxTierRoot(tier int, orderedRoot []byte, orderedCount int, predMapRoot []byte, predMapCount int, entityMapRoot []byte, entityMapCount int) []byte {
	return core.DSHA256(core.Concat(
		core.TagABoxTierV2,
		core.U32LE(uint32(max(tier, 0))),           // #nosec G115 -- non-negative tier bounded 0..100
		padRoot32(orderedRoot),
		core.U32LE(uint32(max(orderedCount, 0))),   // #nosec G115 -- non-negative count
		padRoot32(predMapRoot),
		core.U32LE(uint32(max(predMapCount, 0))),   // #nosec G115 -- non-negative count
		padRoot32(entityMapRoot),
		core.U32LE(uint32(max(entityMapCount, 0))), // #nosec G115 -- non-negative count
	))
}

// ComputeABoxEntityKeyHash computes the 32-byte domain-separated digest for `(predicate, arg0)`
// so adjacent non-membership openings in EntityMapRoot leak zero neighboring entity identifiers.
func ComputeABoxEntityKeyHash(predicate, arg0 string) []byte {
	return core.SHA256(core.Concat(
		core.TagABoxEntityKeyV1,
		core.Field([]byte(strings.TrimSpace(predicate))),
		core.Field([]byte(strings.TrimSpace(arg0))),
	))
}

func computeABoxEntityMapLeaf(tier, idx int, keyHash32, subRoot []byte, count int) []byte {
	return core.DSHA256(core.Concat(
		core.TagABoxEntityMapV1,
		core.U32LE(uint32(max(tier, 0))),  // #nosec G115 -- non-negative tier bounded 0..100
		core.U32LE(uint32(max(idx, 0))),   // #nosec G115 -- non-negative slice index
		padRoot32(keyHash32),
		padRoot32(subRoot),
		core.U32LE(uint32(max(count, 0))), // #nosec G115 -- non-negative count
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
	return core.DSHA256(core.Concat(
		core.TagABoxTopV1,
		core.U32LE(uint32(max(idx, 0))),  // #nosec G115 -- non-negative slice index
		core.U32LE(uint32(max(tier, 0))), // #nosec G115 -- non-negative tier bounded 0..100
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
	Index   int                 `json:"index"`
	Entry   ABoxEntry           `json:"entry"`
	LeafHex string              `json:"leafHex"`
	Proof   *merkle.MerkleProof `json:"proof"`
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
	Index         int                 `json:"index"`
	EntityKeyHash string              `json:"entityKeyHash"`
	EntitySubRoot string              `json:"entitySubRoot"`
	EntityCount   int                 `json:"entityCount"`
	LeafHex       string              `json:"leafHex"`
	Proof         *merkle.MerkleProof `json:"proof"`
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
	Index      int                 `json:"index"`
	TierCount  int                 `json:"tierCount"`
	Commitment ABoxTierCommitment  `json:"commitment"`
	Proof      *merkle.MerkleProof `json:"proof"`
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
	Index            int                 `json:"index"`
	Predicate        string              `json:"predicate"`
	PartitionRootHex string              `json:"partitionRootHex"`
	Count            int                 `json:"count"`
	Proof            *merkle.MerkleProof `json:"proof"`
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
	subTree       *merkle.MerkleTree
	subRoot       []byte
}

// TierABoxIndex is an immutable per-tier ordered Merkle ABox index + per-predicate partition map + hashed entity-slice map.
type TierABoxIndex struct {
	Tier            int
	Entries         []ABoxEntry
	OrderedLeaves   [][]byte
	OrderedRoot     []byte
	orderedTree     *merkle.MerkleTree
	PredPartitions  []predPartitionData
	PredMapLeaves   [][]byte
	PredMapRoot     []byte
	predMapTree     *merkle.MerkleTree
	EntitySlices    []entitySliceData
	EntityMapLeaves [][]byte
	EntityMapRoot   []byte
	entityMapTree   *merkle.MerkleTree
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
	var orderedTree *merkle.MerkleTree
	if len(sorted) > 0 {
		for i, e := range sorted {
			orderedLeaves[i] = computeABoxOrderedLeaf(tier, i, e)
		}
		tr, err := merkle.BuildTree(orderedLeaves)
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
		pTree, err := merkle.BuildTree(pLeaves)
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
	var predMapTree *merkle.MerkleTree
	if len(predMapLeaves) > 0 {
		pmTree, err := merkle.BuildTree(predMapLeaves)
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

//nolint:revive // function-result-limit: internal builder returning entity map tuple
func buildTierEntityMap(tier int, sorted []ABoxEntry) ([]entitySliceData, [][]byte, []byte, *merkle.MerkleTree, error) {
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
		khHex := core.ToHex(kh)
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
		sTree, err := merkle.BuildTree(sd.subTreeLeaves)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("abox: build entity slice (%s) tier=%d: %w", sd.predicate, tier, err)
		}
		sd.subTree = sTree
		sd.subRoot = sTree.Root
		entityMapLeaves = append(entityMapLeaves, computeABoxEntityMapLeaf(tier, i, sd.keyHash, sd.subRoot, len(sd.entries)))
	}
	var entityMapTree *merkle.MerkleTree
	if len(entityMapLeaves) > 0 {
		emTree, err := merkle.BuildTree(entityMapLeaves)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("abox: build entity map tier=%d: %w", tier, err)
		}
		entityMapTree = emTree
		entityMapRoot = emTree.Root
	}
	return slicesList, entityMapLeaves, entityMapRoot, entityMapTree, nil
}

// Commitment returns the public commitment header for this tier.
