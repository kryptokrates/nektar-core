package merkle

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// ProofShardLevel splits batch Merkle trees at level 6 (64-leaf proof shards) per US 12,730,827 B2,
	// letting verifiers check arbitrary subsets with <=6-step leaf subpaths + ONE deduplicated upper multiproof.
	ProofShardLevel = 6
)

// ShardedLeafProof proves one disclosed leaf up to its level-6 (64-leaf) shard root.
type ShardedLeafProof struct {
	Index    int      `json:"index"`
	Leaf     string   `json:"leaf"`
	ShardIdx int      `json:"shardIdx"`
	SubPath  []string `json:"subPath"` // <= 6 sibling hashes up to shard root
}

// SubsetDisclosureProof is a deduplicated proof-sharded multiproof (US 12,730,827 B2)
// proving an arbitrary subset of leaves against an anchored double-SHA-256 batch root R_n.
type SubsetDisclosureProof struct {
	Version       int                `json:"version"`
	BatchSize     int                `json:"batchSize"`
	RootHex       string             `json:"rootHex"`
	ShardLevel    int                `json:"shardLevel"`
	Leaves        []ShardedLeafProof `json:"leaves"`
	UpperSiblings map[string]string  `json:"upperSiblings,omitempty"` // "level:pos" -> 32B hex sibling
}

func dedupeSortedSubsetIndices(indices []int, leafCount int) ([]int, error) {
	seen := make(map[int]bool, len(indices))
	uniq := make([]int, 0, len(indices))
	for _, idx := range indices {
		if idx < 0 || idx >= leafCount {
			return nil, fmt.Errorf("%w: %d", ErrIndexOutRange, idx)
		}
		if !seen[idx] {
			seen[idx] = true
			uniq = append(uniq, idx)
		}
	}
	sort.Ints(uniq)
	return uniq, nil
}

func subsetSiblingPos(pos, levelLen int) int {
	if pos%2 != 0 {
		return pos - 1
	}
	if pos+1 < levelLen {
		return pos + 1
	}
	return pos
}

func buildSubsetUpperMultiproof(tree *MerkleTree, activeShardIdx map[int]bool, shardLevel, totalHeight int) map[string]string {
	upperSiblings := make(map[string]string)
	curPresent := activeShardIdx
	for lvl := shardLevel; lvl < totalHeight; lvl++ {
		nodes := tree.Levels[lvl]
		nextPresent := make(map[int]bool)
		for pos := range curPresent {
			sibPos := subsetSiblingPos(pos, len(nodes))
			if !curPresent[sibPos] && sibPos != pos {
				upperSiblings[fmt.Sprintf("%d:%d", lvl, sibPos)] = hex.EncodeToString(nodes[sibPos])
			}
			nextPresent[pos/2] = true
		}
		curPresent = nextPresent
	}
	return upperSiblings
}

// BuildSubsetProof constructs a proof-sharded subset disclosure proof for indices in a batch tree.
func BuildSubsetProof(leaves [][]byte, indices []int) (*SubsetDisclosureProof, error) {
	if len(leaves) == 0 {
		return nil, ErrEmptyLeaves
	}
	if len(indices) == 0 {
		return nil, errors.New("core: subset proof requires at least one leaf index")
	}
	tree, err := BuildTree(leaves)
	if err != nil {
		return nil, err
	}
	totalHeight := len(tree.Levels) - 1
	shardLevel := min(ProofShardLevel, totalHeight)

	uniq, err := dedupeSortedSubsetIndices(indices, len(leaves))
	if err != nil {
		return nil, err
	}

	disclosed := make([]ShardedLeafProof, 0, len(uniq))
	activeShardIdx := make(map[int]bool)
	for _, idx := range uniq {
		sub := make([]string, 0, shardLevel)
		pos := idx
		for lvl := range shardLevel {
			nodes := tree.Levels[lvl]
			sibPos := subsetSiblingPos(pos, len(nodes))
			sub = append(sub, hex.EncodeToString(nodes[sibPos]))
			pos /= 2
		}
		activeShardIdx[pos] = true
		disclosed = append(disclosed, ShardedLeafProof{
			Index:    idx,
			Leaf:     hex.EncodeToString(leaves[idx]),
			ShardIdx: pos,
			SubPath:  sub,
		})
	}

	upperSiblings := buildSubsetUpperMultiproof(tree, activeShardIdx, shardLevel, totalHeight)
	return &SubsetDisclosureProof{
		Version:       2,
		BatchSize:     len(leaves),
		RootHex:       hex.EncodeToString(tree.Root),
		ShardLevel:    shardLevel,
		Leaves:        disclosed,
		UpperSiblings: upperSiblings,
	}, nil
}

func foldSubsetLeafToShardRoot(lp ShardedLeafProof, expectedBatchSize, wantShardLevel int) ([]byte, int, error) {
	if len(lp.SubPath) != wantShardLevel {
		return nil, 0, fmt.Errorf("core: leaf %d subPath len %d != %d", lp.Index, len(lp.SubPath), wantShardLevel)
	}
	cur, err := hex.DecodeString(lp.Leaf)
	if err != nil || len(cur) != 32 {
		return nil, 0, fmt.Errorf("core: invalid leaf hex at index %d", lp.Index)
	}
	pos := lp.Index
	lvlWidth := expectedBatchSize
	for _, sh := range lp.SubPath {
		sib, sErr := hex.DecodeString(sh)
		if sErr != nil || len(sib) != 32 {
			return nil, 0, fmt.Errorf("core: invalid subpath sibling at index %d", lp.Index)
		}
		if pos&1 == 0 {
			if pos+1 >= lvlWidth && !core.EqualBytes(sib, cur) {
				return nil, 0, fmt.Errorf("core: odd boundary self-pairing violation at index %d", lp.Index)
			}
			cur = HashNode(cur, sib)
		} else {
			cur = HashNode(sib, cur)
		}
		pos >>= 1
		lvlWidth = (lvlWidth + 1) / 2
	}
	if pos != lp.ShardIdx {
		return nil, 0, fmt.Errorf("core: leaf %d shardIdx %d != computed %d", lp.Index, lp.ShardIdx, pos)
	}
	return cur, pos, nil
}

func verifySubsetShardRoots(leaves []ShardedLeafProof, expectedBatchSize, wantShardLevel int) (map[int][]byte, error) {
	shardRoots := make(map[int][]byte)
	prevIdx := -1
	for _, lp := range leaves {
		if lp.Index <= prevIdx || lp.Index >= expectedBatchSize {
			return nil, errors.New("core: subset leaves must be strictly increasing within [0, batchSize)")
		}
		prevIdx = lp.Index
		cur, pos, err := foldSubsetLeafToShardRoot(lp, expectedBatchSize, wantShardLevel)
		if err != nil {
			return nil, err
		}
		if existing, ok := shardRoots[pos]; ok {
			if !core.EqualBytes(existing, cur) {
				return nil, fmt.Errorf("core: inconsistent shard root for shard %d", pos)
			}
		} else {
			shardRoots[pos] = cur
		}
	}
	return shardRoots, nil
}

func resolveSubsetUpperNode(computed map[int][]byte, provided map[string]string, lvl, pos int) ([]byte, error) {
	if h, ok := computed[pos]; ok {
		return h, nil
	}
	key := fmt.Sprintf("%d:%d", lvl, pos)
	sh, ok := provided[key]
	if !ok {
		return nil, fmt.Errorf("core: missing upper sibling %s", key)
	}
	b, err := hex.DecodeString(sh)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("core: invalid upper sibling hex at %s", key)
	}
	return b, nil
}

func foldSubsetUpperMultiproof(curNodes map[int][]byte, upperSiblings map[string]string, expectedBatchSize, wantShardLevel, totalHeight int) (map[int][]byte, error) {
	levelWidth := (expectedBatchSize + (1 << wantShardLevel) - 1) >> wantShardLevel
	for lvl := wantShardLevel; lvl < totalHeight; lvl++ {
		nextNodes := make(map[int][]byte)
		positions := make([]int, 0, len(curNodes))
		for p := range curNodes {
			positions = append(positions, p)
		}
		sort.Ints(positions)
		for _, pos := range positions {
			parentPos := pos >> 1
			if _, done := nextNodes[parentPos]; done {
				continue
			}
			leftPos := parentPos << 1
			rightPos := leftPos + 1
			if rightPos >= levelWidth {
				rightPos = leftPos
			}
			leftHash, err := resolveSubsetUpperNode(curNodes, upperSiblings, lvl, leftPos)
			if err != nil {
				return nil, err
			}
			rightHash := leftHash
			if rightPos != leftPos {
				rightHash, err = resolveSubsetUpperNode(curNodes, upperSiblings, lvl, rightPos)
				if err != nil {
					return nil, err
				}
			}
			nextNodes[parentPos] = HashNode(leftHash, rightHash)
		}
		curNodes = nextNodes
		levelWidth = (levelWidth + 1) / 2
	}
	return curNodes, nil
}

// VerifySubsetProof verifies a proof-sharded SubsetDisclosureProof offline against expectedRootHex
// and expectedBatchSize (derived from the verified on-chain NektarAnchor.Size).
func VerifySubsetProof(expectedRootHex string, expectedBatchSize int, proof *SubsetDisclosureProof) error {
	if proof == nil {
		return errors.New("core: nil subset proof")
	}
	if proof.Version != 2 {
		return fmt.Errorf("core: unsupported subset proof version %d", proof.Version)
	}
	if expectedBatchSize <= 0 {
		return errors.New("core: expectedBatchSize must be > 0")
	}
	if proof.BatchSize != expectedBatchSize || len(proof.Leaves) == 0 || len(proof.Leaves) > expectedBatchSize {
		return errors.New("core: invalid subset batchSize or leaf count")
	}
	expectedRoot, err := hex.DecodeString(expectedRootHex)
	if err != nil || len(expectedRoot) != 32 {
		return errors.New("core: expectedRootHex must be 32-byte hex")
	}
	totalHeight := HeightForLeafCount(expectedBatchSize)
	if totalHeight > MaxMerkleProofDepth {
		return ErrProofDepthExceed
	}
	wantShardLevel := min(ProofShardLevel, totalHeight)
	if proof.ShardLevel != wantShardLevel {
		return fmt.Errorf("core: shardLevel %d != expected %d", proof.ShardLevel, wantShardLevel)
	}
	shardRoots, err := verifySubsetShardRoots(proof.Leaves, expectedBatchSize, wantShardLevel)
	if err != nil {
		return err
	}
	curNodes, err := foldSubsetUpperMultiproof(shardRoots, proof.UpperSiblings, expectedBatchSize, wantShardLevel, totalHeight)
	if err != nil {
		return err
	}
	gotRoot, ok := curNodes[0]
	if !ok || !core.EqualBytes(gotRoot, expectedRoot) {
		return errors.New("core: subset multiproof root mismatch")
	}
	return nil
}
