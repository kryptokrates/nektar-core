package memrepo

import (
	"errors"
	"fmt"

	"github.com/kryptokrates/nektar-core/merkle"
)

// TreeVersionV3 marks a 2-tier TagTreeV3 Sharded Merkle Super-Tree (US12701020B2).
const TreeVersionV3 = 3

// TreeBucketKeyForVersion returns the shard bucket key ("00".."ff") for normPath under treeVersion.
func TreeBucketKeyForVersion(treeVersion int, normPath string) string {
	if treeVersion >= TreeVersionV3 {
		return merkle.SuperTreeBucketKey(normPath)
	}
	return TreeBucketKey(normPath)
}

func sanitizeShardedSubtreeMap(subtrees map[string]string) (map[string]string, error) {
	return merkle.SanitizeShardedSubtreeMap(subtrees)
}

// BuildShardedRootTreeV2 constructs a legacy TagTreeV2 flat-map radix root TreeObject.
func BuildShardedRootTreeV2(subtrees map[string]string) (*TreeObject, error) {
	rootHex, clean, err := merkle.ComputeLegacyShardedRootV2(subtrees)
	if err != nil || len(clean) == 0 {
		if err != nil {
			return nil, err
		}
		return BuildTree(nil)
	}
	return &TreeObject{TreeHash: rootHex, Subtrees: clean}, nil
}

// BuildSuperShardedRootTreeV3 constructs a 2-tier TagTreeV3 Super-Tree root over up to 256 per-shard roots.
func BuildSuperShardedRootTreeV3(subtrees map[string]string) (*TreeObject, error) {
	clean, err := merkle.SanitizeShardedSubtreeMap(subtrees)
	if err != nil || len(clean) == 0 {
		if err != nil {
			return nil, err
		}
		return BuildTree(nil)
	}
	rootHex, err := merkle.ComputeSuperTreeRootV3(clean)
	if err != nil {
		return nil, err
	}
	return &TreeObject{TreeHash: rootHex, TreeVersion: TreeVersionV3, Subtrees: clean}, nil
}

// BuildShardedRootTreeForVersion preserves v2 trees on legacy DBs while defaulting new sharded trees to v3.
func BuildShardedRootTreeForVersion(treeVersion int, subtrees map[string]string) (*TreeObject, error) {
	if (treeVersion > 0 && treeVersion < TreeVersionV3) || (treeVersion == 0 && len(subtrees) > 0) {
		return BuildShardedRootTreeV2(subtrees)
	}
	return BuildSuperShardedRootTreeV3(subtrees)
}

// PruneSuperTreeV3 prunes a full TagTreeV3 Super-Tree down to touched shard subtrees + OpaqueShardSibs.
func PruneSuperTreeV3(root TreeObject, allTrees map[string]TreeObject, keepPaths []string) (TreeObject, map[string]TreeObject, error) {
	if root.TreeVersion < TreeVersionV3 || len(root.Subtrees) == 0 || len(root.OpaqueShardSibs) > 0 {
		return TreeObject{}, nil, errors.New("memrepo: PruneSuperTreeV3 requires a full TagTreeV3 sharded root tree")
	}
	normPaths := make([]string, len(keepPaths))
	for i, rawP := range keepPaths {
		var err error
		if normPaths[i], err = NormalizePath(rawP); err != nil {
			return TreeObject{}, nil, err
		}
	}
	disclosed, sibs, err := merkle.PruneSuperTreeMapV3(root.TreeHash, root.Subtrees, normPaths)
	if err != nil {
		return TreeObject{}, nil, err
	}
	prunedRoot := TreeObject{TreeHash: root.TreeHash, TreeVersion: TreeVersionV3, Subtrees: disclosed, OpaqueShardSibs: sibs}
	outTrees := map[string]TreeObject{prunedRoot.TreeHash: prunedRoot}
	for bk, bh := range disclosed {
		bt, ok := allTrees[bh]
		if !ok {
			return TreeObject{}, nil, fmt.Errorf("memrepo: missing touched shard subtree %s (%s)", bk, bh)
		}
		outTrees[bh] = bt
	}
	return prunedRoot, outTrees, nil
}

// PrunePacketTreesForPaths prunes every full TagTreeV3 root in pkt.Trees down to touched shard subtrees + OpaqueShardSibs.
func PrunePacketTreesForPaths(pkt *MemoryPacket, keepPaths []string) error {
	if pkt == nil || len(pkt.Trees) == 0 || len(keepPaths) == 0 {
		return nil
	}
	newTrees := make(map[string]TreeObject)
	for _, c := range pkt.Commits {
		root, ok := pkt.Trees[c.TreeHash]
		if !ok {
			continue
		}
		if root.TreeVersion < TreeVersionV3 || len(root.Subtrees) == 0 || len(root.OpaqueShardSibs) > 0 {
			newTrees[root.TreeHash] = root
			continue
		}
		_, prunedMap, err := PruneSuperTreeV3(root, pkt.Trees, keepPaths)
		if err != nil {
			return err
		}
		for k, v := range prunedMap {
			newTrees[k] = v
		}
	}
	if len(newTrees) > 0 {
		pkt.Trees = newTrees
	}
	return nil
}
