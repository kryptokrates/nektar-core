package merkle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// SuperTreeSlots is the fixed fan-out of the 2-tier TagTreeV3 Super-Tree (2^8 = 256 shard slots).
	SuperTreeSlots = 256
	// SuperTreeDepth is log2(SuperTreeSlots) = 8 binary Merkle levels.
	SuperTreeDepth = 8
	// MaxSingleShardCoPathBytes is the exact 8 * 32 = 256-byte co-path ceiling for a single-shard proof.
	MaxSingleShardCoPathBytes = SuperTreeDepth * 32
)

var (
	tagSuperSlotV3  = []byte("nektar:supertree:slot:v3")
	tagSuperEmptyV3 = []byte("nektar:supertree:empty:v3")
)

// SuperTreeBucketKey maps a normalized repo path to a 2-hex-char shard slot ("00".."ff").
// Multi-segment directory paths (e.g. "topics/auth/note-1.md") hash their directory prefix
// ("topics/auth") so co-located topic fragments share one shard co-path (<= 256B OpaqueShardSibs),
// while flat or single-folder paths ("notes/0001.md") hash normPath uniformly across all 256 slots.
func SuperTreeBucketKey(normPath string) string {
	keySrc := normPath
	if dir := path.Dir(normPath); dir != "." && dir != "/" && strings.Contains(dir, "/") {
		keySrc = dir
	}
	sum := sha256.Sum256([]byte(keySrc))
	return hex.EncodeToString(sum[:1])
}

func parseSuperBucketIdx(k string) (int, error) {
	clean := strings.ToLower(strings.TrimSpace(k))
	if len(clean) != 2 {
		return 0, fmt.Errorf("merkle: invalid super-tree bucket key %q", k)
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 1 || clean != hex.EncodeToString(b) {
		return 0, fmt.Errorf("merkle: non-canonical super-tree bucket key %q", k)
	}
	return int(b[0]), nil
}

func superSlotLeafHash(slotIdx int, bucketTreeHashHex string) ([32]byte, error) {
	var out [32]byte
	if slotIdx < 0 || slotIdx >= SuperTreeSlots {
		return out, fmt.Errorf("merkle: super-tree slot index %d out of range", slotIdx)
	}
	slotByte := uint8(slotIdx & 0xff) // #nosec G115 -- bounds-checked 0..255 above
	clean := strings.ToLower(strings.TrimSpace(bucketTreeHashHex))
	if clean == "" {
		buf := make([]byte, len(tagSuperEmptyV3)+1)
		copy(buf, tagSuperEmptyV3)
		buf[len(tagSuperEmptyV3)] = slotByte
		copy(out[:], core.DSHA256(buf))
		return out, nil
	}
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 32 {
		return out, fmt.Errorf("merkle: invalid 32-byte shard root hash %q at slot %02x", bucketTreeHashHex, slotIdx)
	}
	buf := make([]byte, len(tagSuperSlotV3)+1+32)
	copy(buf, tagSuperSlotV3)
	buf[len(tagSuperSlotV3)] = slotByte
	copy(buf[len(tagSuperSlotV3)+1:], raw)
	copy(out[:], core.DSHA256(buf))
	return out, nil
}

func buildFullSuperTreeLevels(shards map[string]string) ([SuperTreeDepth + 1][][32]byte, string, error) {
	var levels [SuperTreeDepth + 1][][32]byte
	var slotHex [SuperTreeSlots]string
	for k, v := range shards {
		if strings.TrimSpace(v) == "" {
			continue
		}
		idx, err := parseSuperBucketIdx(k)
		if err != nil {
			return levels, "", err
		}
		slotHex[idx] = v
	}
	lvl0 := make([][32]byte, SuperTreeSlots)
	for i := range SuperTreeSlots {
		h, err := superSlotLeafHash(i, slotHex[i])
		if err != nil {
			return levels, "", err
		}
		lvl0[i] = h
	}
	levels[0] = lvl0
	for d := range SuperTreeDepth {
		prev := levels[d]
		next := make([][32]byte, len(prev)/2)
		for i := 0; i < len(prev); i += 2 {
			copy(next[i/2][:], HashNode(prev[i][:], prev[i+1][:]))
		}
		levels[d+1] = next
	}
	topRoot := core.ToHex(core.DSHA256(core.Concat(core.TagTreeV3, levels[SuperTreeDepth][0][:])))
	return levels, topRoot, nil
}

// ComputeSuperTreeRootV3 computes the TagTreeV3 SuperRoot over up to 256 per-shard TreeHashes (US12701020B2).
func ComputeSuperTreeRootV3(shards map[string]string) (string, error) {
	_, rootHex, err := buildFullSuperTreeLevels(shards)
	return rootHex, err
}

// BuildSuperTreeProofV3 extracts a deduplicated binary Merkle multiproof (OpaqueShardSibs) for keepBuckets
// from fullShards, returning only the disclosed shard map, OpaqueShardSibs, and the unchanged SuperRoot.
func BuildSuperTreeProofV3(fullShards map[string]string, keepBuckets []string) (map[string]string, []byte, string, error) {
	if len(keepBuckets) == 0 {
		return nil, nil, "", errors.New("merkle: BuildSuperTreeProofV3 requires at least one disclosed bucket")
	}
	levels, rootHex, err := buildFullSuperTreeLevels(fullShards)
	if err != nil {
		return nil, nil, "", err
	}
	known := make(map[int]bool, len(keepBuckets))
	disclosed := make(map[string]string, len(keepBuckets))
	for _, rawKey := range keepBuckets {
		idx, kErr := parseSuperBucketIdx(rawKey)
		if kErr != nil {
			return nil, nil, "", kErr
		}
		canonKey := fmt.Sprintf("%02x", idx)
		val := strings.ToLower(strings.TrimSpace(fullShards[canonKey]))
		if val == "" {
			return nil, nil, "", fmt.Errorf("merkle: disclosed bucket %s is empty in full Super-Tree", canonKey)
		}
		known[idx] = true
		disclosed[canonKey] = val
	}

	var sibs []byte
	for d := range SuperTreeDepth {
		idxs := make([]int, 0, len(known))
		for idx := range known {
			idxs = append(idxs, idx)
		}
		sort.Ints(idxs)
		nextKnown := make(map[int]bool, (len(idxs)+1)/2)
		for _, pos := range idxs {
			parent := pos >> 1
			if nextKnown[parent] {
				continue
			}
			leftPos := parent << 1
			rightPos := leftPos | 1
			hasL, hasR := known[leftPos], known[rightPos]
			if hasL && !hasR {
				sibs = append(sibs, levels[d][rightPos][:]...)
			} else if !hasL && hasR {
				sibs = append(sibs, levels[d][leftPos][:]...)
			}
			nextKnown[parent] = true
		}
		known = nextKnown
	}
	return disclosed, sibs, rootHex, nil
}

func stepSuperTreeVerifyLevel(known map[int][32]byte, opaqueSibs []byte, offset int) (map[int][32]byte, int, error) {
	idxs := make([]int, 0, len(known))
	for idx := range known {
		idxs = append(idxs, idx)
	}
	slices.Sort(idxs)
	nextKnown := make(map[int][32]byte, (len(idxs)+1)/2)
	for _, pos := range idxs {
		parent := pos >> 1
		if _, done := nextKnown[parent]; done {
			continue
		}
		leftPos, rightPos := parent<<1, (parent<<1)|1
		lHash, hasL := known[leftPos]
		rHash, hasR := known[rightPos]
		if !hasL || !hasR {
			if offset+32 > len(opaqueSibs) {
				return nil, offset, errors.New("merkle: truncated OpaqueShardSibs co-path")
			}
			if !hasR {
				copy(rHash[:], opaqueSibs[offset:offset+32])
			} else {
				copy(lHash[:], opaqueSibs[offset:offset+32])
			}
			offset += 32
		}
		var combined [32]byte
		copy(combined[:], HashNode(lHash[:], rHash[:]))
		nextKnown[parent] = combined
	}
	return nextKnown, offset, nil
}

// VerifySuperTreeProofV3 reconstructs the TagTreeV3 SuperRoot strictly from disclosed shard roots
// and opaqueSibs, failing closed (RC2) on empty disclosure, malformed sibling byte length, or root mismatch.
func VerifySuperTreeProofV3(expectedSuperRootHex string, disclosed map[string]string, opaqueSibs []byte) error {
	want := strings.ToLower(strings.TrimSpace(expectedSuperRootHex))
	if len(want) != 64 {
		return errors.New("merkle: invalid expected TagTreeV3 SuperRoot")
	}
	if len(disclosed) == 0 {
		return errors.New("merkle: partial TagTreeV3 requires at least one disclosed shard")
	}
	if len(opaqueSibs) == 0 || len(opaqueSibs)%32 != 0 {
		return fmt.Errorf("merkle: invalid OpaqueShardSibs length %d", len(opaqueSibs))
	}
	known := make(map[int][32]byte, len(disclosed))
	for k, v := range disclosed {
		idx, err := parseSuperBucketIdx(k)
		if err != nil {
			return err
		}
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("merkle: disclosed bucket %02x has empty root hash", idx)
		}
		lf, err := superSlotLeafHash(idx, v)
		if err != nil {
			return err
		}
		known[idx] = lf
	}
	offset := 0
	for range SuperTreeDepth {
		var err error
		known, offset, err = stepSuperTreeVerifyLevel(known, opaqueSibs, offset)
		if err != nil {
			return err
		}
	}
	if offset != len(opaqueSibs) {
		return fmt.Errorf("merkle: trailing %d unconsumed bytes in OpaqueShardSibs", len(opaqueSibs)-offset)
	}
	rootNode, ok := known[0]
	if !ok {
		return errors.New("merkle: Super-Tree multiproof failed to converge to root")
	}
	gotHex := core.ToHex(core.DSHA256(core.Concat(core.TagTreeV3, rootNode[:])))
	if !strings.EqualFold(gotHex, want) {
		return fmt.Errorf("merkle: TagTreeV3 SuperRoot mismatch (want %s got %s)", want, gotHex)
	}
	return nil
}

// SanitizeShardedSubtreeMap validates 2-hex-char bucket keys ("00".."ff") -> 64-hex shard root digests.
func SanitizeShardedSubtreeMap(subtrees map[string]string) (map[string]string, error) {
	clean := make(map[string]string, len(subtrees))
	for k, h := range subtrees {
		idx, err := parseSuperBucketIdx(k)
		val := strings.ToLower(strings.TrimSpace(h))
		if val == "" {
			continue
		}
		if err != nil || len(val) != 64 {
			return nil, fmt.Errorf("merkle: invalid subtree bucket %q -> %q", k, h)
		}
		if _, dErr := hex.DecodeString(val); dErr != nil {
			return nil, fmt.Errorf("merkle: non-hex subtree hash %q", h)
		}
		clean[fmt.Sprintf("%02x", idx)] = val
	}
	return clean, nil
}

// ComputeLegacyShardedRootV2 computes the legacy TagTreeV2 flat-map radix root hash for backward compatibility.
func ComputeLegacyShardedRootV2(subtrees map[string]string) (string, map[string]string, error) {
	clean, err := SanitizeShardedSubtreeMap(subtrees)
	if err != nil || len(clean) == 0 {
		return "", clean, err
	}
	h, err := core.HashCBOR(core.TagTreeV2, core.CBORStringMapVal(clean))
	if err != nil {
		return "", nil, err
	}
	return core.ToHex(h), clean, nil
}

// PruneSuperTreeMapV3 extracts the disclosed shard map and OpaqueShardSibs co-path for normalized keepPaths.
func PruneSuperTreeMapV3(expectedRootHex string, fullSubtrees map[string]string, normKeepPaths []string) (map[string]string, []byte, error) {
	var buckets []string
	for _, p := range normKeepPaths {
		bk := SuperTreeBucketKey(p)
		if fullSubtrees[bk] != "" {
			buckets = append(buckets, bk)
		}
	}
	sort.Strings(buckets)
	buckets = slices.Compact(buckets)
	if len(buckets) == 0 {
		return nil, nil, errors.New("merkle: keepPaths did not match any populated shard in Super-Tree")
	}
	disclosed, sibs, rootHex, err := BuildSuperTreeProofV3(fullSubtrees, buckets)
	if err != nil {
		return nil, nil, err
	}
	if !strings.EqualFold(rootHex, strings.TrimSpace(expectedRootHex)) {
		return nil, nil, fmt.Errorf("merkle: Super-Tree root mismatch before pruning (want %s got %s)", expectedRootHex, rootHex)
	}
	return disclosed, sibs, nil
}
