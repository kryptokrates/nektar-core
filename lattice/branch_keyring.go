package lattice

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// BranchSubtreeGrant delegates keyless HD public-lineage verification and symmetric HKDF read
// decryption strictly at or below a single DAG topic branch (US20220027905A1 + US10652014B2).
// Ancestors, sibling branches, and Vault Access Level (level >= 80) remain cryptographically unreachable.
type BranchSubtreeGrant struct {
	BranchPath     string `json:"branchPath"`
	RootNodePubHex string `json:"rootNodePubHex"`
	ChainCodeHex   string `json:"chainCodeHex"`
	ReadSeedHex    string `json:"readSeedHex"`
	MaxDepth       int    `json:"maxDepth,omitempty"`
}

func normalizeBranchList(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		norm, _, err := core.NormalizeBranchTopicPath(raw)
		if err != nil {
			return nil, err
		}
		if norm == "" {
			norm = "/"
		}
		out = append(out, norm)
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

// DeriveShardBranchRoot derives the deterministic Space-root (P_root, c_root, S_read_root) tuple
// from shardMaster via HKDF-SHA256 without holding any raw ec.PrivateKey inside package lattice.
func DeriveShardBranchRoot(shardMaster [32]byte, shard string) (string, [32]byte, [32]byte, error) {
	var cc, readSeed [32]byte
	raw, err := hkdf.Key(sha256.New, shardMaster[:], []byte(strings.TrimSpace(shard)), "nektar:lattice:branch-root:v1", 96)
	if err != nil {
		return "", cc, readSeed, err
	}
	defer core.ZeroBytes(raw)
	var scalarSeed [32]byte
	copy(scalarSeed[:], raw[:32])
	defer core.Zero32Array(&scalarSeed)
	pubHex, err := core.PubHexFromScalarSeed(scalarSeed)
	if err != nil {
		return "", cc, readSeed, err
	}
	copy(cc[:], raw[32:64])
	copy(readSeed[:], raw[64:96])
	return pubHex, cc, readSeed, nil
}

// WalkBranchSubtree derives (P_target, c_target, S_read_target) forward along relative DAG `segments`
// using one-way HKDF-SHA256 + non-hardened secp256k1 point addition (`m / Hash(seg_1) / ... / Hash(seg_k)`).
func WalkBranchSubtree(startPubHex string, startCC, startReadSeed [32]byte, segments []string) (string, [32]byte, [32]byte, error) {
	curPub := strings.ToLower(strings.TrimSpace(startPubHex))
	if _, _, err := core.ParseStrictCompressedPubKey(curPub); err != nil {
		return "", [32]byte{}, [32]byte{}, err
	}
	curCC := startCC
	curSeed := startReadSeed
	for _, seg := range segments {
		nextPub, nextCC, err := core.DeriveBranchChildPub(curPub, curCC, seg)
		if err != nil {
			core.Zero32Array(&curSeed)
			return "", [32]byte{}, [32]byte{}, err
		}
		pubBytes, _ := hex.DecodeString(nextPub)
		nextSeedSlice, hErr := hkdf.Key(sha256.New, curSeed[:], pubBytes, "nektar:branch-read:v1:"+seg, 32)
		core.Zero32Array(&curSeed)
		if hErr != nil {
			return "", [32]byte{}, [32]byte{}, hErr
		}
		copy(curSeed[:], nextSeedSlice)
		core.ZeroBytes(nextSeedSlice)
		curPub = nextPub
		curCC = nextCC
	}
	return curPub, curCC, curSeed, nil
}

type ownerBranchKey struct {
	normPath string
	nodePub  string
	key      [32]byte
	ok       bool
}

func deriveOwnerBranchKey(shardMaster [32]byte, shard, rawBranchPath string) (ownerBranchKey, error) {
	normPath, segs, err := core.NormalizeBranchTopicPath(rawBranchPath)
	if err != nil || normPath == "" {
		return ownerBranchKey{}, err
	}
	rootPub, rootCC, rootSeed, err := DeriveShardBranchRoot(shardMaster, shard)
	if err != nil {
		return ownerBranchKey{}, err
	}
	defer core.Zero32Array(&rootSeed)
	nodePub, _, nodeSeed, err := WalkBranchSubtree(rootPub, rootCC, rootSeed, segs)
	if err != nil {
		return ownerBranchKey{}, err
	}
	return ownerBranchKey{normPath: normPath, nodePub: nodePub, key: nodeSeed, ok: true}, nil
}

func buildShardBranchGrants(shardMaster [32]byte, shard string, allowedBranches []string) ([]BranchSubtreeGrant, []string, error) {
	normBranches, err := normalizeBranchList(allowedBranches)
	if err != nil || len(normBranches) == 0 {
		return nil, nil, err
	}
	rootPub, rootCC, rootSeed, err := DeriveShardBranchRoot(shardMaster, shard)
	if err != nil {
		return nil, nil, err
	}
	defer core.Zero32Array(&rootSeed)

	grants := make([]BranchSubtreeGrant, 0, len(normBranches))
	for _, bp := range normBranches {
		var segs []string
		if bp != "/" {
			_, segs, err = core.NormalizeBranchTopicPath(bp)
			if err != nil {
				return nil, nil, err
			}
		}
		bPub, bCC, bSeed, wErr := WalkBranchSubtree(rootPub, rootCC, rootSeed, segs)
		if wErr != nil {
			return nil, nil, wErr
		}
		grants = append(grants, BranchSubtreeGrant{
			BranchPath:     bp,
			RootNodePubHex: bPub,
			ChainCodeHex:   hex.EncodeToString(bCC[:]),
			ReadSeedHex:    hex.EncodeToString(bSeed[:]),
		})
		core.Zero32Array(&bSeed)
	}
	return grants, normBranches, nil
}

func decodeGrantHex32(hx, label string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimSpace(hx))
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("lattice: invalid 32-byte %s", label)
	}
	copy(out[:], b)
	return out, nil
}

func matchBranchGrantPrefix(branchPath string, envSegs []string) ([]string, bool) {
	if branchPath == "/" {
		return envSegs, true
	}
	_, prefixSegs, err := core.NormalizeBranchTopicPath(branchPath)
	if err != nil || len(envSegs) < len(prefixSegs) || !slices.Equal(envSegs[:len(prefixSegs)], prefixSegs) {
		return nil, false
	}
	return envSegs[len(prefixSegs):], true
}

func deriveSingleBranchGrantSeed(bg BranchSubtreeGrant, relSegs []string, wantNodePub string) ([32]byte, error) {
	var zero [32]byte
	cc, err1 := decodeGrantHex32(bg.ChainCodeHex, "branch chainCode")
	seed, err2 := decodeGrantHex32(bg.ReadSeedHex, "branch readSeed")
	if err1 != nil || err2 != nil {
		core.Zero32Array(&seed)
		return zero, errors.Join(err1, err2)
	}
	derivedPub, _, derivedSeed, err := WalkBranchSubtree(bg.RootNodePubHex, cc, seed, relSegs)
	core.Zero32Array(&seed)
	if err != nil {
		return zero, err
	}
	if wantNodePub != "" && derivedPub != wantNodePub {
		core.Zero32Array(&derivedSeed)
		return zero, errors.New("lattice: branch node pubkey mismatch (forged branch grant or envelope)")
	}
	return derivedSeed, nil
}

// resolveKeyRingBranchKey derives the keyless sub-branch read seed from gr.BranchGrants.
func resolveKeyRingBranchKey(gr *ClearanceGrant, env *SealedEnvelope) ([32]byte, bool, bool, error) {
	var zero [32]byte
	envNorm, envSegs, err := core.NormalizeBranchTopicPath(env.BranchPath)
	if err != nil {
		return zero, false, false, err
	}
	if envNorm == "" {
		return zero, false, len(gr.Scope.AllowedBranches) == 0, nil
	}
	wantPub := strings.ToLower(strings.TrimSpace(env.BranchNodePub))
	for _, bg := range gr.BranchGrants {
		relSegs, ok := matchBranchGrantPrefix(bg.BranchPath, envSegs)
		if !ok || (bg.MaxDepth > 0 && len(relSegs) > bg.MaxDepth) {
			continue
		}
		derivedSeed, dErr := deriveSingleBranchGrantSeed(bg, relSegs, wantPub)
		if dErr != nil {
			return zero, false, false, dErr
		}
		return derivedSeed, true, true, nil
	}
	return zero, false, false, nil
}
