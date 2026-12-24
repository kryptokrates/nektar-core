package memrepo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

// DeltaOpKind enumerates invertible edit operations between two content revisions.
type DeltaOpKind uint8

const (
	// DeltaOpEqual retains Count unchanged bytes at the current cursor.
	DeltaOpEqual DeltaOpKind = 0
	// DeltaOpDelete removes Data (exact deleted bytes) from OldSHA256 so InvertDelta is lossless.
	DeltaOpDelete DeltaOpKind = 1
	// DeltaOpInsert inserts Data into NewSHA256.
	DeltaOpInsert DeltaOpKind = 2
)

// DeltaOp is a single invertible edit operation. Because DeltaOpDelete preserves the exact deleted
// bytes alongside DeltaOpInsert's inserted bytes, every DeltaPatch is an exact bijection between
// its pre-state and post-state byte sequences.
type DeltaOp struct {
	Kind  DeltaOpKind `json:"kind"`
	Count uint64      `json:"count,omitempty"` // byte length for DeltaOpEqual
	Data  []byte      `json:"data,omitempty"`  // exact bytes for DeltaOpDelete / DeltaOpInsert
}

// DeltaPatch represents a cryptographically bound, algebraically invertible delta revision
// M_i -> M_{i+1} per arXiv:2506.13246 §5 ("Delta-Encoded Revisions & Invertibility").
type DeltaPatch struct {
	Version   uint64    `json:"v"`
	OldSHA256 string    `json:"oldSha256"`
	NewSHA256 string    `json:"newSha256"`
	OldSize   uint64    `json:"oldSize"`
	NewSize   uint64    `json:"newSize"`
	Ops       []DeltaOp `json:"ops"`
	PatchHash string    `json:"patchHash"`
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func splitChunksLossless(b []byte) [][]byte {
	if len(b) == 0 {
		return nil
	}
	var out [][]byte
	start := 0
	for i := range b {
		if b[i] == '\n' || i-start+1 >= 4096 {
			out = append(out, b[start:i+1])
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

// ComputeDelta computes a compact, invertible DeltaPatch transforming oldBytes into newBytes.
// Common prefix/suffix runs and interior line/chunk LCS matches are collapsed into DeltaOpEqual
// spans while exact deleted/inserted spans are preserved for lossless forward and inverse replay.
func ComputeDelta(oldBytes, newBytes []byte) (*DeltaPatch, error) {
	oldHash := sha256Hex(oldBytes)
	newHash := sha256Hex(newBytes)

	prefix := 0
	minLen := min(len(oldBytes), len(newBytes))
	for prefix < minLen && oldBytes[prefix] == newBytes[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < (minLen-prefix) && oldBytes[len(oldBytes)-1-suffix] == newBytes[len(newBytes)-1-suffix] {
		suffix++
	}

	var ops []DeltaOp
	appendOp := func(op DeltaOp) {
		if op.Kind == DeltaOpEqual && op.Count == 0 {
			return
		}
		if (op.Kind == DeltaOpDelete || op.Kind == DeltaOpInsert) && len(op.Data) == 0 {
			return
		}
		if n := len(ops); n > 0 && ops[n-1].Kind == op.Kind {
			switch op.Kind {
			case DeltaOpEqual:
				ops[n-1].Count += op.Count
				return
			case DeltaOpDelete, DeltaOpInsert:
				ops[n-1].Data = append(ops[n-1].Data, op.Data...)
				return
			}
		}
		if op.Kind != DeltaOpEqual {
			op.Data = append([]byte(nil), op.Data...)
		}
		ops = append(ops, op)
	}

	if prefix > 0 {
		appendOp(DeltaOp{Kind: DeltaOpEqual, Count: uint64(prefix)})
	}

	midOld := oldBytes[prefix : len(oldBytes)-suffix]
	midNew := newBytes[prefix : len(newBytes)-suffix]
	if len(midOld) > 0 || len(midNew) > 0 {
		oldChunks := splitChunksLossless(midOld)
		newChunks := splitChunksLossless(midNew)
		// Use exact chunk LCS when tractable, falling back to direct replace on huge diffs.
		if uint64(len(oldChunks))*uint64(len(newChunks)) <= 1_000_000 {
			emitChunkLCSOps(oldChunks, newChunks, appendOp)
		} else {
			appendOp(DeltaOp{Kind: DeltaOpDelete, Data: midOld})
			appendOp(DeltaOp{Kind: DeltaOpInsert, Data: midNew})
		}
	}

	if suffix > 0 {
		appendOp(DeltaOp{Kind: DeltaOpEqual, Count: uint64(suffix)})
	}

	p := &DeltaPatch{
		Version:   1,
		OldSHA256: oldHash,
		NewSHA256: newHash,
		OldSize:   uint64(len(oldBytes)),
		NewSize:   uint64(len(newBytes)),
		Ops:       ops,
	}
	h, err := HashDelta(*p)
	if err != nil {
		return nil, err
	}
	p.PatchHash = h
	return p, nil
}

func emitChunkLCSOps(oldChunks, newChunks [][]byte, appendOp func(DeltaOp)) {
	m, n := len(oldChunks), len(newChunks)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if bytes.Equal(oldChunks[i], newChunks[j]) {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	i, j := 0, 0
	for i < m && j < n {
		switch {
		case bytes.Equal(oldChunks[i], newChunks[j]):
			appendOp(DeltaOp{Kind: DeltaOpEqual, Count: uint64(len(oldChunks[i]))})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			appendOp(DeltaOp{Kind: DeltaOpDelete, Data: oldChunks[i]})
			i++
		default:
			appendOp(DeltaOp{Kind: DeltaOpInsert, Data: newChunks[j]})
			j++
		}
	}
	for ; i < m; i++ {
		appendOp(DeltaOp{Kind: DeltaOpDelete, Data: oldChunks[i]})
	}
	for ; j < n; j++ {
		appendOp(DeltaOp{Kind: DeltaOpInsert, Data: newChunks[j]})
	}
}

// ApplyDelta applies patch to oldBytes, cryptographically verifying OldSHA256, PatchHash,
// exact deleted byte spans, and NewSHA256 before returning the reconstructed post-state.
func ApplyDelta(oldBytes []byte, patch *DeltaPatch) ([]byte, error) {
	if patch == nil {
		return nil, errors.New("memrepo: nil delta patch")
	}
	if uint64(len(oldBytes)) != patch.OldSize {
		return nil, fmt.Errorf("memrepo: delta oldSize mismatch (got %d, want %d)", len(oldBytes), patch.OldSize)
	}
	if gotOld := sha256Hex(oldBytes); !strings.EqualFold(gotOld, patch.OldSHA256) {
		return nil, errors.New("memrepo: delta OldSHA256 mismatch")
	}
	if strings.TrimSpace(patch.PatchHash) == "" {
		return nil, errors.New("memrepo: delta PatchHash is required")
	}
	wantHash, err := HashDelta(*patch)
	if err != nil || !strings.EqualFold(wantHash, patch.PatchHash) {
		return nil, errors.New("memrepo: delta PatchHash integrity check failed")
	}
	out := make([]byte, 0, patch.NewSize)
	pos := uint64(0)
	oldLen := uint64(len(oldBytes))
	for idx, op := range patch.Ops {
		switch op.Kind {
		case DeltaOpEqual:
			if op.Count > oldLen-pos {
				return nil, fmt.Errorf("memrepo: delta op[%d] equal overrun", idx)
			}
			out = append(out, oldBytes[pos:pos+op.Count]...)
			pos += op.Count
		case DeltaOpDelete:
			delLen := uint64(len(op.Data))
			if delLen > oldLen-pos {
				return nil, fmt.Errorf("memrepo: delta op[%d] delete overrun", idx)
			}
			if !bytes.Equal(oldBytes[pos:pos+delLen], op.Data) {
				return nil, fmt.Errorf("memrepo: delta op[%d] deleted bytes mismatch pre-state", idx)
			}
			pos += delLen
		case DeltaOpInsert:
			out = append(out, op.Data...)
		default:
			return nil, fmt.Errorf("memrepo: unknown delta op kind %d", op.Kind)
		}
	}
	if pos != oldLen {
		return nil, fmt.Errorf("memrepo: delta did not consume full pre-state (%d != %d)", pos, oldLen)
	}
	if uint64(len(out)) != patch.NewSize {
		return nil, fmt.Errorf("memrepo: delta reconstructed size %d != NewSize %d", len(out), patch.NewSize)
	}
	if gotNew := sha256Hex(out); !strings.EqualFold(gotNew, patch.NewSHA256) {
		return nil, errors.New("memrepo: delta NewSHA256 mismatch")
	}
	return out, nil
}

// InvertDelta computes the exact algebraic inverse patch Δ^{-1}: M_{i+1} -> M_i by swapping
// pre/post commitments and exchanging DeltaOpDelete <-> DeltaOpInsert.
func InvertDelta(patch *DeltaPatch) (*DeltaPatch, error) {
	if patch == nil {
		return nil, errors.New("memrepo: nil delta patch")
	}
	invOps := make([]DeltaOp, len(patch.Ops))
	for i, op := range patch.Ops {
		switch op.Kind {
		case DeltaOpEqual:
			invOps[i] = DeltaOp{Kind: DeltaOpEqual, Count: op.Count}
		case DeltaOpDelete:
			invOps[i] = DeltaOp{Kind: DeltaOpInsert, Data: append([]byte(nil), op.Data...)}
		case DeltaOpInsert:
			invOps[i] = DeltaOp{Kind: DeltaOpDelete, Data: append([]byte(nil), op.Data...)}
		default:
			return nil, fmt.Errorf("memrepo: unknown delta op kind %d", op.Kind)
		}
	}
	inv := &DeltaPatch{
		Version:   patch.Version,
		OldSHA256: patch.NewSHA256,
		NewSHA256: patch.OldSHA256,
		OldSize:   patch.NewSize,
		NewSize:   patch.OldSize,
		Ops:       invOps,
	}
	h, err := HashDelta(*inv)
	if err != nil {
		return nil, err
	}
	inv.PatchHash = h
	return inv, nil
}

func deltaPatchCBORMap(p DeltaPatch) cbor.Map {
	opVals := make([]cbor.Value, len(p.Ops))
	for i, op := range p.Ops {
		m := cbor.Map{{Key: uint64(0), Val: uint64(op.Kind)}}
		if op.Kind == DeltaOpEqual {
			m = append(m, cbor.Pair{Key: uint64(1), Val: op.Count})
		} else {
			m = append(m, cbor.Pair{Key: uint64(2), Val: op.Data})
		}
		opVals[i] = m
	}
	return cbor.Map{
		{Key: uint64(0), Val: p.Version},
		{Key: uint64(1), Val: strings.ToLower(p.OldSHA256)},
		{Key: uint64(2), Val: strings.ToLower(p.NewSHA256)},
		{Key: uint64(3), Val: p.OldSize},
		{Key: uint64(4), Val: p.NewSize},
		{Key: uint64(5), Val: opVals},
	}
}

// HashDelta computes the canonical CBOR DSHA256 digest of a DeltaPatch.
func HashDelta(p DeltaPatch) (string, error) {
	if p.Version == 0 {
		p.Version = 1
	}
	h, err := core.HashCBOR([]byte("nektar:memrepo:delta:v1"), deltaPatchCBORMap(p))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h), nil
}

// EncodeDeltaCBOR encodes a DeltaPatch into deterministic RFC 8949 canonical CBOR.
func EncodeDeltaCBOR(p DeltaPatch) ([]byte, error) {
	if p.Version == 0 {
		p.Version = 1
	}
	if p.PatchHash == "" {
		h, err := HashDelta(p)
		if err != nil {
			return nil, err
		}
		p.PatchHash = h
	}
	m := append(deltaPatchCBORMap(p), cbor.Pair{Key: uint64(6), Val: strings.ToLower(p.PatchHash)})
	return core.EncodeCBOR(m)
}

var (
	deltaPatchKnownKeys = core.KnownKeyRange(0, 6)
	deltaOpKnownKeys    = core.KnownKeyRange(0, 2)
)

// DecodeDeltaCBOR decodes and verifies a canonical CBOR DeltaPatch.
func DecodeDeltaCBOR(raw []byte) (*DeltaPatch, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return nil, err
	}
	m, _, err := core.SplitCBORMap(v, deltaPatchKnownKeys)
	if err != nil {
		return nil, err
	}
	ver, err := core.CBORUint(m, 0)
	if err != nil {
		return nil, err
	}
	oldSHA, err := core.CBORText(m, 1)
	if err != nil {
		return nil, err
	}
	newSHA, err := core.CBORText(m, 2)
	if err != nil {
		return nil, err
	}
	oldSz, err := core.CBORUint(m, 3)
	if err != nil {
		return nil, err
	}
	newSz, err := core.CBORUint(m, 4)
	if err != nil {
		return nil, err
	}
	rawOps, err := core.CBORArray(m, 5)
	if err != nil {
		return nil, err
	}
	patchHash, err := core.CBORText(m, 6)
	if err != nil {
		return nil, err
	}
	ops := make([]DeltaOp, len(rawOps))
	for i, rv := range rawOps {
		om, _, mErr := core.SplitCBORMap(rv, deltaOpKnownKeys)
		if mErr != nil {
			return nil, fmt.Errorf("memrepo: delta op[%d]: %w", i, mErr)
		}
		kindU, kErr := core.CBORUint(om, 0)
		if kErr != nil {
			return nil, kErr
		}
		op := DeltaOp{Kind: DeltaOpKind(kindU)}
		if op.Kind == DeltaOpEqual {
			op.Count, err = core.CBORUint(om, 1)
			if err != nil {
				return nil, err
			}
		} else {
			op.Data, err = core.CBORBytes(om, 2)
			if err != nil {
				return nil, err
			}
		}
		ops[i] = op
	}
	p := &DeltaPatch{
		Version:   ver,
		OldSHA256: oldSHA,
		NewSHA256: newSHA,
		OldSize:   oldSz,
		NewSize:   newSz,
		Ops:       ops,
		PatchHash: patchHash,
	}
	wantHash, err := HashDelta(*p)
	if err != nil || !strings.EqualFold(wantHash, p.PatchHash) {
		return nil, errors.New("memrepo: decoded delta PatchHash mismatch")
	}
	return p, nil
}
