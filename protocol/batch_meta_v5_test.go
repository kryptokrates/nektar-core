package protocol

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

func TestBatchAnchorMetaV5RecomputeAndV4Compatibility(t *testing.T) {
	h := func(b byte) string { return strings.Repeat(core.ToHex([]byte{b}), 32) }
	m := BatchAnchorMeta{
		Version:                   5,
		TreeHash:                  h(0x01),
		PolicyHash:                h(0x02),
		OntologyHash:              h(0x03),
		HeadStepStateQ:            h(0x04),
		RevocationSMTRoot:         h(0x05),
		TransitionMerkleRoot:      h(0x06),
		AdjudicationPostStateRoot: h(0x07),
		SupersededSMTRoot:         h(0x08),
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !IsV4BatchMetaJSON(raw) {
		t.Fatal("expected IsV4BatchMetaJSON=true for v5")
	}
	got, ok := RecomputeBatchMetaHash(raw)
	if !ok {
		t.Fatal("RecomputeBatchMetaHash(v5) failed")
	}
	dec := func(s string) []byte {
		b, _ := decodeMetaHex32(s)
		return b
	}
	want := core.ComputeBatchMetaHashV5(core.BatchMetaV5Input{
		TreeHash: dec(m.TreeHash), PolicyHash: dec(m.PolicyHash), OntologyHash: dec(m.OntologyHash),
		HeadStepStateQ: dec(m.HeadStepStateQ), RevocationSMTRoot: dec(m.RevocationSMTRoot),
		TransitionMerkleRoot: dec(m.TransitionMerkleRoot), AdjudicationPostStateRoot: dec(m.AdjudicationPostStateRoot),
		SupersededSMTRoot: dec(m.SupersededSMTRoot),
	})
	if !core.EqualBytes(got, want) {
		t.Fatalf("v5 batchMetaHash mismatch: got=%x want=%x", got, want)
	}

	// Mutating SupersededSMTRoot must change batchMetaHash!
	m2 := m
	m2.SupersededSMTRoot = h(0x99)
	got2, ok2 := RecomputeBatchMetaHashMust(&m2)
	if !ok2 || core.EqualBytes(got, got2) {
		t.Fatal("mutating SupersededSMTRoot must change v5 batchMetaHash")
	}
}
