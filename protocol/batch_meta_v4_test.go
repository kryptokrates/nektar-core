package protocol

import (
	"encoding/json"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

func TestBatchAnchorMetaV4SeparatesRoots(t *testing.T) {
	tree := core.ToHex(core.DSHA256([]byte("tree")))
	pol := core.ToHex(core.DSHA256([]byte("pol")))
	ont := core.ToHex(core.DSHA256([]byte("ont")))
	stepQ := core.ToHex(core.DSHA256([]byte("step-q")))
	smt := core.ToHex(core.DSHA256([]byte("smt")))
	adjQ := core.ToHex(core.DSHA256([]byte("adj-q")))

	trs := []core.TransitionRecord{
		{Seq: 1, NextStateQ: core.DSHA256([]byte("q1")), Hash: core.DSHA256([]byte("h1"))},
		{Seq: 2, NextStateQ: core.DSHA256([]byte("step-q")), Hash: core.DSHA256([]byte("h2"))},
		{Seq: 3, NextStateQ: core.DSHA256([]byte("q3")), Hash: core.DSHA256([]byte("h3"))},
	}
	trRootBytes, err := merkle.ComputeTransitionMerkleRoot(trs[:2])
	if err != nil {
		t.Fatal(err)
	}
	trRoot := core.ToHex(trRootBytes)

	m := BatchAnchorMeta{
		Version:                   4,
		TreeHash:                  tree,
		PolicyHash:                pol,
		OntologyHash:              ont,
		HeadStepStateQ:            stepQ,
		RevocationSMTRoot:         smt,
		TransitionMerkleRoot:      trRoot,
		AdjudicationPostStateRoot: adjQ,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !IsV4BatchMetaJSON(raw) {
		t.Fatal("expected IsV4BatchMetaJSON=true")
	}
	got, ok := RecomputeBatchMetaHash(raw)
	if !ok {
		t.Fatal("RecomputeBatchMetaHash failed for v4")
	}
	want := core.ComputeBatchMetaHashV4(core.BatchMetaV4Input{
		TreeHash:                  core.DSHA256([]byte("tree")),
		PolicyHash:                core.DSHA256([]byte("pol")),
		OntologyHash:              core.DSHA256([]byte("ont")),
		HeadStepStateQ:            core.DSHA256([]byte("step-q")),
		RevocationSMTRoot:         core.DSHA256([]byte("smt")),
		TransitionMerkleRoot:      trRootBytes,
		AdjudicationPostStateRoot: core.DSHA256([]byte("adj-q")),
	})
	if !core.EqualBytes(got, want) {
		t.Fatalf("v4 batch meta hash mismatch: got %x want %x", got, want)
	}
	// Mutating AdjudicationPostStateRoot must change BatchMetaHash without touching HeadStepStateQ.
	m2 := m
	m2.AdjudicationPostStateRoot = core.ToHex(core.DSHA256([]byte("adj-q-2")))
	raw2, _ := json.Marshal(m2)
	got2, ok2 := RecomputeBatchMetaHash(raw2)
	if !ok2 || core.EqualBytes(got, got2) {
		t.Fatal("expected AdjudicationPostStateRoot mutation to change v4 BatchMetaHash")
	}
	// Prefix Merkle root check passes on matching prefix and rejects tampered root.
	if err := VerifyV4BatchMetaTransitionRoot(raw, trs); err != nil {
		t.Fatalf("VerifyV4BatchMetaTransitionRoot: %v", err)
	}
	mBad := m
	mBad.TransitionMerkleRoot = core.ToHex(core.DSHA256([]byte("wrong-root")))
	rawBad, _ := json.Marshal(mBad)
	if err := VerifyV4BatchMetaTransitionRoot(rawBad, trs); err == nil {
		t.Fatal("expected tampered TransitionMerkleRoot to fail closed")
	}
}
