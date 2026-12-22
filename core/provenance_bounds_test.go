package core

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func TestProvenanceNotBeforeBackwardCompatibilityAndRoundTrip(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	data := []byte("decision: ship release v0.8.1")

	// 1. Legacy v0.1 provenance without NotBefore stays compact & byte-stable.
	legacy := Provenance{
		Source:    "claude-code",
		Time:      1766400000,
		ModelID:   "nektar/local",
		SignerPub: pubHex,
	}
	legacySig, err := priv.Sign(ProvenanceDigest(data, legacy))
	if err != nil {
		t.Fatalf("sign legacy: %v", err)
	}
	legacy.Signature = legacySig.Serialize()
	legacyRaw := SerializeProvenance(legacy)
	gotLegacy, err := ParseProvenance(legacyRaw)
	if err != nil {
		t.Fatalf("parse legacy: %v", err)
	}
	if gotLegacy.NotBeforeHeight != 0 || gotLegacy.NotBeforeBlockHash != "" {
		t.Fatalf("expected zero NotBefore on legacy provenance, got %+v", gotLegacy)
	}
	if !VerifyProvenanceSignature(data, legacyRaw, "") {
		t.Fatalf("legacy provenance signature failed")
	}

	// 2. Two-sided NotBefore bound with SignerEpoch == 0 (empty Slot 9 + Slot 10).
	tipHash := strings.Repeat("ab", 32)
	bounded := Provenance{
		Source:             "claude-code",
		Time:               1766400010,
		ModelID:            "nektar/local",
		SignerPub:          pubHex,
		NotBeforeHeight:    980100,
		NotBeforeBlockHash: tipHash,
	}
	sig, err := priv.Sign(ProvenanceDigest(data, bounded))
	if err != nil {
		t.Fatalf("sign bounded: %v", err)
	}
	bounded.Signature = sig.Serialize()
	boundedRaw := SerializeProvenance(bounded)
	gotBounded, err := ParseProvenance(boundedRaw)
	if err != nil {
		t.Fatalf("parse bounded (epoch=0): %v", err)
	}
	if gotBounded.NotBeforeHeight != 980100 || gotBounded.NotBeforeBlockHash != tipHash || gotBounded.SignerEpoch != 0 {
		t.Fatalf("unexpected bounded round-trip: %+v", gotBounded)
	}
	if !VerifyProvenanceSignature(data, boundedRaw, "") {
		t.Fatalf("bounded provenance signature failed")
	}
	if !VerifyHDP(data, boundedRaw, ComputeHDPV2(data, bounded)) {
		t.Fatalf("bounded HDP verification failed")
	}

	// Tampering NotBeforeHeight must invalidate signature + HDP.
	tampered := bounded
	tampered.NotBeforeHeight = 980101
	if VerifyProvenanceSignature(data, SerializeProvenance(tampered), "") {
		t.Fatalf("expected signature verification to reject tampered NotBeforeHeight")
	}

	// 3. Two-sided NotBefore bound WITH non-zero SignerEpoch (Slot 9 = 8 bytes + Slot 10).
	boundedEpoch := bounded
	boundedEpoch.SignerEpoch = 4
	boundedEpoch.Signature = nil
	sig2, err := priv.Sign(ProvenanceDigest(data, boundedEpoch))
	if err != nil {
		t.Fatalf("sign bounded epoch: %v", err)
	}
	boundedEpoch.Signature = sig2.Serialize()
	raw2 := SerializeProvenance(boundedEpoch)
	got2, err := ParseProvenance(raw2)
	if err != nil {
		t.Fatalf("parse bounded (epoch=4): %v", err)
	}
	if got2.SignerEpoch != 4 || got2.NotBeforeHeight != 980100 || got2.NotBeforeBlockHash != tipHash {
		t.Fatalf("unexpected epoch+bounds round-trip: %+v", got2)
	}
	if !bytes.Equal(SerializeProvenance(got2), raw2) {
		t.Fatalf("re-serialized bounded provenance drifted")
	}
}

func TestTraceEventSessionEndAndHumanApprovalRoundTrip(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())

	for i, kind := range []TraceEventKind{TraceEventSessionEnd, TraceEventHumanApproval} {
		id, err := NewTraceUUIDv7()
		if err != nil {
			t.Fatalf("uuidv7: %v", err)
		}
		ct := CanonicalTransition{
			Version:       1,
			Class:         RecordClassTrace,
			ID:            id,
			Space:         "work",
			SessionID:     "sess-probity",
			SessionSeq:    uint64(i + 1),
			Client:        "dock:claude-code",
			EventKind:     kind,
			PrevTraceHash: strings.Repeat("0", 64),
			InputDigest:   strings.Repeat("1", 64),
			OutputDigest:  strings.Repeat("2", 64),
			Summary:       string(kind),
			TimestampMS:   1766400000000 + int64(i),
			SignerPub:     pubHex,
		}
		if i > 0 {
			ct.PrevTraceHash = strings.Repeat("3", 64)
		}
		dig, err := UnsignedCanonicalTransitionDigest(ct)
		if err != nil {
			t.Fatalf("digest %s: %v", kind, err)
		}
		sig, err := priv.Sign(dig)
		if err != nil {
			t.Fatalf("sign %s: %v", kind, err)
		}
		ct.SignatureHex = hex.EncodeToString(sig.Serialize())
		raw, err := EncodeCanonicalTransitionCBOR(ct)
		if err != nil {
			t.Fatalf("encode %s: %v", kind, err)
		}
		got, err := DecodeCanonicalTransitionCBOR(raw)
		if err != nil {
			t.Fatalf("decode %s: %v", kind, err)
		}
		if got.EventKind != kind {
			t.Fatalf("eventKind mismatch: got %q want %q", got.EventKind, kind)
		}
	}
}
