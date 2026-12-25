package core

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func TestRedactableSegmentMerkleSignaturesAndTamperFailClosed(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())

	// Construct synthetic secret dynamically (GH013 hygiene).
	dynSecret := "sk-" + "proj-" + strings.Repeat("Z9x8W7v6", 4)
	rawMD := []byte("# Auth Architecture\n\nPublic overview of token validation.\n\n[!LOCK]API_TOKEN=" + dynSecret + "[/!LOCK]\n\nWorking summary safe for teammates.\n")

	var nonceSeed [32]byte
	copy(nonceSeed[:], SHA256([]byte("test-frag-nonce-seed")))

	segPayload, segRoot, err := BuildSegmentedPayload(rawMD, AccessZoneWorkingMemory, nonceSeed)
	if err != nil {
		t.Fatalf("BuildSegmentedPayload: %v", err)
	}
	if len(segPayload.Segments) != 4 {
		t.Fatalf("expected 4 segments (heading, para1, [!LOCK], para2), got %d", len(segPayload.Segments))
	}
	// Lossless round-trip check before redaction.
	var joined []byte
	for _, s := range segPayload.Segments {
		joined = append(joined, s.Text...)
	}
	if !bytes.Equal(joined, rawMD) {
		t.Fatal("SplitMarkdownSegments was not byte-for-byte lossless")
	}

	fullWire, err := EncodeSegmentedPayload(segPayload)
	if err != nil {
		t.Fatal(err)
	}

	// Sign Provenance once with SegmentRoot committed in odd CBOR key 1.
	prov := Provenance{
		Source:      "owner",
		Time:        1700000123,
		ModelID:     "nektar-test",
		SignerPub:   pubHex,
		SegmentRoot: hex.EncodeToString(segRoot[:]),
	}
	dig := ProvenanceDigest(fullWire, prov)
	sig, err := priv.Sign(dig)
	if err != nil {
		t.Fatal(err)
	}
	prov.Signature = sig.Serialize()
	provBytes, err := SerializeProvenanceChecked(prov)
	if err != nil {
		t.Fatalf("SerializeProvenanceChecked: %v", err)
	}
	hdp := ComputeHDPV2(fullWire, prov)
	anchorLeaf := ComputeLeaf(Fragment{
		Data:          fullWire,
		Provenance:    prov,
		HDP:           hdp,
		MPERoot:       SHA256([]byte("mpe")),
		ContentSHA256: segRoot[:],
		RecordClass:   "fact",
		Level:         int(AccessZoneWorkingMemory),
	})

	// Export with maxZone=25 (< 80): strips [!LOCK] (zone 80) text + blinding salt, leaving 32B StubDigest.
	redactedPayload, err := RedactSegmentedPayloadAboveZone(segPayload, AccessZoneWorkingMemory)
	if err != nil {
		t.Fatalf("RedactSegmentedPayloadAboveZone: %v", err)
	}
	redactedWire, err := EncodeSegmentedPayload(redactedPayload)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(redactedWire, []byte(dynSecret)) || bytes.Contains(redactedWire, []byte("API_TOKEN")) {
		t.Fatal("SECURITY FAILURE: redacted wire payload leaked [!LOCK] secret text")
	}
	if redactedPayload.Segments[2].SaltHex != "" || !redactedPayload.Segments[2].Redacted || len(redactedPayload.Segments[2].StubDigest) != 64 {
		t.Fatalf("expected segment[2] stripped to 32B StubDigest, got %+v", redactedPayload.Segments[2])
	}

	// Untouched original author signature, HDP, and BSV NektarAnchor Leaf MUST verify offline!
	if !VerifyHDP(redactedWire, provBytes, hdp) {
		t.Fatal("expected VerifyHDP to pass on [LOCK]-redacted payload with untouched author signature")
	}
	rebuiltLeaf := ComputeLeaf(Fragment{
		Data:          redactedWire,
		Provenance:    prov,
		HDP:           hdp,
		MPERoot:       SHA256([]byte("mpe")),
		ContentSHA256: segRoot[:],
		RecordClass:   "fact",
		Level:         int(AccessZoneWorkingMemory),
	})
	if !EqualBytes(anchorLeaf, rebuiltLeaf) {
		t.Fatal("expected BSV NektarAnchor Leaf to remain 100% identical after [!LOCK] redaction")
	}

	// Adversarial Case 1: Flip 1 byte of a disclosed paragraph -> MUST fail closed!
	tamperedPara := redactedPayload
	tamperedPara.Segments = append([]RedactableSegment(nil), redactedPayload.Segments...)
	cpText := append([]byte(nil), tamperedPara.Segments[0].Text...)
	cpText[0] ^= 0x01
	tamperedPara.Segments[0].Text = cpText
	badParaWire, _ := EncodeSegmentedPayload(tamperedPara)
	if VerifyHDP(badParaWire, provBytes, hdp) {
		t.Fatal("SECURITY FAILURE: VerifyHDP accepted 1-byte tampered disclosed paragraph")
	}

	// Adversarial Case 2: Flip 1 hex nibble of redacted StubDigest -> MUST fail closed!
	tamperedStub := redactedPayload
	tamperedStub.Segments = append([]RedactableSegment(nil), redactedPayload.Segments...)
	origStub := tamperedStub.Segments[2].StubDigest
	flipChar := "0"
	if origStub[0] == '0' {
		flipChar = "1"
	}
	tamperedStub.Segments[2].StubDigest = flipChar + origStub[1:]
	badStubWire, _ := EncodeSegmentedPayload(tamperedStub)
	if VerifyHDP(badStubWire, provBytes, hdp) {
		t.Fatal("SECURITY FAILURE: VerifyHDP accepted 1-byte tampered StubDigest")
	}
}
