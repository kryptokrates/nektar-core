package receipt

import (
	"bytes"
	"strings"
	"testing"
)

func TestProofCardBundleURLRoundTrip(t *testing.T) {
	sampleJSON := []byte(`{"v":1,"receiptToken":"nektarr1.test","receipt":{"answer":"PROVEN: can_spend(\"agent-1\",\"eur\",4500)"}}`)
	link, err := EncodeProofCardBundleURL("", sampleJSON)
	if err != nil {
		t.Fatalf("EncodeProofCardBundleURL: %v", err)
	}
	if !strings.HasPrefix(link, DefaultVerifyPortalURL+"#bundle=") {
		t.Fatalf("unexpected link prefix: %s", link)
	}
	got, err := DecodeProofCardBundleFragment(link)
	if err != nil {
		t.Fatalf("DecodeProofCardBundleFragment: %v", err)
	}
	if !bytes.Equal(got, sampleJSON) {
		t.Fatalf("round-trip mismatch:\ngot:  %s\nwant: %s", got, sampleJSON)
	}
}

func TestProofCardArchiveURLRoundTripAndSizeGuard(t *testing.T) {
	fakeZip := append([]byte("PK\x03\x04"), bytes.Repeat([]byte("nektar-work-capsule"), 20)...)
	link, err := EncodeProofCardArchiveURL("https://example.local/proof/", fakeZip)
	if err != nil {
		t.Fatalf("EncodeProofCardArchiveURL: %v", err)
	}
	if !strings.HasPrefix(link, "https://example.local/proof#archive=") {
		t.Fatalf("unexpected archive link: %s", link)
	}
	got, err := DecodeProofCardArchiveFragment(link)
	if err != nil {
		t.Fatalf("DecodeProofCardArchiveFragment: %v", err)
	}
	if !bytes.Equal(got, fakeZip) {
		t.Fatalf("archive round-trip mismatch")
	}

	oversized := bytes.Repeat([]byte{0x42}, MaxShareableURLPayloadBytes+1)
	if _, err := EncodeProofCardArchiveURL("", oversized); err == nil {
		t.Fatalf("expected ErrProofLinkTooLarge for oversized archive")
	}
}
