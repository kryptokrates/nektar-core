package protocol

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/merkle"
)

func TestCanonicalAssertionHashAndMPEProofs(t *testing.T) {
	a1 := NormalizeAssertion(CanonicalAssertion{
		Index:      0,
		Subject:    "Alice",
		Predicate:  "favorite_phone",
		Object:     "iPhone 17",
		ObjectType: "smartphone",
		Polarity:   "affirmative",
		Qualifiers: []AssertionQualifier{
			{Key: "unless", Value: "disputed"},
			{Key: "policy", Value: "v2.3"},
		},
		EvidenceRef: "prefs#1#0",
	})
	a2 := NormalizeAssertion(CanonicalAssertion{
		Index:      0,
		Subject:    "  Alice ",
		Predicate:  "FAVORITE_PHONE",
		Object:     "iPhone 17",
		ObjectType: "SMARTPHONE",
		Polarity:   "affirmative",
		Qualifiers: []AssertionQualifier{
			{Key: "policy", Value: "v2.3"},
			{Key: "unless", Value: "disputed"},
		},
		EvidenceRef: "imported-prefs#9#0",
	})
	if a1.AssertionHash == "" || a1.AssertionHash != a2.AssertionHash {
		t.Fatalf("expected deterministic qualifier-sorted hash independent of EvidenceRef: %q vs %q", a1.AssertionHash, a2.AssertionHash)
	}

	// Mutating ObjectType ("smartphone" -> "vehicle") or Object ("iPhone 17" -> "iPhone 16") MUST change AssertionHash.
	tamperedType := a1
	tamperedType.ObjectType = "vehicle"
	if ComputeAssertionHash(tamperedType) == a1.AssertionHash {
		t.Fatalf("expected ObjectType mutation to change AssertionHash")
	}

	// Public MPE leaf encoding + verification
	pubVal, err := EncodeMPEAssertionValue(a1, false, nil, nil)
	if err != nil {
		t.Fatalf("EncodeMPEAssertionValue public: %v", err)
	}
	if err := VerifyDisclosedAssertionField(merkle.DisclosedField{Key: MPEAssertionKey(0), Value: pubVal}, a1, ""); err != nil {
		t.Fatalf("VerifyDisclosedAssertionField public: %v", err)
	}
	if err := VerifyDisclosedAssertionField(merkle.DisclosedField{Key: MPEAssertionKey(0), Value: pubVal}, tamperedType, ""); err == nil {
		t.Fatalf("expected tampered ObjectType to fail public MPE assertion verification")
	}

	// Private PRF-blinded MPE leaf encoding + verification (zero plaintext in leaf bytes)
	secretData := []byte("Alice's favourite phone is the iPhone 17.")
	hdp := []byte("hdp-root-bytes")
	privVal, err := EncodeMPEAssertionValue(a1, true, secretData, hdp)
	if err != nil {
		t.Fatalf("EncodeMPEAssertionValue private: %v", err)
	}
	if strings.Contains(strings.ToLower(string(privVal)), "iphone") || strings.Contains(strings.ToLower(string(privVal)), "smartphone") {
		t.Fatalf("private MPE assertion leaf leaked plaintext metadata: %s", string(privVal))
	}
	tok := DeriveClaimBlindingToken(secretData, hdp, 0)
	tokHex := hex.EncodeToString(tok[:])
	if err := VerifyDisclosedAssertionField(merkle.DisclosedField{Key: MPEAssertionKey(0), Value: privVal}, a1, tokHex); err != nil {
		t.Fatalf("VerifyDisclosedAssertionField private: %v", err)
	}
	if err := VerifyDisclosedAssertionField(merkle.DisclosedField{Key: MPEAssertionKey(0), Value: privVal}, tamperedType, tokHex); err == nil {
		t.Fatalf("expected tampered ObjectType to fail private MPE assertion verification")
	}
}
