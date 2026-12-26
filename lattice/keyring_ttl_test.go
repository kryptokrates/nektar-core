package lattice

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func TestIssueKeyRingDefaultBoundedTTLAndExpiry(t *testing.T) {
	ctx := context.Background()
	mgr := NewManager(testRootProvider("ttl-seed"))
	issuerKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	kr, err := mgr.IssueKeyRing(ctx, KeyRingRequest{
		Grants: []KeyRingGrantRequest{{
			Shard:          "personal",
			MinEpoch:       1,
			MaxEpoch:       2,
			AllowedTiers:   []int{0, 25},
			AllowedDomains: []string{DefaultDomain},
		}},
	}, testKeyRingSigner(issuerKey))
	if err != nil {
		t.Fatalf("IssueKeyRing: %v", err)
	}
	if kr.Scope.IssuedAt <= 0 {
		t.Fatalf("expected IssueKeyRing to populate IssuedAt > 0, got %d", kr.Scope.IssuedAt)
	}
	if kr.Scope.ExpiresAt != kr.Scope.IssuedAt+DefaultKeyRingTTLSeconds {
		t.Fatalf("expected default 30d ExpiresAt=%d, got %d", kr.Scope.IssuedAt+DefaultKeyRingTTLSeconds, kr.Scope.ExpiresAt)
	}
	if err := VerifyKeyRingSignatureAt(kr, "", kr.Scope.IssuedAt+1); err != nil {
		t.Fatalf("expected KeyRing valid within default TTL: %v", err)
	}
	if err := VerifyKeyRingSignatureAt(kr, "", kr.Scope.ExpiresAt+1); err == nil {
		t.Fatal("expected KeyRing to fail closed after default TTL expiry")
	}
	if err := VerifyKeyRingSignatureAt(kr, "", 1231071305); err != nil {
		t.Fatalf("expected currently-valid KeyRing to support historical anchor replay: %v", err)
	}
	kr.Scope.IssuedAt = time.Now().Unix() + 7200
	futRoot, rErr := ComputeClearanceRoot(kr.Scope)
	if rErr != nil {
		t.Fatal(rErr)
	}
	kr.ClearanceRoot = futRoot
	digest, _ := hex.DecodeString(futRoot)
	kr.SignatureHex, kr.IssuerPubHex, err = testKeyRingSigner(issuerKey)(digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyKeyRingSignatureAt(kr, "", time.Now().Unix()); err == nil {
		t.Fatal("expected future-issued KeyRing (issuedAt > wallNow+300) to fail closed")
	}
	if _, err := mgr.IssueKeyRing(ctx, KeyRingRequest{
		IssuedAt: time.Now().Unix() + 7200,
		Grants:   []KeyRingGrantRequest{{Shard: "personal", MinEpoch: 1, MaxEpoch: 2, AllowedTiers: []int{0}}},
	}, testKeyRingSigner(issuerKey)); err == nil {
		t.Fatal("expected IssueKeyRing to reject future issuedAt > now+300")
	}
	if _, err := mgr.IssueKeyRing(ctx, KeyRingRequest{
		IssuedAt:  1000,
		ExpiresAt: 500,
		Grants:    []KeyRingGrantRequest{{Shard: "personal", MinEpoch: 1, MaxEpoch: 2, AllowedTiers: []int{0}}},
	}, testKeyRingSigner(issuerKey)); err == nil {
		t.Fatal("expected IssueKeyRing to reject expiresAt < issuedAt")
	}
}
