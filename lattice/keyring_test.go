package lattice

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"
)

func TestGGMIntervalTreeEnforcesBothMinAndMaxEpochBounds(t *testing.T) {
	var master [32]byte
	copy(master[:], core.DSHA256([]byte("ggm-test-master-seed")))
	// Cover [10, 10000] across 64-bit epoch space!
	cover, err := CoverGGMEpochInterval(master, 10, 10_000)
	if err != nil {
		t.Fatalf("CoverGGMEpochInterval: %v", err)
	}
	// Verify O(log(Max-Min)) compactness: [10, 10000] MUST need <= 25 subtree seeds (actually ~16)!
	if len(cover) > 25 {
		t.Fatalf("expected compact O(log N) GGM cover, got %d seeds", len(cover))
	}
	// Every boundary and interior epoch MUST derive the exact same key as master!
	for _, ep := range []uint64{10, 11, 16, 255, 256, 4096, 9999, 10_000} {
		want, err := DeriveGGMEpochKey(master, "finance", ep)
		if err != nil {
			t.Fatalf("DeriveGGMEpochKey(%d): %v", ep, err)
		}
		got, ok, err := DeriveFromGGMCover(cover, "finance", ep)
		if err != nil || !ok {
			t.Fatalf("DeriveFromGGMCover(%d): ok=%v err=%v", ep, ok, err)
		}
		if got != want {
			t.Fatalf("epoch %d derived key mismatch", ep)
		}
	}
	// Both BEFORE MinEpoch (9, 0) AND AFTER MaxEpoch (10001, 20000, MaxUint64) MUST FAIL CLOSED!
	for _, badEp := range []uint64{0, 1, 9, 10_001, 20_000, ^uint64(0)} {
		if _, ok, err := DeriveFromGGMCover(cover, "finance", badEp); err != nil || ok {
			t.Fatalf("SECURITY FAILURE: epoch %d outside [10,10000] was derivable! ok=%v err=%v", badEp, ok, err)
		}
	}
}

func TestCLKAMathematicalKeyRingIsolationTierDomainAndEpoch(t *testing.T) {
	ctx := context.Background()
	rootKey := core.DSHA256([]byte("vault-root-secret"))
	mgr := NewManager(func(_ context.Context, shard string, epoch uint64) ([32]byte, error) {
		var out [32]byte
		copy(out[:], core.DSHA256(core.Concat(rootKey, []byte(shard), core.U64LE(epoch))))
		return out, nil
	})
	issuerPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	issuerPubHex := hex.EncodeToString(issuerPriv.PubKey().Compressed())
	signer := func(digest32 []byte) (string, string, error) {
		sig, sErr := issuerPriv.Sign(digest32)
		if sErr != nil {
			return "", "", sErr
		}
		return hex.EncodeToString(sig.Serialize()), issuerPubHex, nil
	}

	// Seal 4 ciphertexts across tiers (L0, L25, L80), domains (public, restricted), and epochs (1, 2, 3).
	sealAt := func(shard string, epoch uint64, level int, domain, text string) *SealedEnvelope {
		for mgr.CurrentEpoch(shard) < epoch {
			_, _ = mgr.RotateEpoch(shard)
		}
		var cid [32]byte
		copy(cid[:], core.DSHA256([]byte(text)))
		env, _, sErr := mgr.SealFragmentGGM(ctx, GGMSealInput{
			Shard:     shard,
			Level:     level,
			Domain:    domain,
			ContentID: cid,
			Plaintext: []byte(text),
		})
		if sErr != nil {
			t.Fatalf("SealFragmentGGM(%s e=%d L=%d d=%s): %v", shard, epoch, level, domain, sErr)
		}
		return env
	}

	envL0Ep1 := sealAt("finance", 1, 0, "default", `revoked("agent-bad")`)
	envL25Ep2 := sealAt("finance", 2, 25, "finance/public", `entity_role("alice", "approver")`)
	envL80Ep2 := sealAt("finance", 2, 80, "finance/restricted", `override_secret("alpha-99")`)
	envL25Ep3 := sealAt("finance", 3, 25, "finance/public", `entity_role("bob", "approver")`)

	// Issue Analyst KeyRing: finance, epochs [1..2] ONLY, tiers [0, 25] ONLY, domains [default, finance/public] ONLY.
	analystKR, err := mgr.IssueKeyRing(ctx, KeyRingRequest{
		PrincipalPubHex: "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		IssuedAt:        1700000000,
		Grants: []KeyRingGrantRequest{{
			Shard:          "finance",
			MinEpoch:       1,
			MaxEpoch:       2,
			AllowedTiers:   []int{0, 25},
			AllowedDomains: []string{"default", "finance/public"},
		}},
	}, signer)
	if err != nil {
		t.Fatalf("IssueKeyRing(analyst): %v", err)
	}
	if err := VerifyKeyRingSignature(analystKR, issuerPubHex); err != nil {
		t.Fatalf("VerifyKeyRingSignature(analyst): %v", err)
	}

	// Pure keyless OpenWithKeyRing (ZERO mgr / ZERO RootProvider):
	// 1. L0 epoch 1 -> DECRYPTS!
	if p, ok, err := OpenWithKeyRing(envL0Ep1, analystKR, nil); err != nil || !ok || !bytes.Equal(p, []byte(`revoked("agent-bad")`)) {
		t.Fatalf("analyst expected to open L0 ep1, got ok=%v err=%v plain=%q", ok, err, string(p))
	}
	// 2. L25 finance/public epoch 2 -> DECRYPTS!
	if p, ok, err := OpenWithKeyRing(envL25Ep2, analystKR, nil); err != nil || !ok || !bytes.Equal(p, []byte(`entity_role("alice", "approver")`)) {
		t.Fatalf("analyst expected to open L25 ep2, got ok=%v err=%v plain=%q", ok, err, string(p))
	}
	// 3. L80 finance/restricted epoch 2 -> MATHEMATICALLY IMPOSSIBLE TO DECRYPT!
	if _, ok, err := OpenWithKeyRing(envL80Ep2, analystKR, nil); err != nil || ok {
		t.Fatalf("SECURITY FAILURE: Analyst L25 KeyRing decrypted L80 restricted ciphertext! ok=%v err=%v", ok, err)
	}
	// 4. L25 finance/public epoch 3 (> MaxEpoch=2!) -> MATHEMATICALLY IMPOSSIBLE TO DECRYPT!
	if _, ok, err := OpenWithKeyRing(envL25Ep3, analystKR, nil); err != nil || ok {
		t.Fatalf("SECURITY FAILURE: Analyst [1..2] KeyRing decrypted epoch 3 ciphertext past MaxEpoch! ok=%v err=%v", ok, err)
	}

	// Tampered KeyRing Scope MUST fail signature check!
	tamperedKR := *analystKR
	tamperedKR.Scope.PrincipalPubHex = "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := VerifyKeyRingSignature(&tamperedKR, issuerPubHex); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyKeyRingSignature accepted tampered KeyRing scope!")
	}
}
