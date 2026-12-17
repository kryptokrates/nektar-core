package memengine

import (
	"context"
	"strings"
	"testing"
)

func TestOwnerSyncCapsuleRoundTripPreservesTier80ZeroPlaintext(t *testing.T) {
	ctx := context.Background()
	svcA, _ := newTestMemoryService(t)
	svcB, _ := newTestMemoryService(t)

	// Device A commits L0, L25, and L80 (strictly private!) fragments sealed under SchemeV4GGM.
	for _, tc := range []struct {
		level int
		path  string
		text  string
	}{
		{0, "facts/tier_0_a.json", `{"atoms":["banned_item(\"doping\")"]}`},
		{25, "facts/tier_25_a.json", `{"atoms":["normal_budget(\"semir\", 3000)"]}`},
		{80, "facts/tier_80_a.json", `{"atoms":["emergency_budget(\"semir\", 100000)"]}`},
	} {
		if _, err := svcA.Remember(ctx, RememberInput{
			Shard:     "semir-trail",
			Path:      tc.path,
			MediaType: "application/json",
			Text:      tc.text,
			Source:    "lawbook",
			Level:     tc.level,
			Class:     "lawbook_fact",
			Domain:    "default",
			UseGGM:    true,
		}); err != nil {
			t.Fatalf("Remember L%d: %v", tc.level, err)
		}
	}

	expRes, domains, raw, err := svcA.ExportOwnerSyncCapsule(ctx, "semir-trail", "main", "")
	if err != nil {
		t.Fatalf("ExportOwnerSyncCapsule: %v", err)
	}
	if expRes.CommitCount != 3 || len(raw) == 0 {
		t.Fatalf("unexpected export result: %+v", expRes)
	}

	// Device B (completely separate BSV wallet!) imports and re-seals under Device B's CLKA GGM keys.
	impRes, err := svcB.ImportOwnerSyncCapsule(ctx, raw, "semir-trail", domains)
	if err != nil {
		t.Fatalf("ImportOwnerSyncCapsule: %v", err)
	}
	if impRes.ImportedFrags != 3 || impRes.QuarantineBranch != "" {
		t.Fatalf("unexpected import result: %+v", impRes)
	}

	// Verify zero plaintext at rest on Device B AND full owner readability of L0/L25/L80 via Device B's lattice!
	fragsB, err := svcB.DB().ListFragments("semir-trail")
	if err != nil {
		t.Fatalf("ListFragments B: %v", err)
	}
	if len(fragsB) != 3 {
		t.Fatalf("expected 3 fragments on B, got %d", len(fragsB))
	}
	seenL80 := false
	openOpts := openPlaintextOpts{principal: ownerPrincipal(), callerPub: svcB.Chain().IdentityPubHex()}
	for _, f := range fragsB {
		if len(f.Data) != 0 {
			t.Fatalf("plaintext leaked to SQLite at rest on Device B for seq=%d L%d", f.Seq, f.Level)
		}
		if f.Tainted {
			t.Fatalf("owner sync fragment seq=%d must not be marked tainted", f.Seq)
		}
		if f.LatticeEpoch == 0 || len(f.KeyedMeta) == 0 {
			t.Fatalf("fragment seq=%d was not re-sealed under Device B CLKA GGM", f.Seq)
		}
		plain, ok := svcB.openFragmentPlaintext(ctx, f, openOpts)
		if !ok || len(plain) == 0 {
			t.Fatalf("Device B failed to unlock re-sealed fragment seq=%d L%d", f.Seq, f.Level)
		}
		if f.Level == 80 && strings.Contains(string(plain), "emergency_budget") {
			seenL80 = true
		}
	}
	if !seenL80 {
		t.Fatal("expected Device B to decrypt re-sealed Tier-80 emergency_budget fragment")
	}
}
