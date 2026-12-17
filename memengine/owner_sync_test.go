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

func TestOwnerSyncFastForwardAndConcurrentMergeConvergeWithZeroPingPong(t *testing.T) {
	ctx := context.Background()
	svcA, _ := newTestMemoryService(t)
	svcB, _ := newTestMemoryService(t)
	svcC, _ := newTestMemoryService(t)

	const shard = "converge-book"

	commitNote := func(svc *Service, path, text string) string {
		t.Helper()
		if _, err := svc.Remember(ctx, RememberInput{
			Shard:     shard,
			Path:      path,
			MediaType: "application/json",
			Text:      text,
			Source:    "lawbook",
			Level:     25,
			Class:     "lawbook_fact",
			Domain:    "default",
			UseGGM:    true,
		}); err != nil {
			t.Fatalf("Remember %s: %v", path, err)
		}
		br, err := svc.DB().GetMemBranch(shard, "main")
		if err != nil || br.HeadCommit == "" {
			t.Fatalf("GetMemBranch after %s: %v", path, err)
		}
		return br.HeadCommit
	}

	syncOneWay := func(src, dst *Service, since string) *CapsuleImportResult {
		t.Helper()
		_, domains, raw, err := src.ExportOwnerSyncCapsule(ctx, shard, "main", since)
		if err != nil {
			t.Fatalf("ExportOwnerSyncCapsule(since=%q): %v", since, err)
		}
		imp, err := dst.ImportOwnerSyncCapsule(ctx, raw, shard, domains)
		if err != nil {
			t.Fatalf("ImportOwnerSyncCapsule: %v", err)
		}
		if imp.QuarantineBranch != "" {
			t.Fatalf("unexpected quarantine branch %q", imp.QuarantineBranch)
		}
		return imp
	}

	headOf := func(svc *Service) string {
		t.Helper()
		br, err := svc.DB().GetMemBranch(shard, "main")
		if err != nil {
			t.Fatalf("GetMemBranch: %v", err)
		}
		return br.HeadCommit
	}

	// 1. Fresh fast-forward A -> B (distinct BSV wallets): exact same HeadCommit, B keeps own GenesisShardID, zero fork/* branches.
	c1 := commitNote(svcA, "facts/f1.json", `{"atoms":["fact_one(\"a\")"]}`)
	syncOneWay(svcA, svcB, "")
	if got := headOf(svcB); got != c1 {
		t.Fatalf("expected B to fast-forward directly to %s, got %s", c1, got)
	}
	brA, _ := svcA.DB().GetMemBranch(shard, "main")
	brB, _ := svcB.DB().GetMemBranch(shard, "main")
	if brB.GenesisShardID == "" || brB.GenesisShardID == brA.GenesisShardID {
		t.Fatalf("expected B to preserve its own distinct local GenesisShardID (A=%s, B=%s)", brA.GenesisShardID, brB.GenesisShardID)
	}
	if branchesB, _ := svcB.DB().ListMemBranches(shard); len(branchesB) != 1 {
		t.Fatalf("expected only 'main' branch on B after fast-forward, got %+v", branchesB)
	}

	// 2. Bidirectional incremental fast-forward B -> A: exact same HeadCommit, zero merge commits.
	c2 := commitNote(svcB, "facts/f2.json", `{"atoms":["fact_two(\"b\")"]}`)
	syncOneWay(svcB, svcA, c1)
	if got := headOf(svcA); got != c2 {
		t.Fatalf("expected A to fast-forward directly to %s, got %s", c2, got)
	}

	// 3. True concurrent offline divergence (non-overlapping paths): B merges ONCE -> A fast-forwards directly to M!
	c3A := commitNote(svcA, "facts/f3a.json", `{"atoms":["fact_three(\"a\")"]}`)
	c3B := commitNote(svcB, "facts/f3b.json", `{"atoms":["fact_three(\"b\")"]}`)
	syncOneWay(svcA, svcB, c2)
	m1 := headOf(svcB)
	if m1 == c3A || m1 == c3B {
		t.Fatalf("expected 3-way merge commit on B, got %s", m1)
	}
	syncOneWay(svcB, svcA, c2)
	if got := headOf(svcA); got != m1 {
		t.Fatalf("expected A to fast-forward directly to B's merge commit %s, got %s", m1, got)
	}
	// Verify zero synthetic capsule-merge fragments were injected!
	fragsA, _ := svcA.DB().ListFragments(shard)
	fragsB, _ := svcB.DB().ListFragments(shard)
	if len(fragsA) != 4 || len(fragsB) != 4 {
		t.Fatalf("expected exactly 4 real fragments on both A and B (zero synthetic merge fragments), got A=%d B=%d", len(fragsA), len(fragsB))
	}

	// 4. Simultaneous symmetric lockstep merge race: BOTH A and B concurrently create distinct merge commits M_A != M_B
	//    over the exact same merged tree. Exchanging M_A and M_B MUST converge to max(M_A, M_B) in ONE step with ZERO new merge commits!
	_ = commitNote(svcA, "facts/f4a.json", `{"atoms":["fact_four(\"a\")"]}`)
	_ = commitNote(svcB, "facts/f4b.json", `{"atoms":["fact_four(\"b\")"]}`)
	_, domA4, rawA4, err := svcA.ExportOwnerSyncCapsule(ctx, shard, "main", m1)
	if err != nil {
		t.Fatalf("export A4: %v", err)
	}
	_, domB4, rawB4, err := svcB.ExportOwnerSyncCapsule(ctx, shard, "main", m1)
	if err != nil {
		t.Fatalf("export B4: %v", err)
	}
	if _, err := svcB.ImportOwnerSyncCapsule(ctx, rawA4, shard, domA4); err != nil {
		t.Fatalf("B import A4: %v", err)
	}
	if _, err := svcA.ImportOwnerSyncCapsule(ctx, rawB4, shard, domB4); err != nil {
		t.Fatalf("A import B4: %v", err)
	}
	mA := headOf(svcA)
	mB := headOf(svcB)
	if mA == mB {
		t.Fatalf("expected distinct simultaneous merge commits M_A != M_B, both=%s", mA)
	}
	wantWinner := mA
	if strings.Compare(mB, mA) > 0 {
		wantWinner = mB
	}
	// Export both simultaneous merge commits BEFORE importing either (worst-case lockstep race!).
	_, domMA, rawMA, err := svcA.ExportOwnerSyncCapsule(ctx, shard, "main", m1)
	if err != nil {
		t.Fatalf("export MA: %v", err)
	}
	_, domMB, rawMB, err := svcB.ExportOwnerSyncCapsule(ctx, shard, "main", m1)
	if err != nil {
		t.Fatalf("export MB: %v", err)
	}
	if _, err := svcB.ImportOwnerSyncCapsule(ctx, rawMA, shard, domMA); err != nil {
		t.Fatalf("B import MA: %v", err)
	}
	if _, err := svcA.ImportOwnerSyncCapsule(ctx, rawMB, shard, domMB); err != nil {
		t.Fatalf("A import MB: %v", err)
	}
	if headOf(svcA) != wantWinner || headOf(svcB) != wantWinner {
		t.Fatalf("symmetric lockstep race failed to converge cleanly to %s: A=%s B=%s", wantWinner, headOf(svcA), headOf(svcB))
	}

	// 5. 3rd device C joins fresh from Device B full export and verifies the entire multi-author merged DAG offline!
	syncOneWay(svcB, svcC, "")
	if got := headOf(svcC); got != wantWinner {
		t.Fatalf("expected fresh 3rd device C to converge onto %s, got %s", wantWinner, got)
	}
	if fragsC, _ := svcC.DB().ListFragments(shard); len(fragsC) != 6 {
		t.Fatalf("expected 6 real fragments on C, got %d", len(fragsC))
	}
}
