package memengine

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestOwnerSyncFilteredExcludesTier80ByDefaultAndRejectsForcedInboundL80(t *testing.T) {
	ctx := context.Background()
	svcA, _ := newTestMemoryService(t)
	svcB, _ := newTestMemoryService(t)

	const shard = "daily-memory"
	for _, tc := range []struct {
		level int
		path  string
		text  string
	}{
		{0, "notes/public.md", "Public standing rule: use pure Go without CGO."},
		{25, "notes/working.md", "Working Memory fix: HandleStripeWebhook deduplicates event.id."},
		{80, "notes/locked.md", "Locked Vault secret: private payroll escrow routing instructions."},
	} {
		if _, err := svcA.Remember(ctx, RememberInput{
			Shard:     shard,
			Path:      tc.path,
			MediaType: "text/markdown",
			Text:      tc.text,
			Source:    "owner",
			Level:     tc.level,
			Class:     "note",
			Domain:    "default",
			UseGGM:    true,
		}); err != nil {
			t.Fatalf("Remember L%d: %v", tc.level, err)
		}
	}

	// 1. Default maxLevel=79 exports Public (0) + Working Memory (25) only; Level-80 Locked Vault stays local!
	expDefault, domDefault, rawDefault, err := svcA.ExportOwnerSyncCapsuleFiltered(ctx, shard, "main", "", 79)
	if err != nil {
		t.Fatalf("ExportOwnerSyncCapsuleFiltered(79): %v", err)
	}
	if expDefault.CommitCount != 3 || len(rawDefault) == 0 {
		t.Fatalf("unexpected filtered export summary: %+v", expDefault)
	}
	if strings.Contains(string(rawDefault), "payroll escrow") {
		t.Fatal("Locked Vault L80 plaintext leaked into maxLevel=79 sync capsule!")
	}

	impDefault, err := svcB.ImportOwnerSyncCapsuleFiltered(ctx, rawDefault, shard, domDefault, 79)
	if err != nil {
		t.Fatalf("ImportOwnerSyncCapsuleFiltered(79): %v", err)
	}
	if impDefault.ImportedFrags != 2 {
		t.Fatalf("expected exactly 2 fragments (L0 + L25) imported on Device B, got %d", impDefault.ImportedFrags)
	}
	fragsB, err := svcB.DB().ListFragments(shard)
	if err != nil {
		t.Fatalf("ListFragments B: %v", err)
	}
	for _, f := range fragsB {
		if f.Level >= 80 {
			t.Fatalf("unexpected Level-%d fragment imported under maxLevel=79", f.Level)
		}
	}

	// 2. Defense-in-depth: if a peer sends a full maxLevel=100 capsule containing L80, a device with maxLevel=79 rejects it!
	_, domFull, rawFull, err := svcA.ExportOwnerSyncCapsuleFiltered(ctx, shard, "main", "", 100)
	if err != nil {
		t.Fatalf("ExportOwnerSyncCapsuleFiltered(100): %v", err)
	}
	svcC, _ := newTestMemoryService(t)
	if _, err := svcC.ImportOwnerSyncCapsuleFiltered(ctx, rawFull, shard, domFull, 79); err == nil {
		t.Fatal("expected ImportOwnerSyncCapsuleFiltered(79) to fail closed on inbound Level-80 fragment")
	}
	// When Device C explicitly opts in (maxLevel=100), all 3 fragments import and re-seal cleanly.
	impOptIn, err := svcC.ImportOwnerSyncCapsuleFiltered(ctx, rawFull, shard, domFull, 100)
	if err != nil || impOptIn.ImportedFrags != 3 {
		t.Fatalf("expected opt-in maxLevel=100 import of 3 fragments, got res=%+v err=%v", impOptIn, err)
	}
}

func TestSplitIdentifierTokensCamelCaseAcronymsAndDigits(t *testing.T) {
	got := SplitIdentifierTokens("VerifySessionCookie BRC105Handler snake_case_retries JWTCookies")
	for _, want := range []string{
		"verifysessioncookie", "verify", "session", "cookie",
		"brc105handler", "brc", "105", "handler",
		"snake", "case", "retries", "retry",
		"jwtcookies", "jwt", "cookies",
	} {
		if !slices.Contains(got, want) {
			t.Fatalf("expected token %q in %v", want, got)
		}
	}

	// Verify Engine.Recall matches natural-language sub-tokens against PascalCase identifier notes!
	ctx := context.Background()
	svc, _ := newTestMemoryService(t)
	if _, err := svc.Remember(ctx, RememberInput{
		Shard:  "code-notes",
		Path:   "memory/auth.md",
		Text:   "Fixed rotating clock-skew validation inside VerifySessionCookie.",
		Source: "owner",
		Level:  25,
		Class:  "note",
		UseGGM: true,
	}); err != nil {
		t.Fatalf("Remember: %v", err)
	}
	hits, err := svc.Recall(ctx, RecallInput{
		Shard:                "code-notes",
		Query:                "session cookie validation",
		AllowUnanchoredDraft: true,
	})
	if err != nil || len(hits) != 1 {
		t.Fatalf("expected Engine.Recall to match PascalCase VerifySessionCookie via 'session cookie', got len=%d err=%v", len(hits), err)
	}
}
