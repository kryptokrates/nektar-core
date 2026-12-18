package memengine

import (
	"context"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
)

func TestRecallMainIsolatesUnmergedBranchesAndCrossBranchSupersedes(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), Config{})
	if err != nil {
		t.Fatal(err)
	}

	const repo = "trip-branch-iso"
	r1, err := svc.Remember(ctx, RememberInput{
		Shard: repo,
		Path:  "plan.md",
		Text:  "Summer trip budget is 2000 CHF, dining limit is 500 CHF.",
	})
	if err != nil {
		t.Fatalf("commit main plan.md: %v", err)
	}
	if _, err := svc.CreateBranch(ctx, repo, "luxury-draft", "main"); err != nil {
		t.Fatalf("create luxury-draft: %v", err)
	}
	// Commit on luxury-draft WITH Supersedes: r1.Seq (just like Hermes did in T04!)
	if _, err := svc.Remember(ctx, RememberInput{
		Shard:      repo,
		Branch:     "luxury-draft",
		Path:       "plan.md",
		Text:       "Summer trip budget is 2000 CHF, dining limit is 1200 CHF, spa day 350 CHF.",
		Supersedes: r1.Seq,
	}); err != nil {
		t.Fatalf("commit luxury-draft plan.md: %v", err)
	}

	// 1. Recall on main (both bare and keyword query) MUST see ONLY 500 CHF, NEVER 1200 CHF!
	for _, q := range []string{"", "dining limit"} {
		gotMain, err := svc.Recall(ctx, RecallInput{
			Shard:                repo,
			Branch:               "main",
			Query:                q,
			AllowUnanchoredDraft: true,
		})
		if err != nil {
			t.Fatalf("recall main (q=%q): %v", q, err)
		}
		if len(gotMain) != 1 || !strings.Contains(gotMain[0].Text, "500 CHF") || strings.Contains(gotMain[0].Text, "1200 CHF") {
			t.Fatalf("recall main (q=%q) leaked or lost main state: %+v", q, gotMain)
		}
	}

	// 2. Recall on luxury-draft MUST see ONLY 1200 CHF!
	gotDraft, err := svc.Recall(ctx, RecallInput{
		Shard:                repo,
		Branch:               "luxury-draft",
		Query:                "dining limit",
		AllowUnanchoredDraft: true,
	})
	if err != nil {
		t.Fatalf("recall luxury-draft: %v", err)
	}
	if len(gotDraft) != 1 || !strings.Contains(gotDraft[0].Text, "1200 CHF") {
		t.Fatalf("recall luxury-draft unexpected: %+v", gotDraft)
	}

	// 3. Add packing.md on main and merge luxury-draft -> main, then branch splurge-plan (1800 CHF) unmerged.
	if _, err := svc.Remember(ctx, RememberInput{
		Shard:  repo,
		Branch: "main",
		Path:   "packing.md",
		Text:   "Packing list: hiking boots, sunglasses, rain jacket.",
	}); err != nil {
		t.Fatalf("commit packing.md: %v", err)
	}
	if _, err := svc.MergeBranchWithOptions(ctx, MergeBranchInput{
		Repo:         repo,
		SourceBranch: "luxury-draft",
		TargetBranch: "main",
	}); err != nil {
		t.Fatalf("merge luxury-draft -> main: %v", err)
	}
	if _, err := svc.CreateBranch(ctx, repo, "splurge-plan", "main"); err != nil {
		t.Fatalf("create splurge-plan: %v", err)
	}
	if _, err := svc.Remember(ctx, RememberInput{
		Shard:  repo,
		Branch: "splurge-plan",
		Path:   "plan.md",
		Text:   "Splurge dining limit is 1800 CHF.",
	}); err != nil {
		t.Fatalf("commit splurge-plan: %v", err)
	}

	// 4. Recall on main MUST see 1200 CHF + packing.md, and NEVER 500 CHF or 1800 CHF!
	afterMerge, err := svc.Recall(ctx, RecallInput{
		Shard:                repo,
		Branch:               "main",
		AllowUnanchoredDraft: true,
	})
	if err != nil {
		t.Fatalf("recall main after merge: %v", err)
	}
	joined := ""
	for _, it := range afterMerge {
		joined += it.Path + ":" + it.Text + "\n"
	}
	if !strings.Contains(joined, "1200 CHF") || !strings.Contains(joined, "hiking boots") {
		t.Fatalf("expected merged 1200 CHF + hiking boots on main, got:\n%s", joined)
	}
	if strings.Contains(joined, "1800 CHF") || strings.Contains(joined, "500 CHF") {
		t.Fatalf("unmerged splurge-plan or superseded 500 CHF leaked onto main:\n%s", joined)
	}
}
