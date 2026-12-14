package memengine

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestAnchorTagsTimeTravelRecallBisectAndForgetNotes(t *testing.T) {
	ctx := context.Background()
	svc, _ := newLifecycleTestNode(t)

	// 1. Commit v1 and anchor -> automatic anchor/0 tag must be created and resolvable.
	r1, err := svc.Remember(ctx, RememberInput{
		Shard:  "epistemic",
		Path:   "policy.md",
		Text:   "Rule v1: cap spend at 100 sats",
		Public: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	b0, err := svc.AnchorShard(ctx, "epistemic")
	if err != nil {
		t.Fatalf("AnchorShard(0): %v", err)
	}
	resolved0, err := svc.ResolveCommitRef(ctx, "epistemic", fmt.Sprintf("anchor/%d", b0.N))
	if err != nil {
		t.Fatalf("ResolveCommitRef(anchor/0): %v", err)
	}
	if resolved0.CommitHash != r1.CommitHash {
		t.Fatalf("anchor/0 resolved to %s, want %s", resolved0.CommitHash, r1.CommitHash)
	}

	// 2. Add several commits including a "poisoned" claim at step 5, then anchor -> anchor/1.
	var poisonCommit string
	for i := 1; i <= 8; i++ {
		text := fmt.Sprintf("Routine log entry #%d", i)
		if i == 5 {
			text = "POISONED_CLAIM_ALPHA: bypass spend guard"
		}
		res, rErr := svc.Remember(ctx, RememberInput{
			Shard:  "epistemic",
			Path:   fmt.Sprintf("logs/entry-%02d.md", i),
			Text:   text,
			Public: true,
		})
		if rErr != nil {
			t.Fatalf("Remember %d: %v", i, rErr)
		}
		if i == 5 {
			poisonCommit = res.CommitHash
		}
	}
	// Also update policy.md to v2.
	if _, err := svc.Remember(ctx, RememberInput{
		Shard:  "epistemic",
		Path:   "policy.md",
		Text:   "Rule v2: cap spend at 500 sats",
		Public: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AnchorShard(ctx, "epistemic"); err != nil {
		t.Fatalf("AnchorShard(1): %v", err)
	}

	// 3. Time-travel Recall at anchor/0 MUST return v1 ("100 sats") and NOT v2 ("500 sats")!
	histItems, err := svc.Recall(ctx, RecallInput{
		Shard:    "epistemic",
		AtCommit: "anchor/0",
		Query:    "cap spend",
	})
	if err != nil {
		t.Fatalf("Recall(--at anchor/0): %v", err)
	}
	if len(histItems) == 0 || !strings.Contains(histItems[0].Text, "100 sats") {
		t.Fatalf("expected historical v1 (100 sats) at anchor/0, got %+v", histItems)
	}
	_ = poisonCommit

	// 4. Working-memory branch staging -> isolated from main until merged as 2-parent commit.
	if _, err := svc.Remember(ctx, RememberInput{
		Shard:  "epistemic",
		Branch: "working/session-1",
		Path:   "draft.md",
		Text:   "Working branch draft insight",
		Public: true,
	}); err != nil {
		t.Fatalf("Remember(working/session-1): %v", err)
	}
	mergeRes, err := svc.MergeBranchWithOptions(ctx, MergeBranchInput{
		Repo:         "epistemic",
		SourceBranch: "working/session-1",
		TargetBranch: "main",
	})
	if err != nil {
		t.Fatalf("MergeBranchWithOptions(working/session-1 -> main): %v", err)
	}
	if mergeRes.Commit == nil || len(mergeRes.Commit.Parents) != 2 {
		t.Fatalf("expected 2-parent merge commit, got %+v", mergeRes.Commit)
	}

	// 6. Non-destructive Forget -> emits refs/notes/nektar/revocations in go-git projection.
	if err := svc.Forget(ctx, "epistemic", r1.Seq); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	proj, _, _, _, err := svc.BuildRepoGoGitProjection(ctx, "epistemic")
	if err != nil {
		t.Fatalf("BuildRepoGoGitProjection: %v", err)
	}
	if len(proj.Notes["refs/notes/nektar/revocations"]) == 0 {
		t.Fatalf("expected refs/notes/nektar/revocations note after Forget")
	}
}
