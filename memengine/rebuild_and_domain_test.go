package memengine

import (
	"context"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

func TestFirstClassDomainAndRebuildMemRepoProjection(t *testing.T) {
	ctx := context.Background()
	svc := newTestMemoryForChain(t)

	// 1. First-class Domain persisted directly on fragments.domain (Public + Working Memory).
	r1, err := svc.Remember(ctx, RememberInput{
		Shard: "dom-rebuild", Path: "a.md", Text: "Shared body text for fragment A.", Domain: "legal", Public: true,
	})
	if err != nil {
		t.Fatalf("Remember r1: %v", err)
	}
	r2, err := svc.Remember(ctx, RememberInput{
		Shard: "dom-rebuild", Path: "b.md", Text: "Shared body text for fragment B.", Domain: "finance", Level: 25,
		Refines: []core.RefinementEdge{{Kind: core.RefinementRefines, TargetShard: "dom-rebuild", TargetSeq: r1.Seq, TargetHDP: r1.HDP, TargetLeaf: r1.Leaf}},
	})
	if err != nil {
		t.Fatalf("Remember r2: %v", err)
	}
	f1, err := svc.db.GetFragment("dom-rebuild", r1.Seq)
	if err != nil || f1.Domain != "legal" {
		t.Fatalf("expected persisted Domain=legal on r1, got %q (err=%v)", f1.Domain, err)
	}
	f2, err := svc.db.GetFragment("dom-rebuild", r2.Seq)
	if err != nil || f2.Domain != "finance" {
		t.Fatalf("expected persisted Domain=finance on r2, got %q (err=%v)", f2.Domain, err)
	}

	// 2. Wipe rebuildable projections (mem_commits, mem_branches, aorg_edges) and rebuild strictly from immutable truth.
	if _, err := svc.db.Conn().Exec(`DELETE FROM mem_commits WHERE repo = 'dom-rebuild'`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.db.Conn().Exec(`DELETE FROM aorg_edges WHERE from_shard = 'dom-rebuild'`); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := svc.RebuildMemRepoProjection("dom-rebuild")
	if err != nil || rebuilt != 2 {
		t.Fatalf("expected RebuildMemRepoProjection to rebuild 2 commits, got %d (err=%v)", rebuilt, err)
	}
	if commits, cErr := svc.db.ListMemCommits("dom-rebuild", "main", 10); cErr != nil || len(commits) != 2 {
		t.Fatalf("expected 2 rebuilt mem_commits, got %d (err=%v)", len(commits), cErr)
	}
	if children, aErr := svc.db.ListAORGChildren("dom-rebuild", r1.Seq, r1.HDP); aErr != nil || len(children) != 1 || children[0].FromSeq != r2.Seq {
		t.Fatalf("expected rebuilt aorg_edges child r2=%d -> r1=%d, got %+v (err=%v)", r2.Seq, r1.Seq, children, aErr)
	}
}
