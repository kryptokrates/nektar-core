package memengine

import (
	"context"
	"fmt"
	"testing"

	"github.com/kryptokrates/nektar-core/memrepo"
)

func TestLazyGoGitProjectionBoundsLoadsAndMatchesEager(t *testing.T) {
	ctx := context.Background()
	svc, _ := newLifecycleTestNode(t)

	var prevHash, lastHash string
	for i := range 40 {
		res, err := svc.Remember(ctx, RememberInput{
			Shard:  "lazyrepo",
			Path:   fmt.Sprintf("notes/file-%02d.md", i%5),
			Text:   fmt.Sprintf("revision %d of file %d\nline-two-%d\n", i, i%5, i),
			Public: true,
		})
		if err != nil {
			t.Fatalf("Remember %d: %v", i, err)
		}
		prevHash = lastHash
		lastHash = res.CommitHash
	}

	// 1. Diff(HEAD~1, HEAD) via lazy projection MUST load exactly 2 commits, not 40!
	var diffStats memrepo.LazyLoadStats
	lazySrc := svc.newLazyObjectSource(ctx, "lazyrepo", ownerPrincipal(), false, nil)
	lazyDiffProj, err := memrepo.BuildLazyDiffProjection(lazySrc, prevHash, lastHash, &diffStats)
	if err != nil {
		t.Fatalf("BuildLazyDiffProjection: %v", err)
	}
	if got := diffStats.CommitsLoaded.Load(); got != 2 {
		t.Fatalf("expected exactly 2 commits loaded for diff, got %d", got)
	}
	lazyDiff, err := memrepo.ComputeUnifiedDiff(lazyDiffProj, prevHash, lastHash)
	if err != nil {
		t.Fatalf("ComputeUnifiedDiff(lazy): %v", err)
	}

	eagerProj, _, _, _, err := svc.BuildRepoGoGitProjection(ctx, "lazyrepo")
	if err != nil {
		t.Fatalf("BuildRepoGoGitProjection: %v", err)
	}
	eagerDiff, err := memrepo.ComputeUnifiedDiff(eagerProj, prevHash, lastHash)
	if err != nil {
		t.Fatalf("ComputeUnifiedDiff(eager): %v", err)
	}
	if len(lazyDiff) != len(eagerDiff) || len(lazyDiff) == 0 || lazyDiff[0].Path != eagerDiff[0].Path || lazyDiff[0].Additions != eagerDiff[0].Additions || lazyDiff[0].Deletions != eagerDiff[0].Deletions {
		t.Fatalf("lazy diff mismatch: lazy=%+v eager=%+v", lazyDiff, eagerDiff)
	}

	// 2. Path-filtered ancestry projection on notes/file-00.md MUST only load blobs for that path (<= 10 blobs, not 40).
	var pathStats memrepo.LazyLoadStats
	lazyPathProj, err := memrepo.BuildLazyAncestryProjection(lazySrc, []string{lastHash}, "notes/file-00.md", &pathStats)
	if err != nil {
		t.Fatalf("BuildLazyAncestryProjection: %v", err)
	}
	if blobs := pathStats.BlobsLoaded.Load(); blobs > 10 {
		t.Fatalf("expected path-filtered ancestry projection to load <= 10 blobs for file-00.md, got %d", blobs)
	}
	if string(lazyPathProj.CommitFiles[lastHash]["notes/file-00.md"]) != string(eagerProj.CommitFiles[lastHash]["notes/file-00.md"]) {
		t.Fatalf("path-filtered lazy blob mismatch")
	}

	// 3. MergeBase-only projection MUST load 0 trees and 0 blobs.
	var mbStats memrepo.LazyLoadStats
	if _, err := memrepo.BuildLazyAncestryProjection(lazySrc, []string{lastHash}, "__mergebase__", &mbStats); err != nil {
		t.Fatalf("BuildLazyAncestryProjection(__mergebase__): %v", err)
	}
	if mbStats.TreesLoaded.Load() != 0 || mbStats.BlobsLoaded.Load() != 0 {
		t.Fatalf("mergebase-only projection should load 0 trees and 0 blobs, got trees=%d blobs=%d",
			mbStats.TreesLoaded.Load(), mbStats.BlobsLoaded.Load())
	}
}
