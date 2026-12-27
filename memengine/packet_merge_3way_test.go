package memengine

import (
	"context"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/memrepo"
)

func TestCapsuleImport3WayMergeAndQuarantineOnConflict(t *testing.T) {
	ctx := context.Background()
	seller, _ := newLifecycleTestNode(t)
	buyer, _ := newLifecycleTestNode(t)

	// Seller commits two files and anchors + exports a capsule.
	if _, err := seller.Remember(ctx, RememberInput{
		Shard:  "kb",
		Path:   "shared.md",
		Text:   "seller-version: use BSV SPV headers",
		Public: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := seller.Remember(ctx, RememberInput{
		Shard:  "kb",
		Path:   "seller-only.md",
		Text:   "extra seller knowledge",
		Public: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := seller.AnchorShard(ctx, "kb"); err != nil {
		t.Fatalf("seller AnchorShard: %v", err)
	}
	_, _, capRaw, err := seller.ExportMemoryPacket(ctx, ForwardMemoryPacketOpts{Repo: "kb", Branch: "main"})
	if err != nil {
		t.Fatalf("seller ExportMemoryPacket: %v", err)
	}

	// Buyer already has a local non-overlapping file AND a conflicting file on main.
	if _, err := buyer.Remember(ctx, RememberInput{
		Shard:  "kb",
		Path:   "buyer-only.md",
		Text:   "buyer local note",
		Public: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := buyer.Remember(ctx, RememberInput{
		Shard:  "kb",
		Path:   "shared.md",
		Text:   "buyer-version: keep local rule",
		Public: true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Default auto import: MUST NOT clobber buyer's main! Must quarantine on fork/<tag> and report MergeConflicts.
	imp, err := buyer.ImportMemoryPacket(ctx, capRaw, "kb", "main", true, nil)
	if err != nil {
		t.Fatalf("ImportMemoryPacket conflict should quarantine cleanly without error, got: %v", err)
	}
	if imp.MergeCommitHash != "" {
		t.Fatalf("expected no merge commit on conflict, got %s", imp.MergeCommitHash)
	}
	if imp.QuarantineBranch == "" || !strings.HasPrefix(imp.QuarantineBranch, "fork/") {
		t.Fatalf("expected quarantine branch fork/*, got %q", imp.QuarantineBranch)
	}
	if len(imp.MergeConflicts) != 1 || imp.MergeConflicts[0].Path != "shared.md" {
		t.Fatalf("expected conflict on shared.md, got %+v", imp.MergeConflicts)
	}

	// Verify buyer's main still has buyer-version untouched.
	_, mainTree, mainBlobs, err := buyer.RepoTree(ctx, "kb", "main", "")
	if err != nil {
		t.Fatal(err)
	}
	foundShared := false
	for _, e := range mainTree.Entries {
		if e.Path == "shared.md" {
			foundShared = true
			got := string(memrepo.ResolveBlobBytes(mainBlobs[e.BlobHash], buyer.objects))
			if got != "buyer-version: keep local rule" {
				t.Fatalf("buyer main was clobbered! got %q", got)
			}
		}
	}
	if !foundShared {
		t.Fatal("shared.md missing from buyer main")
	}

	// 2. Re-importing with explicit strategy="theirs" resolves cleanly and preserves buyer-only.md + seller-only.md!
	imp2, err := buyer.ImportMemoryPacketWithOpts(ctx, capRaw, "", "kb", "main", true, &PacketImportOpts{
		MergeStrategy: "theirs",
	})
	if err != nil {
		t.Fatalf("ImportMemoryPacketWithOpts(theirs): %v", err)
	}
	if imp2.MergeCommitHash == "" || len(imp2.MergeConflicts) != 0 {
		t.Fatalf("expected clean merge with strategy=theirs, got %+v", imp2)
	}
	_, mainTree2, mainBlobs2, err := buyer.RepoTree(ctx, "kb", "main", "")
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string, len(mainTree2.Entries))
	for _, e := range mainTree2.Entries {
		files[e.Path] = string(memrepo.ResolveBlobBytes(mainBlobs2[e.BlobHash], buyer.objects))
	}
	if files["buyer-only.md"] != "buyer local note" {
		t.Fatalf("buyer-only.md lost: %q", files["buyer-only.md"])
	}
	if files["seller-only.md"] != "extra seller knowledge" {
		t.Fatalf("seller-only.md missing: %q", files["seller-only.md"])
	}
	if files["shared.md"] != "seller-version: use BSV SPV headers" {
		t.Fatalf("shared.md expected seller-version, got %q", files["shared.md"])
	}
}
