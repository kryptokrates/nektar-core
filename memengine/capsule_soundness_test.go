package memengine

import (
	"bytes"
	"context"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
)

func TestForgetSafeCapsuleAndSingleFragmentRefinesLineage(t *testing.T) {
	ctx := context.Background()

	newNode := func() *Service {
		db, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("chain.Open: %v", err)
		}
		svc, err := New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), Config{})
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}

	seller := newNode()
	buyer := newNode()

	// 1. Anchor a 2-fragment batch, then Forget fragment #1 (crypto-erasure).
	f1, err := seller.Remember(ctx, RememberInput{
		Shard: "research",
		Text:  "SENSITIVE_REDACTED_PAYLOAD_12345",
		Level: 0,
	})
	if err != nil {
		t.Fatalf("Remember f1: %v", err)
	}
	f2, err := seller.Remember(ctx, RememberInput{
		Shard: "research",
		Text:  "Retained scientific observation v1.",
		Level: 0,
	})
	if err != nil {
		t.Fatalf("Remember f2: %v", err)
	}
	if _, err := seller.AnchorShard(ctx, "research"); err != nil {
		t.Fatalf("AnchorShard(batch0): %v", err)
	}
	if err := seller.Forget(ctx, "research", f1.Seq); err != nil {
		t.Fatalf("Forget(f1): %v", err)
	}

	// Export full capsule AFTER Forget: MUST strip sensitive plaintext AND verify full batch Merkle root R_0!
	_, _, rawCap, err := seller.ExportMemoryPacket(ctx, ForwardMemoryPacketOpts{Repo: "research", Branch: memrepo.DefaultBranch})
	if err != nil {
		t.Fatalf("ExportMemoryPacket after Forget: %v", err)
	}
	if bytes.Contains(rawCap, []byte("SENSITIVE_REDACTED_PAYLOAD_12345")) {
		t.Fatal("CRITICAL: forgotten plaintext leaked into exported .nkt capsule!")
	}
	impRes, err := buyer.ImportMemoryPacket(ctx, rawCap, "imported-research", memrepo.DefaultBranch, true, nil)
	if err != nil {
		t.Fatalf("ImportMemoryPacket after Forget failed verification: %v", err)
	}
	if impRes.Verification == nil || !impRes.Verification.OK {
		t.Fatalf("expected Verification.OK=true after Forget, got %+v", impRes.Verification)
	}
	if impRes.ImportedFrags != 1 {
		t.Fatalf("expected exactly 1 non-forgotten fragment imported, got %d", impRes.ImportedFrags)
	}

	// 2. Single-fragment capsule MUST carry backward Refines lineage!
	f3, err := seller.Remember(ctx, RememberInput{
		Shard: "research",
		Text:  "Refined scientific observation v2 correcting precision.",
		Level: 0,
		Refines: []core.RefinementEdge{{
			TargetShard: "research",
			TargetSeq:   f2.Seq,
			TargetHDP:   f2.HDP,
			TargetLeaf:  f2.Leaf,
			Kind:        core.RefinementRefines,
		}},
	})
	if err != nil {
		t.Fatalf("Remember f3(refines f2): %v", err)
	}
	if _, err := seller.AnchorShard(ctx, "research"); err != nil {
		t.Fatalf("AnchorShard(batch1): %v", err)
	}

	var singleBuf bytes.Buffer
	expSingle, err := seller.ExportFragmentCapsuleStream(ctx, &singleBuf, "research", f3.Seq, &CapsuleExportOpts{
		SelfContained: true,
		SignExport:    true,
	})
	if err != nil {
		t.Fatalf("ExportFragmentCapsuleStream(f3): %v", err)
	}
	if expSingle.BlobCount != 2 {
		t.Fatalf("expected single-fragment capsule with Refines ancestor to bundle 2 blobs (f2+f3), got %d", expSingle.BlobCount)
	}

	buyer2 := newNode()
	impSingle, err := buyer2.ImportMemoryPacket(ctx, singleBuf.Bytes(), "single-lineage", memrepo.DefaultBranch, true, nil)
	if err != nil {
		t.Fatalf("ImportMemoryPacket(single-lineage): %v", err)
	}
	if impSingle.ImportedFrags != 2 {
		t.Fatalf("expected 2 fragments (f2 + refining f3) imported from single-fragment capsule, got %d", impSingle.ImportedFrags)
	}
}
