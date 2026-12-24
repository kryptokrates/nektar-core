package memengine

import (
	"bytes"
	"context"
	"fmt"
	policy "github.com/kryptokrates/nektar-core/guard"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"sync"
	"testing"

	"github.com/kryptokrates/nektar-core/protocol"
)

func TestParallel20GoroutineTraceBurstZeroPrevHashForks(t *testing.T) {
	svc, _ := newLifecycleTestNode(t)
	ctx := context.Background()

	const (
		space     = "project/nektar"
		sessionID = "sess-burst-20"
		workers   = 20
	)

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := svc.AppendTrace(ctx, AppendTraceInput{
				Space:        space,
				SessionID:    sessionID,
				Client:       "dock:claude-code",
				EventKind:    protocol.TraceEventPostTool,
				ToolName:     "Edit",
				InputBytes:   []byte(fmt.Sprintf("edit input %d", idx)),
				OutputBytes:  []byte(fmt.Sprintf("@@ -1 +1 @@\n+line %d", idx)),
				PayloadBytes: []byte(fmt.Sprintf("--- a/file.go\n+++ b/file.go\n@@ -1 +1 @@\n+line %d\n", idx)),
				Summary:      fmt.Sprintf("Edited file.go (worker %d)", idx),
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent AppendTrace failed: %v", err)
	}

	owner := policy.Principal{Type: "User", ID: "owner", Level: 100}
	views, err := svc.InspectSessionTraces(ctx, space, sessionID, true, 100, owner)
	if err != nil {
		t.Fatalf("InspectSessionTraces: %v", err)
	}
	if len(views) != workers {
		t.Fatalf("expected %d serialized traces, got %d", workers, len(views))
	}
	steps := make([]protocol.CanonicalTransition, len(views))
	for i, v := range views {
		steps[i] = v.Transition
		if v.Payload == "" {
			t.Fatalf("step %d missing decompressed Zstd payload", i)
		}
	}
	if _, err := protocol.VerifyCanonicalTransitionChain(steps, false); err != nil {
		t.Fatalf("VerifyCanonicalTransitionChain detected fork or gap across 20 parallel hooks: %v", err)
	}

	// Default Recall MUST exclude ClassTrace records so agent recall & Note feed remain clean.
	recalled, err := svc.Recall(ctx, RecallInput{
		Memory:               space,
		Principal:            owner,
		AllowUnanchoredDraft: true,
	})
	if err != nil {
		t.Fatalf("Recall: %v", err)
	}
	if len(recalled) != 0 {
		t.Fatalf("expected 0 notes from Recall when Space contains only traces, got %d", len(recalled))
	}

	// Save a Note inside the active session (automatically stamps tip TraceID in DerivedFromIDs)
	// and also chain trace step N -> step N-1 so WITH RECURSIVE walks multi-hop lineage.
	t1, err := svc.AppendTrace(ctx, AppendTraceInput{
		Space:       space,
		SessionID:   "sess-lineage",
		Client:      "dock:cursor",
		EventKind:   protocol.TraceEventSessionStart,
		Summary:     "Started session",
		InputBytes:  []byte("start"),
		OutputBytes: []byte("ok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t2, err := svc.AppendTrace(ctx, AppendTraceInput{
		Space:          space,
		SessionID:      "sess-lineage",
		Client:         "dock:cursor",
		EventKind:      protocol.TraceEventPostTool,
		ToolName:       "Bash",
		DerivedFromIDs: []string{t1.TraceID},
		Summary:        "Ran go test ./...",
		InputBytes:     []byte("go test ./..."),
		OutputBytes:    []byte("PASS"),
	})
	if err != nil {
		t.Fatal(err)
	}
	noteRes, err := svc.Remember(ctx, RememberInput{
		Shard:          space,
		Text:           "DECISION: Serialize session traces inside SQLite BEGIN IMMEDIATE.",
		SessionID:      "sess-lineage",
		DerivedFromIDs: []string{t2.TraceID},
	})
	if err != nil {
		t.Fatalf("Remember with trace lineage: %v", err)
	}

	lineage, err := svc.InspectNoteLineage(ctx, space, noteRes.Seq, false, owner)
	if err != nil {
		t.Fatalf("InspectNoteLineage: %v", err)
	}
	if len(lineage) != 2 || lineage[0].Transition.ID != t1.TraceID || lineage[1].Transition.ID != t2.TraceID {
		t.Fatalf("expected 2-hop WITH RECURSIVE lineage [%s, %s], got %+v", t1.TraceID, t2.TraceID, lineage)
	}

	chainRep, err := svc.VerifyShardChain(space)
	if err != nil || !chainRep.OK {
		t.Fatalf("VerifyShardChain failed on mixed ClassNote + ClassTrace Space: err=%v rep=%+v", err, chainRep)
	}
}

func TestDualClassTracesProofBundlePackAndCompaction(t *testing.T) {
	svc, _ := newLifecycleTestNode(t)
	ctx := context.Background()
	const space = "project/traces-e2e"

	// 1. Clean L25 trace + linked Note.
	trClean, err := svc.AppendTrace(ctx, AppendTraceInput{
		Space:        space,
		SessionID:    "sess-clean",
		Client:       "dock:claude-code",
		EventKind:    protocol.TraceEventPostTool,
		ToolName:     "Edit",
		InputBytes:   []byte("refund_policy.md"),
		OutputBytes:  []byte("Customer #4821 refund cap $500"),
		PayloadBytes: bytes.Repeat([]byte("diff --git a/refund_policy.md b/refund_policy.md\n"), 25),
		Summary:      "Updated refund_policy.md",
	})
	if err != nil {
		t.Fatal(err)
	}
	if trClean.Level != 25 {
		t.Fatalf("expected clean trace level 25, got %d", trClean.Level)
	}

	note, err := svc.Remember(ctx, RememberInput{
		Shard:          space,
		Text:           "Customer #4821 approved for $500 refund under policy v2.3",
		SessionID:      "sess-clean",
		DerivedFromIDs: []string{trClean.TraceID},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Trace containing a hard secret MUST auto-escalate to Locked L80 and never leak via ExportPack.
	fakeKey := "sk-proj-" + "abc123XYZ4567890abcdefghijkLMNOP" // gitleaks:allow
	trSecret, err := svc.AppendTrace(ctx, AppendTraceInput{
		Space:        space,
		SessionID:    "sess-secret",
		Client:       "dock:claude-code",
		EventKind:    protocol.TraceEventPostTool,
		ToolName:     "Bash",
		PayloadBytes: []byte("ANTHROPIC_API_KEY=" + fakeKey),
		Summary:      "env output " + fakeKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if trSecret.Level < LockedNoteLevel {
		t.Fatalf("expected secret trace to auto-lock at >= %d, got %d", LockedNoteLevel, trSecret.Level)
	}

	// 3. Anchor shared Space batch (batches 0x01 ClassNote + 0x02 ClassTrace into one BSV NektarAnchor!).
	if _, err := svc.AnchorShard(ctx, space); err != nil {
		t.Fatalf("AnchorShard mixed Note+Trace batch: %v", err)
	}

	// 4. GroundedAnswer -> VerifyReceipt + InspectNoteLineage verifies 0x02 trace lineage!
	ga, err := svc.GroundedAnswer(ctx, GroundedAnswerInput{
		Claims: []reasoning.Claim{{
			Text:  "Customer #4821 approved for $500 refund under policy v2.3",
			Cites: []reasoning.FragmentRef{{Shard: space, Seq: note.Seq}},
		}},
	})
	if err != nil || ga.ReceiptToken == "" {
		t.Fatalf("GroundedAnswer failed: err=%v ga=%+v", err, ga)
	}
	ver, err := svc.VerifyReceipt(ctx, ga.ReceiptToken)
	if err != nil || !ver.OK {
		t.Fatalf("VerifyReceipt failed on Dual-Class trace receipt: err=%v ver=%+v", err, ver)
	}
	lineage, err := svc.InspectNoteLineage(ctx, space, note.Seq, true, ownerPrincipal())
	if err != nil || len(lineage) == 0 {
		t.Fatalf("InspectNoteLineage expected linked trace, got err=%v len=%d", err, len(lineage))
	}

	// 5. CompactTraces(0, 0) prunes Zstd side-payloads while VerifyShardChain remains 100% green!
	deleted, freed, err := svc.CompactTraces(0, 0)
	if err != nil || deleted < 2 || freed <= 0 {
		t.Fatalf("CompactTraces expected deleted>=2 freed>0, got deleted=%d freed=%d err=%v", deleted, freed, err)
	}
	if rep, cErr := svc.VerifyShardChain(space); cErr != nil || !rep.OK {
		t.Fatalf("VerifyShardChain failed after CompactTraces: err=%v rep=%+v", cErr, rep)
	}
}
