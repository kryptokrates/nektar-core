package memengine

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/protocol"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
)

func TestAutomatonLifecycleAnchorGroundHaltAndV4MerkleRoot(t *testing.T) {
	ctx := context.Background()
	svc := newTestMemoryForChain(t)

	// 1. Remember -> ingested (non-accepting).
	r1, err := svc.Remember(ctx, RememberInput{Shard: "s3-shard", Text: "Fact alpha holds under rule one.", Public: true})
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	rep1, err := svc.VerifyShardChain("s3-shard")
	if err != nil || !rep1.OK || rep1.HeadPhase != string(core.AutomatonPhaseIngested) || rep1.Accepting {
		t.Fatalf("expected OK ingested non-accepting report, got %+v err=%v", rep1, err)
	}

	// Cannot halt directly from non-accepting phase ingested.
	if err := svc.HaltShard(ctx, "s3-shard", "premature"); err == nil {
		t.Fatal("expected HaltShard from ingested phase to fail closed")
	}

	// 2. AnchorShard -> emits v4 BatchAnchorMeta (TransitionMerkleRoot) + AutomatonSymAnchor (anchored, accepting).
	batch, err := svc.AnchorShard(ctx, "s3-shard")
	if err != nil || batch == nil {
		t.Fatalf("AnchorShard: batch=%v err=%v", batch, err)
	}
	var meta protocol.BatchAnchorMeta
	if err := json.Unmarshal(batch.BatchMetaJSON, &meta); err != nil {
		t.Fatalf("unmarshal BatchMetaJSON: %v", err)
	}
	if meta.Version != 4 || len(meta.TransitionMerkleRoot) != 64 || len(meta.HeadStepStateQ) != 64 {
		t.Fatalf("expected v4 BatchAnchorMeta with TransitionMerkleRoot & HeadStepStateQ, got %+v", meta)
	}
	rep2, err := svc.VerifyShardChain("s3-shard")
	if err != nil || !rep2.OK || rep2.HeadPhase != string(core.AutomatonPhaseAnchored) || !rep2.Accepting {
		t.Fatalf("expected OK anchored accepting report, got %+v err=%v", rep2, err)
	}

	// 3. Verify dedicated Merkle inclusion proof P_n over raw transition hashes {h_1..h_n}.
	rows, err := svc.db.ListAllTransitions("s3-shard")
	if err != nil || len(rows) < 2 {
		t.Fatalf("ListAllTransitions: len=%d err=%v", len(rows), err)
	}
	trs := make([]core.TransitionRecord, 0, len(rows))
	for _, row := range rows {
		dec, dErr := core.DecodeTransitionCBOR(row.BodyCBOR)
		if dErr != nil {
			t.Fatalf("DecodeTransitionCBOR: %v", dErr)
		}
		trs = append(trs, dec)
	}
	trRoot, err := merkle.ComputeTransitionMerkleRoot(trs)
	if err != nil {
		t.Fatalf("ComputeTransitionMerkleRoot: %v", err)
	}
	pf, err := merkle.ComputeTransitionMerkleProof(trs, len(trs)-1)
	if err != nil || !merkle.VerifyTransitionMerkleProof(trs[len(trs)-1].Hash, pf, len(trs), trRoot) {
		t.Fatalf("expected transition Merkle inclusion proof P_n to verify: err=%v", err)
	}

	// 4. GroundedAnswer -> emits AutomatonSymGround (grounded, accepting).
	ga, err := svc.GroundedAnswer(ctx, GroundedAnswerInput{
		Claims: []reasoning.Claim{{
			Text:   "Fact alpha holds under rule one.",
			Cites:  []reasoning.FragmentRef{{Shard: "s3-shard", Seq: r1.Seq}},
			Quotes: []reasoning.QuoteCite{{Quote: "Fact alpha holds under rule one.", Shard: "s3-shard", Seq: r1.Seq}},
		}},
		RequireSettledSPV: false,
	})
	if err != nil || ga.Ungrounded {
		t.Fatalf("GroundedAnswer: ga=%+v err=%v", ga, err)
	}
	rep3, err := svc.VerifyShardChain("s3-shard")
	if err != nil || !rep3.OK || rep3.HeadPhase != string(core.AutomatonPhaseGrounded) || !rep3.Accepting {
		t.Fatalf("expected OK grounded accepting report, got %+v err=%v", rep3, err)
	}

	// 5. HaltShard -> emits AutomatonSymHalt (halted, accepting terminal sink) and blocks future writes.
	if err := svc.HaltShard(ctx, "s3-shard", "retired"); err != nil {
		t.Fatalf("HaltShard: %v", err)
	}
	rep4, err := svc.VerifyShardChain("s3-shard")
	if err != nil || !rep4.OK || rep4.HeadPhase != string(core.AutomatonPhaseHalted) || !rep4.Accepting {
		t.Fatalf("expected OK halted accepting report, got %+v err=%v", rep4, err)
	}
	if _, err := svc.Remember(ctx, RememberInput{Shard: "s3-shard", Text: "post-halt write"}); !errors.Is(err, core.ErrShardHalted) {
		t.Fatalf("expected ErrShardHalted on Remember after halt, got %v", err)
	}
	if err := svc.Forget(ctx, "s3-shard", r1.Seq); !errors.Is(err, core.ErrShardHalted) {
		t.Fatalf("expected ErrShardHalted on Forget after halt, got %v", err)
	}
}
