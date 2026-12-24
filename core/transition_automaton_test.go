package core

import (
	"encoding/hex"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func buildTestV2Step(t *testing.T, priv *ec.PrivateKey, seq int64, prevQ []byte, from AutomatonPhase, sym AutomatonSymbol, ts int64) TransitionRecord {
	t.Helper()
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	_, raw, err := BuildSignedTransition(BuildTransitionSpec{
		Shard:        "alpha",
		Seq:          seq,
		PrevStateQ:   prevQ,
		FromPhase:    from,
		Symbol:       sym,
		InputDigest:  DSHA256([]byte(string(sym))),
		CommitHash:   ToHex(DSHA256([]byte("c"))),
		TreeHash:     ToHex(DSHA256([]byte("t"))),
		PolicyHash:   ToHex(DSHA256([]byte("p"))),
		OntologyHash: ToHex(DSHA256([]byte("o"))),
		Timestamp:    ts,
		SignerPub:    pubHex,
		SignFn: func(dig []byte) ([]byte, error) {
			sig, sErr := priv.Sign(dig)
			if sErr != nil {
				return nil, sErr
			}
			return sig.Serialize(), nil
		},
	})
	if err != nil {
		t.Fatalf("BuildSignedTransition seq=%d (%s,%s): %v", seq, from, sym, err)
	}
	dec, dErr := DecodeTransitionCBOR(raw)
	if dErr != nil {
		t.Fatalf("DecodeTransitionCBOR seq=%d: %v", seq, dErr)
	}
	return dec
}

func TestSection3AutomatonHardening(t *testing.T) {
	privA, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	privB, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Tightened delta: genesis rejects anchor/ground/revise/forget/halt.
	for _, sym := range []AutomatonSymbol{AutomatonSymAnchor, AutomatonSymGround, AutomatonSymRevise, AutomatonSymForget, AutomatonSymHalt} {
		if _, ok := EvalAutomatonPhase(AutomatonPhaseGenesis, sym); ok {
			t.Fatalf("expected genesis to reject %q", sym)
		}
	}
	if _, ok := EvalAutomatonPhase(AutomatonPhaseIngested, AutomatonSymHalt); ok {
		t.Fatal("expected non-accepting phase ingested to reject halt")
	}

	// 2. Full alphabet lifecycle: remember -> revise -> anchor -> ground -> halt (terminal sink).
	tr1 := buildTestV2Step(t, privA, 1, Zero32Bytes(), AutomatonPhaseGenesis, AutomatonSymRemember, 1700000001)
	tr2 := buildTestV2Step(t, privA, 2, tr1.NextStateQ, AutomatonPhaseIngested, AutomatonSymRevise, 1700000002)
	tr3 := buildTestV2Step(t, privA, 3, tr2.NextStateQ, AutomatonPhaseRevised, AutomatonSymAnchor, 1700000003)
	tr4 := buildTestV2Step(t, privA, 4, tr3.NextStateQ, AutomatonPhaseAnchored, AutomatonSymGround, 1700000004)
	tr5 := buildTestV2Step(t, privA, 5, tr4.NextStateQ, AutomatonPhaseGrounded, AutomatonSymHalt, 1700000005)

	if tr1.StateVersion != TransitionStateVersionControl {
		t.Fatalf("expected StateVersion=%d, got %d", TransitionStateVersionControl, tr1.StateVersion)
	}

	// Non-accepting trace MUST fail when RequireAccepting=true.
	if _, err := VerifyTransitionChainWithOptions(Zero32Bytes(), []TransitionRecord{tr1, tr2}, TransitionVerifyOptions{RequireAccepting: true}); !errors.Is(err, ErrTransitionNotAccepting) {
		t.Fatalf("expected ErrTransitionNotAccepting on revised trace, got %v", err)
	}

	// Accepting trace passes and reports FinalPhase=halted, Accepting=true.
	res, err := VerifyTransitionChainWithOptions(Zero32Bytes(), []TransitionRecord{tr1, tr2, tr3, tr4, tr5}, TransitionVerifyOptions{RequireAccepting: true})
	if err != nil || !res.Accepting || res.FinalPhase != AutomatonPhaseHalted || res.Count != 5 {
		t.Fatalf("unexpected accepting result: res=%+v err=%v", res, err)
	}

	// BasePhase catches tampered incremental start phase.
	if _, err := VerifyTransitionChainWithOptions(tr2.NextStateQ, []TransitionRecord{tr3}, TransitionVerifyOptions{BasePhase: AutomatonPhaseIngested}); err == nil {
		t.Fatal("expected mismatched BasePhase to fail closed")
	}
	if _, err := VerifyTransitionChainWithOptions(tr2.NextStateQ, []TransitionRecord{tr3}, TransitionVerifyOptions{BasePhase: AutomatonPhaseRevised, RequireAccepting: true}); err != nil {
		t.Fatalf("expected valid incremental BasePhase trace to pass: %v", err)
	}

	// Signer discontinuity fails closed by default.
	tr3Other := buildTestV2Step(t, privB, 3, tr2.NextStateQ, AutomatonPhaseRevised, AutomatonSymAnchor, 1700000003)
	if _, err := VerifyTransitionChainWithOptions(Zero32Bytes(), []TransitionRecord{tr1, tr2, tr3Other}, TransitionVerifyOptions{}); err == nil {
		t.Fatal("expected signer discontinuity to fail closed")
	}
	if _, err := VerifyTransitionChainWithOptions(Zero32Bytes(), []TransitionRecord{tr1, tr2, tr3Other}, TransitionVerifyOptions{AllowSignerChange: true}); err != nil {
		t.Fatalf("expected AllowSignerChange=true to accept multi-signer trace: %v", err)
	}

	// Corrupt prior CBOR fails closed instead of defaulting to ingested.
	if _, err := ResolvePrevAutomatonPhase([]byte{0xff, 0x01}); !errors.Is(err, ErrTransitionPhaseDecode) {
		t.Fatalf("expected ErrTransitionPhaseDecode, got %v", err)
	}

	// Unsigned transition fails closed unless explicitly allowed.
	if _, _, err := BuildSignedTransition(BuildTransitionSpec{Shard: "alpha", Seq: 1, FromPhase: AutomatonPhaseGenesis, Symbol: AutomatonSymRemember}); !errors.Is(err, ErrTransitionUnsigned) {
		t.Fatalf("expected ErrTransitionUnsigned, got %v", err)
	}

	// Halted shard rejects further transitions.
	if _, _, err := BuildSignedTransition(BuildTransitionSpec{
		Shard: "alpha", Seq: 6, PrevStateQ: tr5.NextStateQ, FromPhase: AutomatonPhaseHalted, Symbol: AutomatonSymRemember,
		AllowUnsigned: true,
	}); !errors.Is(err, ErrShardHalted) {
		t.Fatalf("expected ErrShardHalted, got %v", err)
	}

	// NextStepStateQWithControl is wall-clock-free and binds control state.
	qLater := buildTestV2Step(t, privA, 1, Zero32Bytes(), AutomatonPhaseGenesis, AutomatonSymRemember, 1899999999)
	if !EqualBytes(tr1.NextStateQ, qLater.NextStateQ) {
		t.Fatal("expected NextStepStateQWithControl to stay invariant across timestamps")
	}
	qOtherSym, err := NextStepStateQWithControl(tr1.PrevStateQ, tr1.InputDigest, tr1.CommitHash, tr1.TreeHash, tr1.PolicyHash, tr1.OntologyHash, AutomatonPhaseGenesis, AutomatonSymSnapshot, AutomatonPhaseIngested, tr1.SignerPub)
	if err != nil || EqualBytes(tr1.NextStateQ, qOtherSym) {
		t.Fatal("expected NextStepStateQWithControl to commit to Symbol")
	}
}
