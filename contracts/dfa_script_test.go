package contracts

import (
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

func TestCompiledDFAMatchesEvalAutomatonPhaseAndScriptVM1To1(t *testing.T) {
	dfa := core.CanonicalAutomatonDFA()
	if err := dfa.Validate(); err != nil {
		t.Fatalf("CanonicalAutomatonDFA validate: %v", err)
	}
	if len(dfa.Table) > core.MaxDFATableBytes {
		t.Fatalf("expected DFA table <= %d bytes, got %d", core.MaxDFATableBytes, len(dfa.Table))
	}

	_, opcodeCount, err := BuildDFATransitionLockingScript(dfa)
	if err != nil {
		t.Fatalf("BuildDFATransitionLockingScript: %v", err)
	}
	if opcodeCount >= 15 {
		t.Fatalf("expected DFA Script check < 15 opcodes, got %d", opcodeCount)
	}

	phases := []core.AutomatonPhase{
		core.AutomatonPhaseGenesis,
		core.AutomatonPhaseIngested,
		core.AutomatonPhaseAnchored,
		core.AutomatonPhaseGrounded,
		core.AutomatonPhaseRevised,
		core.AutomatonPhaseHalted,
		core.AutomatonPhaseForgotten,
	}
	symbols := []core.AutomatonSymbol{
		core.AutomatonSymRemember,
		core.AutomatonSymSnapshot,
		core.AutomatonSymAnchor,
		core.AutomatonSymGround,
		core.AutomatonSymRevise,
		core.AutomatonSymForget,
		core.AutomatonSymHalt,
		core.AutomatonSymTombstone,
	}

	// Exhaustive 1:1 parity across every (q, sigma) cell between EvalAutomatonPhase, dfa.Step, and BSV Script VM.
	for qIdx, ph := range phases {
		for sIdx, sym := range symbols {
			_, okPhase := core.EvalAutomatonPhase(ph, sym)
			_, okStep := dfa.Step(uint8(qIdx), uint8(sIdx))
			if okPhase != okStep {
				t.Fatalf("parity mismatch at (%s=%d, %s=%d): EvalAutomatonPhase=%v dfa.Step=%v", ph, qIdx, sym, sIdx, okPhase, okStep)
			}
			vmErr := VerifyDFATransitionInScriptVM(dfa, qIdx, sIdx)
			if okStep && vmErr != nil {
				t.Fatalf("BSV Script VM rejected valid transition (%s, %s): %v", ph, sym, vmErr)
			}
			if !okStep && vmErr == nil {
				t.Fatalf("SECURITY FAILURE: BSV Script VM accepted forbidden transition (%s, %s)", ph, sym)
			}
		}
	}

	// Adversarial resurrection checks: EVERY symbol out of FORGOTTEN_TOMBSTONE or HALTED MUST fail closed!
	for _, sink := range []core.AutomatonPhase{core.AutomatonPhaseForgotten, core.AutomatonPhaseHalted} {
		sinkIdx, _ := core.AutomatonPhaseIndex(sink)
		for sIdx, sym := range symbols {
			if next, ok := core.EvalAutomatonPhase(sink, sym); ok {
				t.Fatalf("SECURITY FAILURE: resurrected absorbing sink %s via %s -> %s", sink, sym, next)
			}
			if err := VerifyDFATransitionInScriptVM(dfa, int(sinkIdx), sIdx); err == nil {
				t.Fatalf("SECURITY FAILURE: BSV Script VM allowed resurrection from %s via %s", sink, sym)
			}
		}
	}

	// Out-of-bounds / negative indices MUST fail closed in BSV Script VM.
	for _, bad := range [][2]int{{-1, 0}, {0, -1}, {7, 0}, {0, 8}, {99, 2}, {1, 99}} {
		if err := VerifyDFATransitionInScriptVM(dfa, bad[0], bad[1]); err == nil {
			t.Fatalf("SECURITY FAILURE: BSV Script VM accepted out-of-bounds (%d, %d)", bad[0], bad[1])
		}
	}
}
