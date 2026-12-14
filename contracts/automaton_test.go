package contracts

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"pgregory.net/rapid"

	"github.com/kryptokrates/nektar-core/core"
)

func TestNektarAutomatonChronicleVMAndRapidStateMachine(t *testing.T) {
	ctx := context.Background()
	owner, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	ownerPKH := core.Hash160(owner.PubKey().Compressed())

	q0 := core.SHA256([]byte("q0:genesis"))
	q1 := core.SHA256([]byte("q1:ingested"))
	q2 := core.SHA256([]byte("q2:anchored"))
	symRemember := core.SHA256([]byte("sym:remember"))
	symAnchor := core.SHA256([]byte("sym:anchor"))
	symInvalid := core.SHA256([]byte("sym:unpermitted"))

	d0, _ := AutomatonDeltaLeaf(q0, symRemember, q1)
	d1, _ := AutomatonDeltaLeaf(q1, symAnchor, q2)
	deltaTree, err := BuildAutomatonMerkle8([][]byte{d0, d1})
	if err != nil {
		t.Fatalf("BuildAutomatonMerkle8 delta: %v", err)
	}

	f0, _ := AutomatonFinalLeaf(q2)
	finalTree, err := BuildAutomatonMerkle8([][]byte{f0})
	if err != nil {
		t.Fatalf("BuildAutomatonMerkle8 final: %v", err)
	}

	st0 := AutomatonState{
		OwnerPKH:    ownerPKH,
		DeltaRoot:   deltaTree.Root(),
		FinalRoot:   finalTree.Root(),
		StateQ:      q0,
		StepCount:   0,
		HistoryRoot: core.Zero32Bytes(),
		Halted:      false,
	}
	lock0, err := EncodeAutomatonLockingScript(st0)
	if err != nil {
		t.Fatalf("EncodeAutomatonLockingScript: %v", err)
	}
	dec0, err := DecodeNektarAutomaton(*lock0)
	if err != nil || !bytes.Equal(dec0.StateQ, q0) || dec0.Halted {
		t.Fatalf("DecodeNektarAutomaton failed: dec=%+v err=%v", dec0, err)
	}

	tx0 := transaction.NewTransaction()
	tx0.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: lock0})

	// 1. Premature Halt in non-accepting state q0 MUST fail Chronicle VM!
	fPath0, fDirs0, _ := finalTree.Prove(0)
	if _, _, err := BuildAutomatonHaltTx(ctx, AutomatonHaltParams{
		PrevTx:      tx0,
		PrevVout:    0,
		FinalPath:   fPath0,
		FinalDirs:   fDirs0,
		OwnerSigner: privKeySigner(owner),
	}); err == nil {
		t.Fatal("expected Halt in non-accepting state q0 to fail Chronicle VM")
	}

	// 2. Invalid transition (q0, symInvalid -> q1) MUST fail Chronicle VM!
	dPath0, dDirs0, _ := deltaTree.Prove(0)
	if _, _, err := BuildAutomatonStepTx(ctx, AutomatonStepParams{
		PrevTx:      tx0,
		PrevVout:    0,
		SymDigest:   symInvalid,
		NextQ:       q1,
		OutHash:     core.SHA256([]byte("out-bad")),
		DeltaPath:   dPath0,
		DeltaDirs:   dDirs0,
		OwnerSigner: privKeySigner(owner),
	}); err == nil {
		t.Fatal("expected invalid transition symbol to fail Chronicle VM")
	}

	// 3. Valid Step 1: delta(q0, symRemember) = q1
	tx1, st1, err := BuildAutomatonStepTx(ctx, AutomatonStepParams{
		PrevTx:       tx0,
		PrevVout:     0,
		SymDigest:    symRemember,
		NextQ:        q1,
		OutHash:      core.SHA256([]byte("out-1")),
		DeltaPath:    dPath0,
		DeltaDirs:    dDirs0,
		ChangePKH:    ownerPKH,
		ChangeAmount: 500,
		OwnerSigner:  privKeySigner(owner),
	})
	if err != nil || st1.StepCount != 1 || !bytes.Equal(st1.StateQ, q1) {
		t.Fatalf("Step 1 failed: st=%+v err=%v", st1, err)
	}

	// 4. Valid Step 2: delta(q1, symAnchor) = q2 (accepting state in F)
	dPath1, dDirs1, _ := deltaTree.Prove(1)
	tx2, st2, err := BuildAutomatonStepTx(ctx, AutomatonStepParams{
		PrevTx:      tx1,
		PrevVout:    0,
		SymDigest:   symAnchor,
		NextQ:       q2,
		OutHash:     core.SHA256([]byte("out-2")),
		DeltaPath:   dPath1,
		DeltaDirs:   dDirs1,
		OwnerSigner: privKeySigner(owner),
	})
	if err != nil || st2.StepCount != 2 || !bytes.Equal(st2.StateQ, q2) {
		t.Fatalf("Step 2 failed: st=%+v err=%v", st2, err)
	}

	// 5. Valid Halt in accepting state q2 -> Halted == true!
	tx3, st3, err := BuildAutomatonHaltTx(ctx, AutomatonHaltParams{
		PrevTx:      tx2,
		PrevVout:    0,
		FinalPath:   fPath0,
		FinalDirs:   fDirs0,
		OwnerSigner: privKeySigner(owner),
	})
	if err != nil || !st3.Halted {
		t.Fatalf("Halt in accepting state q2 failed: st=%+v err=%v", st3, err)
	}

	// 6. Step after Halt MUST be refused!
	if _, _, err := BuildAutomatonStepTx(ctx, AutomatonStepParams{
		PrevTx:      tx3,
		PrevVout:    0,
		SymDigest:   symRemember,
		NextQ:       q1,
		OutHash:     core.SHA256([]byte("out-3")),
		DeltaPath:   dPath0,
		DeltaDirs:   dDirs0,
		OwnerSigner: privKeySigner(owner),
	}); err == nil {
		t.Fatal("expected Step after Halt to fail")
	}

	// 7. rapid property-based multi-step state machine against Chronicle VM!
	states := [][]byte{q0, q1, q2}
	syms := [][]byte{
		core.SHA256([]byte("s01")),
		core.SHA256([]byte("s12")),
		core.SHA256([]byte("s20")),
	}
	rl0, _ := AutomatonDeltaLeaf(q0, syms[0], q1)
	rl1, _ := AutomatonDeltaLeaf(q1, syms[1], q2)
	rl2, _ := AutomatonDeltaLeaf(q2, syms[2], q0)
	ringDelta, _ := BuildAutomatonMerkle8([][]byte{rl0, rl1, rl2})

	rapid.MakeCheck(func(rt *rapid.T) {
		sm := &automatonRapidSM{
			ctx:       ctx,
			owner:     owner,
			ownerPKH:  ownerPKH,
			states:    states,
			syms:      syms,
			deltaTree: ringDelta,
			finalTree: finalTree,
		}
		sm.Init(rt)
		actionCount := rapid.IntRange(2, 6).Draw(rt, "actions")
		for range actionCount {
			if rapid.Bool().Draw(rt, "doHalt") {
				sm.HaltAttempt(rt)
			} else {
				sm.StepValid(rt)
			}
			sm.Check(rt)
		}
	})(t)
}

type automatonRapidSM struct {
	ctx       context.Context
	owner     *ec.PrivateKey
	ownerPKH  []byte
	states    [][]byte
	syms      [][]byte
	deltaTree *AutomatonMerkle8
	finalTree *AutomatonMerkle8

	curIdx int
	steps  uint64
	halted bool
	curTx  *transaction.Transaction
}

func (m *automatonRapidSM) Init(_ *rapid.T) {
	m.curIdx = 0
	m.steps = 0
	m.halted = false
	lock, err := EncodeAutomatonLockingScript(AutomatonState{
		OwnerPKH:    m.ownerPKH,
		DeltaRoot:   m.deltaTree.Root(),
		FinalRoot:   m.finalTree.Root(),
		StateQ:      m.states[0],
		StepCount:   0,
		HistoryRoot: core.Zero32Bytes(),
		Halted:      false,
	})
	if err != nil {
		panic(err)
	}
	tx := transaction.NewTransaction()
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: lock})
	m.curTx = tx
}

func (m *automatonRapidSM) StepValid(rt *rapid.T) {
	ruleIdx := m.curIdx
	nextIdx := (m.curIdx + 1) % 3
	path, dirs, _ := m.deltaTree.Prove(ruleIdx)
	outH := core.SHA256([]byte(fmt.Sprintf("step-%d", m.steps)))
	nextTx, nextSt, err := BuildAutomatonStepTx(m.ctx, AutomatonStepParams{
		PrevTx:      m.curTx,
		PrevVout:    0,
		SymDigest:   m.syms[ruleIdx],
		NextQ:       m.states[nextIdx],
		OutHash:     outH,
		DeltaPath:   path,
		DeltaDirs:   dirs,
		OwnerSigner: privKeySigner(m.owner),
	})
	if m.halted {
		if err == nil {
			rt.Fatal("expected Step after Halt to fail")
		}
		return
	}
	if err != nil {
		rt.Fatalf("StepValid failed Chronicle VM: %v", err)
	}
	m.curTx = nextTx
	m.curIdx = nextIdx
	m.steps = nextSt.StepCount
}

func (m *automatonRapidSM) HaltAttempt(rt *rapid.T) {
	fPath, fDirs, _ := m.finalTree.Prove(0)
	nextTx, nextSt, err := BuildAutomatonHaltTx(m.ctx, AutomatonHaltParams{
		PrevTx:      m.curTx,
		PrevVout:    0,
		FinalPath:   fPath,
		FinalDirs:   fDirs,
		OwnerSigner: privKeySigner(m.owner),
	})
	if m.halted {
		if err == nil {
			rt.Fatal("expected duplicate Halt to fail")
		}
		return
	}
	if m.curIdx == 2 {
		if err != nil || !nextSt.Halted {
			rt.Fatalf("expected Halt in accepting state q2 to succeed: err=%v", err)
		}
		m.curTx = nextTx
		m.halted = true
		return
	}
	if err == nil {
		rt.Fatalf("expected Halt in non-accepting state idx=%d to fail Chronicle VM", m.curIdx)
	}
}

func (m *automatonRapidSM) Check(rt *rapid.T) {
	st, err := DecodeNektarAutomaton(*m.curTx.Outputs[0].LockingScript)
	if err != nil {
		rt.Fatalf("DecodeNektarAutomaton: %v", err)
	}
	if st.StepCount != m.steps || st.Halted != m.halted || !bytes.Equal(st.StateQ, m.states[m.curIdx]) {
		rt.Fatalf("state drift: got %+v want steps=%d halted=%v idx=%d", st, m.steps, m.halted, m.curIdx)
	}
}
