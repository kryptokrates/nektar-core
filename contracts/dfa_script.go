package contracts

import (
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/kryptokrates/nektar-core/core"
)

// MaxDFAScriptOpcodes enforces the < 15 non-push Script opcode budget for L1 DFA matrix checks.
const MaxDFAScriptOpcodes = 14

// BuildDFATransitionLockingScript compiles a <= 256-byte CompiledDFA matrix into a compact
// post-Chronicle BSV locking script (13 non-push opcodes, < 15 opcodes) using OP_WITHIN + OP_SPLIT + OP_DROP.
//
// Expected unlocking stack: `<q> <sigma>` (script numbers).
// Exact evaluation trace:
//  1. `OP_DUP OP_0 <NumSymbols> OP_WITHIN OP_VERIFY`  (enforces 0 <= sigma < NumSymbols)
//  2. `OP_SWAP <NumSymbols> OP_MUL OP_ADD`            (offset = q * NumSymbols + sigma; negative q -> offset < 0 -> OP_SPLIT fails; q >= NumStates -> offset >= len(Table) -> OP_1 OP_SPLIT fails)
//  3. `<TableBytes> OP_SWAP OP_SPLIT OP_NIP OP_1 OP_SPLIT OP_DROP` (slices 1-byte cell Table[offset])
//  4. `<0xFF> OP_EQUAL OP_NOT`                        (fails closed if cell == 0xFF trap/absorbing sink)
func BuildDFATransitionLockingScript(dfa core.CompiledDFA) (*script.Script, int, error) {
	if err := dfa.Validate(); err != nil {
		return nil, 0, err
	}
	s := &script.Script{}
	mustOp := func(op byte) error { return s.AppendOpcodes(op) }
	ops := 0
	emitOp := func(op byte) error {
		ops++
		return mustOp(op)
	}

	// 1. 0 <= sigma < NumSymbols
	if err := emitOp(script.OpDUP); err != nil {
		return nil, 0, err
	}
	if err := mustOp(script.Op0); err != nil {
		return nil, 0, err
	}
	if err := appendSmallScriptInt(s, int(dfa.NumSymbols)); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpWITHIN); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpVERIFY); err != nil {
		return nil, 0, err
	}

	// 2. offset = q * NumSymbols + sigma
	if err := emitOp(script.OpSWAP); err != nil {
		return nil, 0, err
	}
	if err := appendSmallScriptInt(s, int(dfa.NumSymbols)); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpMUL); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpADD); err != nil {
		return nil, 0, err
	}

	// 3. Table[offset] via OP_SPLIT + OP_DROP
	if err := s.AppendPushData(dfa.Table); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpSWAP); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpSPLIT); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpNIP); err != nil {
		return nil, 0, err
	}
	if err := mustOp(script.Op1); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpSPLIT); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpDROP); err != nil {
		return nil, 0, err
	}

	// 4. nextQ != 0xFF
	if err := s.AppendPushData([]byte{core.DFATrapState}); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpEQUAL); err != nil {
		return nil, 0, err
	}
	if err := emitOp(script.OpNOT); err != nil {
		return nil, 0, err
	}
	if ops > MaxDFAScriptOpcodes {
		return nil, 0, fmt.Errorf("contracts: DFA script opcode count %d exceeds <15 ceiling", ops)
	}
	return s, ops, nil
}

func appendSmallScriptInt(s *script.Script, n int) error {
	switch {
	case n == -1:
		return s.AppendOpcodes(script.Op1NEGATE)
	case n == 0:
		return s.AppendOpcodes(script.Op0)
	case n >= 1 && n <= 16:
		return s.AppendOpcodes(byte(int(script.Op1) + n - 1))
	case n < -127 || n > 127:
		return errors.New("contracts: script integer outside minimal 1-byte range")
	case n < 0:
		return s.AppendPushData([]byte{byte(-n) | 0x80})
	default:
		if n >= 0x80 {
			return s.AppendPushData([]byte{byte(n), 0x00})
		}
		return s.AppendPushData([]byte{byte(n)})
	}
}

// BuildDFATransitionUnlockingScript encodes `<q> <sigma>` as canonical minimal BSV Script pushes.
func BuildDFATransitionUnlockingScript(q, sigma int) (*script.Script, error) {
	u := &script.Script{}
	if err := appendSmallScriptInt(u, q); err != nil {
		return nil, err
	}
	if err := appendSmallScriptInt(u, sigma); err != nil {
		return nil, err
	}
	return u, nil
}

// VerifyDFATransitionInScriptVM executes the compiled BSV Script DFA gate inside the post-Chronicle
// BSV Script VM (with CLEANSTACK enforced) for (q, sigma).
func VerifyDFATransitionInScriptVM(dfa core.CompiledDFA, q, sigma int) error {
	lockScript, _, err := BuildDFATransitionLockingScript(dfa)
	if err != nil {
		return err
	}
	unlockScript, err := BuildDFATransitionUnlockingScript(q, sigma)
	if err != nil {
		return err
	}
	var zeroHash chainhash.Hash
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:       &zeroHash,
		SourceTxOutIndex: 0,
		UnlockingScript:  unlockScript,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	})
	prevOut := &transaction.TransactionOutput{
		Satoshis:      1,
		LockingScript: lockScript,
	}
	return VerifyInputScriptChronicle(tx, 0, prevOut)
}
