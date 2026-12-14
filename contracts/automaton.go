//go:build !nektar_lite

package contracts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	AutomatonTreeDepth = 8
	AutomatonTreeWidth = 1 << AutomatonTreeDepth // 256 leaves
)

var (
	tagAutomatonDelta = []byte("nektar:automaton:delta:v1")
	tagAutomatonEvent = []byte("nektar:automaton:event:v1")
	tagAutomatonFinal = []byte("nektar:automaton:final:v1")
	tagAutomatonEmpty = []byte("nektar:automaton:empty:v1")
)

// AutomatonState holds the full on-chain consensus state of a NektarAutomaton UTXO (Paper §§3-4).
type AutomatonState struct {
	OwnerPKH    []byte `json:"ownerPkh"`    // 20B hash160(owner pubkey)
	DeltaRoot   []byte `json:"deltaRoot"`   // 32B depth-8 Merkle root of transition rules delta
	FinalRoot   []byte `json:"finalRoot"`   // 32B depth-8 Merkle root of accepting states F
	StateQ      []byte `json:"stateQ"`      // 32B current state q_i
	StepCount   uint64 `json:"stepCount"`   // cumulative executed transitions
	HistoryRoot []byte `json:"historyRoot"` // 32B chained event history root
	Halted      bool   `json:"halted"`      // true when sealed in an accepting state q in F
}

// Validate checks NektarAutomaton state invariants fail-closed.
func (s AutomatonState) Validate() error {
	if len(s.OwnerPKH) != 20 {
		return fmt.Errorf("contracts: automaton ownerPkh must be 20 bytes, got %d", len(s.OwnerPKH))
	}
	for name, b := range map[string][]byte{
		"deltaRoot":   s.DeltaRoot,
		"finalRoot":   s.FinalRoot,
		"stateQ":      s.StateQ,
		"historyRoot": s.HistoryRoot,
	} {
		if len(b) != 32 {
			return fmt.Errorf("contracts: automaton %s must be 32 bytes, got %d", name, len(b))
		}
	}
	if s.StepCount > math.MaxInt64 {
		return errors.New("contracts: automaton stepCount overflows int64")
	}
	return nil
}

func (s AutomatonState) toStateMap() map[string]any {
	halted := int64(0)
	if s.Halted {
		halted = 1
	}
	return map[string]any{
		"ownerPkh":    s.OwnerPKH,
		"deltaRoot":   s.DeltaRoot,
		"finalRoot":   s.FinalRoot,
		"stateQ":      s.StateQ,
		"stepCount":   int64(s.StepCount), //nolint:gosec // bounded by Validate() <= math.MaxInt64
		"historyRoot": s.HistoryRoot,
		"halted":      halted,
	}
}

// AutomatonDeltaRule encodes one transition rule delta(FromQ, SymDigest) = NextQ.
type AutomatonDeltaRule struct {
	FromQ     []byte
	SymDigest []byte
	NextQ     []byte
}

// AutomatonDeltaLeaf computes Hash256("nektar:automaton:delta:v1" || fromQ || symDigest || nextQ).
func AutomatonDeltaLeaf(fromQ, symDigest, nextQ []byte) ([]byte, error) {
	if len(fromQ) != 32 || len(symDigest) != 32 || len(nextQ) != 32 {
		return nil, errors.New("contracts: automaton delta rule digests must each be 32 bytes")
	}
	return core.DSHA256(core.Concat(tagAutomatonDelta, fromQ, symDigest, nextQ)), nil
}

// AutomatonFinalLeaf computes Hash256("nektar:automaton:final:v1" || stateQ).
func AutomatonFinalLeaf(stateQ []byte) ([]byte, error) {
	if len(stateQ) != 32 {
		return nil, errors.New("contracts: automaton final stateQ must be 32 bytes")
	}
	return core.DSHA256(core.Concat(tagAutomatonFinal, stateQ)), nil
}

// AutomatonNextHistory computes the chained HistoryRoot update matching NektarAutomaton.Step().
func AutomatonNextHistory(prevHistory, fromQ, symDigest, nextQ, outHash []byte) ([]byte, error) {
	if len(prevHistory) != 32 || len(fromQ) != 32 || len(symDigest) != 32 || len(nextQ) != 32 || len(outHash) != 32 {
		return nil, errors.New("contracts: automaton history inputs must all be 32 bytes")
	}
	ev := core.DSHA256(core.Concat(tagAutomatonEvent, fromQ, symDigest, nextQ, outHash))
	return core.DSHA256(core.Concat(prevHistory, ev)), nil
}

// AutomatonMerkle8 is a fixed depth-8 (256-leaf) double-SHA-256 Merkle tree matching foldMerkle8 in NektarAutomaton.runar.go.
type AutomatonMerkle8 struct {
	levels [AutomatonTreeDepth + 1][][]byte
}

// BuildAutomatonMerkle8 builds a depth-8 (256-leaf) Merkle tree, padding unused slots with a domain-separated empty leaf.
func BuildAutomatonMerkle8(leaves [][]byte) (*AutomatonMerkle8, error) {
	if len(leaves) > AutomatonTreeWidth {
		return nil, fmt.Errorf("contracts: automaton tree exceeds %d leaves (%d)", AutomatonTreeWidth, len(leaves))
	}
	emptyLeaf := core.DSHA256(tagAutomatonEmpty)
	lvl0 := make([][]byte, AutomatonTreeWidth)
	for i := range AutomatonTreeWidth {
		if i < len(leaves) {
			if len(leaves[i]) != 32 {
				return nil, fmt.Errorf("contracts: automaton leaf %d must be 32 bytes", i)
			}
			lvl0[i] = append([]byte(nil), leaves[i]...)
		} else {
			lvl0[i] = append([]byte(nil), emptyLeaf...)
		}
	}
	t := &AutomatonMerkle8{}
	t.levels[0] = lvl0
	for d := range AutomatonTreeDepth {
		prev := t.levels[d]
		next := make([][]byte, len(prev)/2)
		for i := 0; i < len(prev); i += 2 {
			next[i/2] = core.DSHA256(core.Concat(prev[i], prev[i+1]))
		}
		t.levels[d+1] = next
	}
	return t, nil
}

// Root returns the 32-byte Merkle root of t.
func (t *AutomatonMerkle8) Root() []byte {
	if t == nil || len(t.levels[AutomatonTreeDepth]) == 0 {
		return nil
	}
	return append([]byte(nil), t.levels[AutomatonTreeDepth][0]...)
}

// Prove returns the 256-byte sibling path and 8-byte direction vector for leaf index idx.
func (t *AutomatonMerkle8) Prove(idx int) (path256 []byte, dirs8 []byte, err error) {
	if t == nil || idx < 0 || idx >= AutomatonTreeWidth {
		return nil, nil, fmt.Errorf("contracts: automaton proof index %d out of [0, %d)", idx, AutomatonTreeWidth)
	}
	path := make([]byte, 0, AutomatonTreeDepth*32)
	dirs := make([]byte, AutomatonTreeDepth)
	pos := idx
	for d := range AutomatonTreeDepth {
		sib := t.levels[d][pos^1]
		path = append(path, sib...)
		if pos&1 == 1 {
			dirs[d] = 0x01
		} else {
			dirs[d] = 0x00
		}
		pos >>= 1
	}
	return path, dirs, nil
}

// EncodeAutomatonLockingScript builds the L1-spendable NektarAutomaton locking script.
func EncodeAutomatonLockingScript(st AutomatonState) (*script.Script, error) {
	if err := st.Validate(); err != nil {
		return nil, err
	}
	art, err := LoadFullArtifact("NektarAutomaton")
	if err != nil {
		return nil, err
	}
	return BuildStatefulLockingScript(art, nil, st.toStateMap())
}

// DecodeNektarAutomaton verifies that scriptBytes matches the embedded NektarAutomaton code prefix
// and decodes its OP_RETURN state payload into AutomatonState.
func DecodeNektarAutomaton(scriptBytes []byte) (*AutomatonState, error) {
	art, err := LoadFullArtifact("NektarAutomaton")
	if err != nil {
		return nil, err
	}
	codePart, err := BuildCodePart(art, nil)
	if err != nil {
		return nil, err
	}
	if len(scriptBytes) <= len(codePart) || !bytes.Equal(scriptBytes[:len(codePart)], codePart) || scriptBytes[len(codePart)] != 0x6a {
		return nil, errors.New("contracts: locking script code does not match NektarAutomaton artifact")
	}
	fields, err := DeserializeStateFields(art.StateFields, scriptBytes[len(codePart)+1:])
	if err != nil {
		return nil, err
	}
	rawStep := fields["stepCount"].(int64)
	if rawStep < 0 {
		return nil, errors.New("contracts: negative automaton stepCount")
	}
	st := &AutomatonState{
		OwnerPKH:    fields["ownerPkh"].([]byte),
		DeltaRoot:   fields["deltaRoot"].([]byte),
		FinalRoot:   fields["finalRoot"].([]byte),
		StateQ:      fields["stateQ"].([]byte),
		StepCount:   uint64(rawStep), //nolint:gosec // checked rawStep >= 0 above
		HistoryRoot: fields["historyRoot"].([]byte),
		Halted:      fields["halted"].(int64) != 0,
	}
	if err := st.Validate(); err != nil {
		return nil, err
	}
	return st, nil
}

// AutomatonStepParams bundles arguments for BuildAutomatonStepTx.
type AutomatonStepParams struct {
	PrevTx       *transaction.Transaction
	PrevVout     uint32
	SymDigest    []byte
	NextQ        []byte
	OutHash      []byte
	DeltaPath    []byte
	DeltaDirs    []byte
	ChangePKH    []byte
	ChangeAmount uint64
	OwnerSigner  CovenantSighashSigner
}

// BuildAutomatonStepTx constructs, signs, and Chronicle-VM-verifies a NektarAutomaton.Step() transaction.
func BuildAutomatonStepTx(ctx context.Context, p AutomatonStepParams) (*transaction.Transaction, *AutomatonState, error) {
	if p.PrevTx == nil || int(p.PrevVout) >= len(p.PrevTx.Outputs) || p.PrevTx.Outputs[p.PrevVout] == nil || p.PrevTx.Outputs[p.PrevVout].LockingScript == nil {
		return nil, nil, errors.New("contracts: invalid automaton prevTx or prevVout")
	}
	if p.OwnerSigner == nil {
		return nil, nil, errors.New("contracts: AutomatonStep requires ownerSigner")
	}
	if len(p.DeltaPath) != 256 || len(p.DeltaDirs) != 8 {
		return nil, nil, errors.New("contracts: AutomatonStep requires 256B deltaPath and 8B deltaDirs")
	}
	prevOut := p.PrevTx.Outputs[p.PrevVout]
	prevScript := []byte(*prevOut.LockingScript)
	prevState, err := DecodeNektarAutomaton(prevScript)
	if err != nil {
		return nil, nil, err
	}
	if prevState.Halted {
		return nil, nil, errors.New("contracts: AutomatonStep refused: automaton is halted")
	}
	nextHistory, err := AutomatonNextHistory(prevState.HistoryRoot, prevState.StateQ, p.SymDigest, p.NextQ, p.OutHash)
	if err != nil {
		return nil, nil, err
	}
	nextState := *prevState
	nextState.StateQ = append([]byte(nil), p.NextQ...)
	nextState.StepCount = prevState.StepCount + 1
	nextState.HistoryRoot = nextHistory
	nextLock, err := EncodeAutomatonLockingScript(nextState)
	if err != nil {
		return nil, nil, err
	}

	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:        p.PrevTx.TxID(),
		SourceTxOutIndex:  p.PrevVout,
		SourceTransaction: p.PrevTx,
		SequenceNumber:    0xffffffff,
	})
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: nextLock})
	changePKH := make([]byte, 20)
	if p.ChangeAmount > 0 {
		p2pkh, pErr := P2PKHLockingScript(p.ChangePKH)
		if pErr != nil {
			return nil, nil, pErr
		}
		changePKH = p.ChangePKH
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: p.ChangeAmount, LockingScript: p2pkh})
	}

	art, err := LoadFullArtifact("NektarAutomaton")
	if err != nil {
		return nil, nil, err
	}
	codePart, err := BuildCodePart(art, nil)
	if err != nil {
		return nil, nil, err
	}
	codeSepIdx := ResolveMethodCodeSepOffset(art, prevScript, 0)
	preimage, err := ComputeOpPushTxPreimage(tx, 0, prevScript, prevOut.Satoshis, codeSepIdx, sighash.AllForkID)
	if err != nil {
		return nil, nil, fmt.Errorf("contracts: AutomatonStep preimage: %w", err)
	}
	sigWithFlag, pubCompressed, err := p.OwnerSigner(ctx, prevState.OwnerPKH, core.DSHA256(preimage))
	if err != nil {
		return nil, nil, fmt.Errorf("contracts: AutomatonStep sign: %w", err)
	}
	unlock, err := BuildMethodUnlockingScript(art, "step", codePart, []any{
		sigWithFlag,
		pubCompressed,
		p.SymDigest,
		p.NextQ,
		p.OutHash,
		p.DeltaPath,
		p.DeltaDirs,
		changePKH,
		p.ChangeAmount,
		preimage,
	})
	if err != nil {
		return nil, nil, err
	}
	tx.Inputs[0].UnlockingScript = unlock

	if err := VerifyInputScriptChronicleCtx(ctx, tx, 0, prevOut); err != nil {
		return nil, nil, fmt.Errorf("contracts: NektarAutomaton.Step failed Chronicle VM gate: %w", err)
	}
	return tx, &nextState, nil
}

// AutomatonHaltParams bundles arguments for BuildAutomatonHaltTx.
type AutomatonHaltParams struct {
	PrevTx       *transaction.Transaction
	PrevVout     uint32
	FinalPath    []byte
	FinalDirs    []byte
	ChangePKH    []byte
	ChangeAmount uint64
	OwnerSigner  CovenantSighashSigner
}

// BuildAutomatonHaltTx constructs, signs, and Chronicle-VM-verifies a NektarAutomaton.Halt() transaction.
func BuildAutomatonHaltTx(ctx context.Context, p AutomatonHaltParams) (*transaction.Transaction, *AutomatonState, error) {
	if p.PrevTx == nil || int(p.PrevVout) >= len(p.PrevTx.Outputs) || p.PrevTx.Outputs[p.PrevVout] == nil || p.PrevTx.Outputs[p.PrevVout].LockingScript == nil {
		return nil, nil, errors.New("contracts: invalid automaton prevTx or prevVout")
	}
	if p.OwnerSigner == nil {
		return nil, nil, errors.New("contracts: AutomatonHalt requires ownerSigner")
	}
	if len(p.FinalPath) != 256 || len(p.FinalDirs) != 8 {
		return nil, nil, errors.New("contracts: AutomatonHalt requires 256B finalPath and 8B finalDirs")
	}
	prevOut := p.PrevTx.Outputs[p.PrevVout]
	prevScript := []byte(*prevOut.LockingScript)
	prevState, err := DecodeNektarAutomaton(prevScript)
	if err != nil {
		return nil, nil, err
	}
	if prevState.Halted {
		return nil, nil, errors.New("contracts: AutomatonHalt refused: automaton is already halted")
	}
	nextState := *prevState
	nextState.Halted = true
	nextLock, err := EncodeAutomatonLockingScript(nextState)
	if err != nil {
		return nil, nil, err
	}

	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:        p.PrevTx.TxID(),
		SourceTxOutIndex:  p.PrevVout,
		SourceTransaction: p.PrevTx,
		SequenceNumber:    0xffffffff,
	})
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: nextLock})
	changePKH := make([]byte, 20)
	if p.ChangeAmount > 0 {
		p2pkh, pErr := P2PKHLockingScript(p.ChangePKH)
		if pErr != nil {
			return nil, nil, pErr
		}
		changePKH = p.ChangePKH
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: p.ChangeAmount, LockingScript: p2pkh})
	}

	art, err := LoadFullArtifact("NektarAutomaton")
	if err != nil {
		return nil, nil, err
	}
	codePart, err := BuildCodePart(art, nil)
	if err != nil {
		return nil, nil, err
	}
	codeSepIdx := ResolveMethodCodeSepOffset(art, prevScript, 1)
	preimage, err := ComputeOpPushTxPreimage(tx, 0, prevScript, prevOut.Satoshis, codeSepIdx, sighash.AllForkID)
	if err != nil {
		return nil, nil, fmt.Errorf("contracts: AutomatonHalt preimage: %w", err)
	}
	sigWithFlag, pubCompressed, err := p.OwnerSigner(ctx, prevState.OwnerPKH, core.DSHA256(preimage))
	if err != nil {
		return nil, nil, fmt.Errorf("contracts: AutomatonHalt sign: %w", err)
	}
	unlock, err := BuildMethodUnlockingScript(art, "halt", codePart, []any{
		sigWithFlag,
		pubCompressed,
		p.FinalPath,
		p.FinalDirs,
		changePKH,
		p.ChangeAmount,
		preimage,
	})
	if err != nil {
		return nil, nil, err
	}
	tx.Inputs[0].UnlockingScript = unlock

	if err := VerifyInputScriptChronicleCtx(ctx, tx, 0, prevOut); err != nil {
		return nil, nil, fmt.Errorf("contracts: NektarAutomaton.Halt failed Chronicle VM gate: %w", err)
	}
	return tx, &nextState, nil
}

// BuildAutomatonStepUnlock builds the unlocking script for inputIdx of spendTx spending a NektarAutomaton
// UTXO via Step(), compatible with chain.Port.BuildCovenantSpendTx (multi-input wallet-fueled L1 broadcast).
func BuildAutomatonStepUnlock(
	ctx context.Context,
	spendTx *transaction.Transaction,
	inputIdx uint32,
	prevOut *transaction.TransactionOutput,
	symDigest, nextQ, outHash, deltaPath, deltaDirs, changePKH []byte,
	changeSats uint64,
	signer CovenantSighashSigner,
) (*script.Script, error) {
	if spendTx == nil || prevOut == nil || prevOut.LockingScript == nil {
		return nil, errors.New("contracts: nil spendTx or prevOut for AutomatonStep")
	}
	prevScript := []byte(*prevOut.LockingScript)
	prevState, err := DecodeNektarAutomaton(prevScript)
	if err != nil {
		return nil, err
	}
	art, err := LoadFullArtifact("NektarAutomaton")
	if err != nil {
		return nil, err
	}
	codePart, err := BuildCodePart(art, nil)
	if err != nil {
		return nil, err
	}
	codeSepIdx := ResolveMethodCodeSepOffset(art, prevScript, 0)
	preimage, err := ComputeOpPushTxPreimage(spendTx, int(inputIdx), prevScript, prevOut.Satoshis, codeSepIdx, sighash.AllForkID)
	if err != nil {
		return nil, err
	}
	sigWithFlag, pubCompressed, err := signer(ctx, prevState.OwnerPKH, core.DSHA256(preimage))
	if err != nil {
		return nil, err
	}
	cPKH := make([]byte, 20)
	if changeSats > 0 && len(changePKH) == 20 {
		cPKH = changePKH
	}
	unlock, err := BuildMethodUnlockingScript(art, "step", codePart, []any{
		sigWithFlag,
		pubCompressed,
		symDigest,
		nextQ,
		outHash,
		deltaPath,
		deltaDirs,
		cPKH,
		changeSats,
		preimage,
	})
	if err != nil {
		return nil, err
	}
	spendTx.Inputs[inputIdx].UnlockingScript = unlock
	if err := VerifyInputScriptChronicleCtx(ctx, spendTx, int(inputIdx), prevOut); err != nil {
		return nil, fmt.Errorf("contracts: NektarAutomaton.Step failed Chronicle VM gate: %w", err)
	}
	return unlock, nil
}

// BuildAutomatonHaltUnlock builds the unlocking script for inputIdx of spendTx spending a NektarAutomaton
// UTXO via Halt(), compatible with chain.Port.BuildCovenantSpendTx (multi-input wallet-fueled L1 broadcast).
func BuildAutomatonHaltUnlock(
	ctx context.Context,
	spendTx *transaction.Transaction,
	inputIdx uint32,
	prevOut *transaction.TransactionOutput,
	finalPath, finalDirs, changePKH []byte,
	changeSats uint64,
	signer CovenantSighashSigner,
) (*script.Script, error) {
	if spendTx == nil || prevOut == nil || prevOut.LockingScript == nil {
		return nil, errors.New("contracts: nil spendTx or prevOut for AutomatonHalt")
	}
	prevScript := []byte(*prevOut.LockingScript)
	prevState, err := DecodeNektarAutomaton(prevScript)
	if err != nil {
		return nil, err
	}
	art, err := LoadFullArtifact("NektarAutomaton")
	if err != nil {
		return nil, err
	}
	codePart, err := BuildCodePart(art, nil)
	if err != nil {
		return nil, err
	}
	codeSepIdx := ResolveMethodCodeSepOffset(art, prevScript, 1)
	preimage, err := ComputeOpPushTxPreimage(spendTx, int(inputIdx), prevScript, prevOut.Satoshis, codeSepIdx, sighash.AllForkID)
	if err != nil {
		return nil, err
	}
	sigWithFlag, pubCompressed, err := signer(ctx, prevState.OwnerPKH, core.DSHA256(preimage))
	if err != nil {
		return nil, err
	}
	cPKH := make([]byte, 20)
	if changeSats > 0 && len(changePKH) == 20 {
		cPKH = changePKH
	}
	unlock, err := BuildMethodUnlockingScript(art, "halt", codePart, []any{
		sigWithFlag,
		pubCompressed,
		finalPath,
		finalDirs,
		cPKH,
		changeSats,
		preimage,
	})
	if err != nil {
		return nil, err
	}
	spendTx.Inputs[inputIdx].UnlockingScript = unlock
	if err := VerifyInputScriptChronicleCtx(ctx, spendTx, int(inputIdx), prevOut); err != nil {
		return nil, fmt.Errorf("contracts: NektarAutomaton.Halt failed Chronicle VM gate: %w", err)
	}
	return unlock, nil
}
