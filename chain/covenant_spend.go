package chain

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/contracts"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

// CovenantSpendRequest describes spending a Rúnar covenant UTXO (Input 0) with optional
// automatic BRC-100 wallet fuel + change handling and mandatory Chronicle Script VM verification.
type CovenantSpendRequest struct {
	InputTx               *transaction.Transaction
	InputBEEF             []byte
	InputVout             uint32
	Outputs               []*transaction.TransactionOutput
	LockTime              uint32
	Sequence              *uint32 // nil => 0xfffffffe if LockTime > 0 else 0xffffffff
	UnlockingScriptLength uint32  // fee-sizing hint when FuelFromWallet == true
	FuelFromWallet        bool    // true => add wallet BRC-29 fuel + change via CreateAction/SignAction; false => self-funded 1-input tx
	Description           string
	Labels                []string
	OutputSpec            *nwallet.OutputTagSpec // optional BRC-100 asset basket + tags for covenant output(s)
	// BuildUnlock is invoked with the assembled transaction (including wallet fuel inputs & change output if any)
	// and must return Input 0's complete unlocking script.
	BuildUnlock func(tx *transaction.Transaction, changePKH []byte, changeSats uint64) (*script.Script, error)
}

// CovenantSpendResult holds the Chronicle-verified signed covenant spending transaction and AtomicBEEF.
type CovenantSpendResult struct {
	Tx               *transaction.Transaction
	BEEF             []byte
	FeeSats          uint64
	SpendSats        uint64
	ChangePKH        []byte
	ChangeSats       uint64
	AlreadyBroadcast bool
}

// BuildCovenantSpendTx builds, unlocks, and verifies (via post-Chronicle Bitcoin Script VM)
// a transaction spending a Rúnar covenant UTXO as Input 0.
// When FuelFromWallet is true, it uses BRC-100 CreateAction(SignAndProcess:false) + SignAction(NoSend:true)
// so wallet UTXOs are atomically reserved and released on any failure, and Broadcast() submits through SpendGuard.
func (p *Port) BuildCovenantSpendTx(ctx context.Context, req CovenantSpendRequest) (*CovenantSpendResult, error) {
	if err := validateCovenantSpendRequest(req); err != nil {
		return nil, err
	}

	seq := resolveCovenantSequence(req)
	prevOut := req.InputTx.Outputs[req.InputVout]

	// Mode A: Self-funded 1-input covenant tx (DisclosureSale.Buy/Refund, NektarAgentVault.*).
	if !req.FuelFromWallet {
		return buildSelfFundedCovenantSpend(ctx, req, prevOut, seq)
	}

	// Mode B: Wallet-fueled multi-input covenant tx (NektarAnchor.Append / NektarAnchor.Rotate).
	return p.buildFueledCovenantSpend(ctx, req, prevOut, seq)
}

func validateCovenantSpendRequest(req CovenantSpendRequest) error {
	if req.InputTx == nil {
		return errors.New("chain: BuildCovenantSpendTx requires InputTx")
	}
	if int(req.InputVout) >= len(req.InputTx.Outputs) || req.InputTx.Outputs[req.InputVout] == nil || req.InputTx.Outputs[req.InputVout].LockingScript == nil {
		return fmt.Errorf("chain: BuildCovenantSpendTx invalid input vout %d", req.InputVout)
	}
	if len(req.Outputs) == 0 {
		return errors.New("chain: BuildCovenantSpendTx requires at least one output")
	}
	if req.BuildUnlock == nil {
		return errors.New("chain: BuildCovenantSpendTx requires BuildUnlock callback")
	}
	return nil
}

func resolveCovenantSequence(req CovenantSpendRequest) uint32 {
	if req.Sequence != nil {
		return *req.Sequence
	}
	if req.LockTime > 0 {
		return 0xfffffffe
	}
	return 0xffffffff
}

func buildSelfFundedCovenantSpend(ctx context.Context, req CovenantSpendRequest, prevOut *transaction.TransactionOutput, seq uint32) (*CovenantSpendResult, error) {
	tx := transaction.NewTransaction()
	tx.LockTime = req.LockTime
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:        req.InputTx.TxID(),
		SourceTxOutIndex:  req.InputVout,
		SourceTransaction: req.InputTx,
		SequenceNumber:    seq,
	})
	var outTotal uint64
	for _, o := range req.Outputs {
		tx.AddOutput(o)
		outTotal += o.Satoshis
	}
	if prevOut.Satoshis < outTotal {
		return nil, fmt.Errorf("chain: self-funded covenant input %d < output sum %d", prevOut.Satoshis, outTotal)
	}
	unlock, err := req.BuildUnlock(tx, make([]byte, 20), 0)
	if err != nil {
		return nil, err
	}
	tx.Inputs[0].UnlockingScript = unlock
	if err := contracts.VerifyInputScriptChronicleCtx(ctx, tx, 0, prevOut); err != nil {
		return nil, err
	}
	beef, err := SafeAtomicBEEF(tx)
	if err != nil {
		return nil, fmt.Errorf("chain: encode covenant AtomicBEEF: %w", err)
	}
	fee := prevOut.Satoshis - outTotal
	return &CovenantSpendResult{
		Tx:        tx,
		BEEF:      beef,
		FeeSats:   fee,
		SpendSats: outTotal + fee,
	}, nil
}

func (p *Port) buildFueledCovenantSpend(ctx context.Context, req CovenantSpendRequest, prevOut *transaction.TransactionOutput, seq uint32) (*CovenantSpendResult, error) {
	if p.wallet == nil {
		return nil, errors.New("chain: wallet not initialized for fueled covenant spend")
	}
	prep, err := prepareFueledCovenantInputs(ctx, req)
	if err != nil {
		return nil, err
	}

	var resID string
	var estFee uint64
	if p.engine == nil {
		// Client mode broadcasts directly inside SignAction: atomically reserve SpendGuard budget BEFORE CreateAction,
		// sizing fee reservation for the full Rúnar covenant unlocking script (ARCH-F1 / STATE-8).
		resID, estFee, err = p.reserveClientSpend(ctx, prep.outTotal, len(prep.wOuts), int(prep.unlockLen), false)
		if err != nil {
			return nil, err
		}
	}
	cancelRes := func() {
		if resID != "" && p.guard != nil {
			p.guard.CancelReservation(resID)
			resID = ""
		}
	}

	noSend := p.engine != nil
	created, err := p.createCovenantAction(ctx, req, prep, seq, noSend)
	if err != nil {
		cancelRes()
		return nil, err
	}
	abortAction := func() {
		if _, aErr := p.wallet.AbortAction(ctx, sdkwallet.AbortActionArgs{Reference: created.SignableTransaction.Reference}, Originator); aErr != nil {
			log.Printf("chain: abort covenant action: %v", aErr)
		}
	}

	unlock, changePKH, changeSats, err := prepareAndVerifyCovenantUnlock(ctx, req, prevOut, created.SignableTransaction.Tx)
	if err != nil {
		cancelRes()
		abortAction()
		return nil, err
	}

	acceptDelayed := false
	var signed *sdkwallet.SignActionResult
	signCall := func() error {
		var sErr error
		signed, sErr = p.wallet.SignAction(ctx, sdkwallet.SignActionArgs{
			Reference: created.SignableTransaction.Reference,
			Spends: map[uint32]sdkwallet.SignActionSpend{
				0: {
					UnlockingScript: append([]byte(nil), (*unlock)...),
					SequenceNumber:  &seq,
				},
			},
			Options: &sdkwallet.SignActionOptions{
				NoSend:                 &noSend,
				AcceptDelayedBroadcast: &acceptDelayed,
			},
		}, Originator)
		return sErr
	}
	if p.engine == nil {
		err = p.trackClientWalletApproval(prep.desc, prep.outTotal, signCall)
	} else {
		err = signCall()
	}
	if err != nil {
		if p.engine == nil && nwallet.IsWalletUserDeclinedError(err) {
			cancelRes()
			abortAction()
			return nil, fmt.Errorf("chain: covenant SignAction: %w: %w", nwallet.ErrWalletUserDeclined, err)
		}
		if p.engine == nil && nwallet.IsUncertainBroadcastError(err) {
			// Remote wallet may already have broadcast: keep SpendGuard reservation intact and never AbortAction.
			return nil, fmt.Errorf("chain: covenant SignAction: %w: %w", nwallet.ErrBroadcastUnknown, err)
		}
		cancelRes()
		abortAction()
		return nil, fmt.Errorf("chain: covenant SignAction: %w", err)
	}

	fArgs := covenantFinalizeArgs{
		resID:            resID,
		txid:             signed.Txid.String(),
		outTotal:         prep.outTotal,
		estFee:           estFee,
		beef:             signed.Tx,
		changePKH:        changePKH,
		changeSats:       changeSats,
		alreadyBroadcast: !noSend,
	}
	if len(fArgs.beef) > 0 {
		_, fArgs.finalTx, _, fArgs.parseErr = guard.ParseBEEF(fArgs.beef, guard.DefaultBound)
	}
	if p.engine == nil {
		return p.finalizeClientCovenantSpend(fArgs)
	}
	return p.finalizeEmbeddedCovenantSpend(ctx, fArgs)
}

type fueledCovenantPrep struct {
	inputBeef []byte
	unlockLen uint32
	desc      string
	labels    []string
	wOuts     []sdkwallet.CreateActionOutput
	outTotal  uint64
}

func prepareFueledCovenantInputs(ctx context.Context, req CovenantSpendRequest) (*fueledCovenantPrep, error) {
	inputBeef := req.InputBEEF
	if len(inputBeef) == 0 {
		var err error
		inputBeef, err = SafeAtomicBEEF(req.InputTx)
		if err != nil {
			return nil, fmt.Errorf("chain: encode InputBEEF for covenant spend: %w", err)
		}
	}
	unlockLen := req.UnlockingScriptLength
	if unlockLen == 0 {
		unlockLen = 5120
	}
	baseDesc := req.Description
	if strings.TrimSpace(baseDesc) == "" {
		baseDesc = nwallet.ActionCovenantSpend().Description
	}
	desc, labels := decorateActionWithContext(ctx, baseDesc, append([]string{"covenant"}, req.Labels...))
	wOuts := make([]sdkwallet.CreateActionOutput, len(req.Outputs))
	var outTotal uint64
	for i, o := range req.Outputs {
		if o == nil || o.LockingScript == nil {
			return nil, fmt.Errorf("chain: covenant output %d has nil locking script", i)
		}
		outTotal += o.Satoshis
		wOuts[i] = sdkwallet.CreateActionOutput{
			LockingScript:     append([]byte(nil), (*o.LockingScript)...),
			Satoshis:          o.Satoshis,
			OutputDescription: desc,
		}
	}
	applyOutputTagSpec(wOuts, req.OutputSpec)
	return &fueledCovenantPrep{
		inputBeef: inputBeef,
		unlockLen: unlockLen,
		desc:      desc,
		labels:    labels,
		wOuts:     wOuts,
		outTotal:  outTotal,
	}, nil
}

func (p *Port) createCovenantAction(ctx context.Context, req CovenantSpendRequest, prep *fueledCovenantPrep, seq uint32, noSend bool) (*sdkwallet.CreateActionResult, error) {
	signAndProc := false
	randomize := false
	acceptDelayed := false
	var lockTimePtr *uint32
	if req.LockTime > 0 {
		lt := req.LockTime
		lockTimePtr = &lt
	}
	var created *sdkwallet.CreateActionResult
	var err error
	createCall := func() error {
		var cErr error
		created, cErr = p.wallet.CreateAction(ctx, sdkwallet.CreateActionArgs{
			Description: prep.desc,
			Labels:      prep.labels,
			InputBEEF:   prep.inputBeef,
			Inputs: []sdkwallet.CreateActionInput{{
				Outpoint:              transaction.Outpoint{Txid: *req.InputTx.TxID(), Index: req.InputVout},
				InputDescription:      prep.desc,
				UnlockingScriptLength: prep.unlockLen,
				SequenceNumber:        &seq,
			}},
			Outputs:  prep.wOuts,
			LockTime: lockTimePtr,
			Options: &sdkwallet.CreateActionOptions{
				SignAndProcess:         &signAndProc,
				NoSend:                 &noSend,
				AcceptDelayedBroadcast: &acceptDelayed,
				RandomizeOutputs:       &randomize,
			},
		}, Originator)
		return cErr
	}
	if p.engine == nil {
		err = p.trackClientWalletApproval(prep.desc, prep.outTotal, createCall)
	} else {
		err = createCall()
	}
	if err != nil {
		if p.engine == nil && nwallet.IsWalletUserDeclinedError(err) {
			return nil, fmt.Errorf("chain: covenant CreateAction: %w: %w", nwallet.ErrWalletUserDeclined, err)
		}
		return nil, fmt.Errorf("chain: covenant CreateAction: %w", err)
	}
	if created == nil || created.SignableTransaction == nil {
		return nil, errors.New("chain: covenant CreateAction did not return SignableTransaction")
	}
	return created, nil
}

func prepareAndVerifyCovenantUnlock(ctx context.Context, req CovenantSpendRequest, prevOut *transaction.TransactionOutput, signableBEEF []byte) (*script.Script, []byte, uint64, error) {
	_, signableTx, _, err := guard.ParseBEEF(signableBEEF, guard.DefaultBound)
	if err != nil || signableTx == nil {
		return nil, nil, 0, fmt.Errorf("chain: parse signable covenant tx: %w", err)
	}
	if len(signableTx.Inputs) == 0 {
		return nil, nil, 0, errors.New("chain: signable covenant tx has no inputs")
	}
	// Ensure Input 0 has its SourceTransaction attached for preimage & Script VM execution.
	if signableTx.Inputs[0].SourceTransaction == nil {
		signableTx.Inputs[0].SourceTransaction = req.InputTx
	}
	changePKH, changeSats, err := extractCovenantChangeOutput(signableTx, len(req.Outputs))
	if err != nil {
		return nil, nil, 0, err
	}
	unlock, err := req.BuildUnlock(signableTx, changePKH, changeSats)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("chain: build covenant unlock: %w", err)
	}
	signableTx.Inputs[0].UnlockingScript = unlock

	// Pre-sign fail-closed Chronicle Script VM gate on Input 0 BEFORE finalizing SignAction!
	if err := contracts.VerifyInputScriptChronicleCtx(ctx, signableTx, 0, prevOut); err != nil {
		return nil, nil, 0, fmt.Errorf("chain: pre-broadcast Chronicle Script VM rejected covenant spend: %w", err)
	}
	return unlock, changePKH, changeSats, nil
}

func extractCovenantChangeOutput(signableTx *transaction.Transaction, reqOutCount int) ([]byte, uint64, error) {
	extraOuts := len(signableTx.Outputs) - reqOutCount
	if extraOuts > 1 {
		return nil, 0, fmt.Errorf("chain: covenant CreateAction produced %d change outputs (stateful covenants support at most 1)", extraOuts)
	}
	if extraOuts != 1 {
		return make([]byte, 20), 0, nil
	}
	chgOut := signableTx.Outputs[reqOutCount]
	if chgOut == nil || chgOut.LockingScript == nil {
		return nil, 0, errors.New("chain: covenant change output missing locking script")
	}
	pkh, ok := contracts.ExtractP2PKH(*chgOut.LockingScript)
	if !ok {
		return nil, 0, errors.New("chain: wallet change output is not standard P2PKH")
	}
	return pkh, chgOut.Satoshis, nil
}

type covenantFinalizeArgs struct {
	resID            string
	txid             string
	outTotal         uint64
	estFee           uint64
	beef             []byte
	finalTx          *transaction.Transaction
	parseErr         error
	changePKH        []byte
	changeSats       uint64
	alreadyBroadcast bool
}

func joinIfRemErr(primary, remErr error) error {
	if remErr != nil {
		return errors.Join(primary, remErr)
	}
	return primary
}

func (p *Port) finalizeClientCovenantSpend(a covenantFinalizeArgs) (*CovenantSpendResult, error) {
	remErr := p.rememberClientTxBytes(a.txid, a.beef, a.finalTx)
	// Unconditionally commit client broadcast spend BEFORE returning any parse error so spentToday never under-counts.
	feeSats, cErr := p.commitClientSpend(a.resID, a.txid, a.outTotal, a.estFee, a.finalTx, false)
	if cErr != nil {
		return nil, joinIfRemErr(cErr, remErr)
	}
	if a.parseErr != nil {
		return nil, joinIfRemErr(fmt.Errorf("chain: parse signed covenant AtomicBEEF: %w", a.parseErr), remErr)
	}
	if a.finalTx == nil {
		return nil, joinIfRemErr(fmt.Errorf("chain: SignAction did not return parseable tx for %s", a.txid), remErr)
	}
	beef := a.beef
	if len(beef) == 0 {
		var err error
		beef, err = SafeAtomicBEEF(a.finalTx)
		if err != nil {
			return nil, joinIfRemErr(err, remErr)
		}
	}
	if remErr != nil {
		return nil, remErr
	}
	return &CovenantSpendResult{
		Tx:               a.finalTx,
		BEEF:             beef,
		FeeSats:          feeSats,
		SpendSats:        a.outTotal + feeSats,
		ChangePKH:        a.changePKH,
		ChangeSats:       a.changeSats,
		AlreadyBroadcast: a.alreadyBroadcast,
	}, nil
}

func (p *Port) abortNoSendOrJoin(ctx context.Context, txid string, primary error) error {
	if aErr := p.engine.AbortNoSendByTxID(ctx, txid); aErr != nil {
		return errors.Join(primary, fmt.Errorf("abort nosend: %w", aErr))
	}
	return primary
}

func (p *Port) finalizeEmbeddedCovenantSpend(ctx context.Context, a covenantFinalizeArgs) (*CovenantSpendResult, error) {
	if a.parseErr != nil {
		return nil, p.abortNoSendOrJoin(ctx, a.txid, fmt.Errorf("chain: parse signed covenant AtomicBEEF: %w", a.parseErr))
	}
	finalTx := a.finalTx
	if finalTx == nil {
		var err error
		finalTx, err = p.engine.LoadParsedTx(ctx, a.txid)
		if err != nil {
			return nil, p.abortNoSendOrJoin(ctx, a.txid, err)
		}
	}
	if finalTx == nil {
		return nil, fmt.Errorf("chain: SignAction did not return parseable tx for %s", a.txid)
	}
	beef := a.beef
	if len(beef) == 0 {
		var err error
		beef, err = SafeAtomicBEEF(finalTx)
		if err != nil {
			return nil, p.abortNoSendOrJoin(ctx, a.txid, err)
		}
	}

	feeSats := nwallet.ComputeTxFee(finalTx)
	if feeSats == 0 {
		feeSats = p.engine.TxFeeSats(ctx, a.txid)
	}

	return &CovenantSpendResult{
		Tx:               finalTx,
		BEEF:             beef,
		FeeSats:          feeSats,
		SpendSats:        a.outTotal + feeSats,
		ChangePKH:        a.changePKH,
		ChangeSats:       a.changeSats,
		AlreadyBroadcast: a.alreadyBroadcast,
	}, nil
}
