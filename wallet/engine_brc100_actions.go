package wallet

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/chainview"
	"github.com/lightwebinc/bcommon/guard"
	"slices"
	"strings"
	"time"
)

// -----------------------------------------------------------------------------
// BRC-100 CreateAction, SignAction, AbortAction
// -----------------------------------------------------------------------------

func (e *Engine) CreateAction(ctx context.Context, args sdkwallet.CreateActionArgs, _ string) (*sdkwallet.CreateActionResult, error) {
	signAndProc := true
	noSend := false
	acceptDelayed := e.profile.DefaultAcceptDelayed
	if args.Options != nil {
		if args.Options.SignAndProcess != nil {
			signAndProc = *args.Options.SignAndProcess
		}
		if args.Options.NoSend != nil {
			noSend = *args.Options.NoSend
		}
		if args.Options.AcceptDelayedBroadcast != nil {
			acceptDelayed = *args.Options.AcceptDelayedBroadcast
		}
	}

	extInputs, inBeef, extSum, extraScriptBytes, err := e.parseExternalActionInputs(args)
	if err != nil {
		return nil, err
	}

	plannedOuts, outSum, extOutSum := buildPlannedOutputs(args.Outputs, e.fundScript)
	plannedOutBytes := plannedOutputsWireBytes(plannedOuts)
	// Fast-fail genuinely empty 0-sat wallets before calling remote ARC /policy fee discovery
	// (shaves 2-4s off cold-start probes), while allowing concurrent callers to proceed into
	// reserveWalletUTXOsWithWait whenever sibling goroutines transiently hold in-flight UTXOs.
	if extSum <= outSum {
		if bal, bErr := e.Balance(ctx); bErr == nil && bal.SpendableSats == 0 && e.reservedSpendingPoolSats(ctx) == 0 {
			return nil, ErrInsufficient
		}
	}
	fees := e.activeFees(ctx)

	estWalletIns := 1
	if extSum > outSum {
		estWalletIns = 0
	}
	estBytes := 12 + extraScriptBytes + estWalletIns*149 + plannedOutBytes + 34
	estFee, fErr := fees.For(estBytes)
	if fErr != nil {
		return nil, fErr
	}

	var needFromWallet uint64
	if outSum+estFee > extSum {
		needFromWallet = (outSum + estFee) - extSum
	}

	ref := randomActionRef()
	var txRowID int64
	var walletIns []reservedUTXO
	var walletSum uint64
	rollback := func() {
		if txRowID > 0 {
			e.releaseTxReservation(ctx, txRowID)
		} else {
			e.releaseMemoryUTXOs(walletIns)
		}
	}

	if signAndProc {
		walletIns, walletSum, err = e.reserveMemoryUTXOsWithWait(ctx, needFromWallet, nil)
	} else {
		txRowID, walletIns, walletSum, err = e.reserveWalletUTXOsWithWait(ctx, ref, args.Description, args.Labels, needFromWallet, nil)
	}
	if err != nil {
		return nil, err
	}

	// Re-check multi-input fee bump up to 3 times if combining multiple small UTXOs raises fee above reserved sum.
	for range 3 {
		actualEstBytes := 12 + extraScriptBytes + len(walletIns)*149 + plannedOutBytes + 34
		actualEstFee, fErr := fees.For(actualEstBytes)
		if fErr != nil {
			rollback()
			return nil, fErr
		}
		if extSum+walletSum >= outSum+actualEstFee {
			break
		}
		rollback()
		need2 := (outSum + actualEstFee) - extSum
		if signAndProc {
			walletIns, walletSum, err = e.reserveMemoryUTXOsWithWait(ctx, need2, nil)
		} else {
			txRowID, walletIns, walletSum, err = e.reserveWalletUTXOsWithWait(ctx, ref, args.Description, args.Labels, need2, nil)
		}
		if err != nil {
			return nil, err
		}
	}

	if err := e.attachReservedParents(ctx, walletIns); err != nil {
		rollback()
		return nil, err
	}

	version := uint32(1)
	if args.Version != nil && *args.Version > 0 {
		version = *args.Version
	}
	var lockTime uint32
	if args.LockTime != nil {
		lockTime = *args.LockTime
	}

	hint := externalSpendFromCtx(ctx)
	extSpend := extOutSum
	if hint.set {
		if !hint.sweepAll {
			extSpend = hint.sats
		}
	}

	if !signAndProc {
		return e.buildTwoPhaseUnsignedAction(ctx, txRowID, ref, extInputs, inBeef, walletIns, plannedOuts, version, lockTime, extSpend, fees)
	}

	return e.finishSignedAction(ctx, txRowID, ref, args.Description, args.Labels, extInputs, inBeef, walletIns, plannedOuts, version, lockTime, extSpend, fees, noSend, acceptDelayed)
}

func (e *Engine) parseExternalActionInputs(args sdkwallet.CreateActionArgs) ([]pendingExternalInput, *transaction.Beef, uint64, int, error) {
	if len(args.Inputs) == 0 {
		return nil, nil, 0, 0, nil
	}
	if len(args.InputBEEF) == 0 {
		return nil, nil, 0, 0, fmt.Errorf("%w: InputBEEF required when CreateAction specifies external Inputs", ErrInvalidArgs)
	}
	inBeef, _, _, err := guard.ParseBEEF(args.InputBEEF, guard.DefaultBound)
	if err != nil || inBeef == nil {
		return nil, nil, 0, 0, fmt.Errorf("%w: invalid InputBEEF: %w", ErrInvalidArgs, err)
	}
	out := make([]pendingExternalInput, 0, len(args.Inputs))
	var sum uint64
	var extraBytes int
	for i, in := range args.Inputs {
		srcID := in.Outpoint.Txid.String()
		srcTx := inBeef.FindTransaction(srcID)
		if srcTx == nil || int(in.Outpoint.Index) >= len(srcTx.Outputs) || srcTx.Outputs[in.Outpoint.Index] == nil {
			return nil, nil, 0, 0, fmt.Errorf("%w: external input %d (%s.%d) missing from InputBEEF", ErrInvalidArgs, i, srcID, in.Outpoint.Index)
		}
		prevOut := srcTx.Outputs[in.Outpoint.Index]
		seq := uint32(transaction.DefaultSequenceNumber)
		if in.SequenceNumber != nil {
			seq = *in.SequenceNumber
		}
		uLen := in.UnlockingScriptLength
		if len(in.UnlockingScript) > 0 {
			uLen = uint32(len(in.UnlockingScript))
		} else if uLen == 0 {
			uLen = 108
		}
		extraBytes += 41 + int(uLen)
		sum += prevOut.Satoshis
		out = append(out, pendingExternalInput{
			TxID:                  srcID,
			Vout:                  in.Outpoint.Index,
			Satoshis:              prevOut.Satoshis,
			LockingScript:         append([]byte(nil), (*prevOut.LockingScript)...),
			UnlockingScript:       append([]byte(nil), in.UnlockingScript...),
			UnlockingScriptLength: uLen,
			SequenceNumber:        seq,
		})
	}
	return out, inBeef, sum, extraBytes, nil
}

func buildPlannedOutputs(outs []sdkwallet.CreateActionOutput, fundScript *script.Script) ([]pendingPlannedOutput, uint64, uint64) {
	planned := make([]pendingPlannedOutput, 0, len(outs)+1)
	var outSum, extOutSum uint64
	fundBytes := []byte(*fundScript)
	for _, o := range outs {
		basket := strings.TrimSpace(o.Basket)
		keyKind := KeyKindCustom
		if bytes.Equal(o.LockingScript, fundBytes) {
			keyKind = KeyKindFund
			if basket == "" {
				basket = BasketDefault
			}
		}
		outSum += o.Satoshis
		if !IsSpendingBasket(basket) {
			extOutSum += o.Satoshis
		}
		planned = append(planned, pendingPlannedOutput{
			LockingScript:      append([]byte(nil), o.LockingScript...),
			Satoshis:           o.Satoshis,
			Basket:             basket,
			KeyKind:            keyKind,
			Tags:               NormalizeActionLabels(o.Tags...),
			CustomInstructions: o.CustomInstructions,
			OutputDescription:  o.OutputDescription,
		})
	}
	return planned, outSum, extOutSum
}

func varIntWireLen(n int) int {
	switch {
	case n < 0xfd:
		return 1
	case n <= 0xffff:
		return 3
	case n <= 0xffffffff:
		return 5
	default:
		return 9
	}
}

func plannedOutputsWireBytes(outs []pendingPlannedOutput) int {
	total := 0
	for _, po := range outs {
		total += 8 + varIntWireLen(len(po.LockingScript)) + len(po.LockingScript)
	}
	return total
}

func (e *Engine) buildTwoPhaseUnsignedAction(
	ctx context.Context,
	txRowID int64,
	ref string,
	extInputs []pendingExternalInput,
	inBeef *transaction.Beef,
	walletIns []reservedUTXO,
	plannedOuts []pendingPlannedOutput,
	version, lockTime uint32,
	extSpend uint64,
	fees interface{ For(int) (uint64, error) },
) (*sdkwallet.CreateActionResult, error) {
	var inSum, outSum uint64
	var extBytes int
	for _, ei := range extInputs {
		inSum += ei.Satoshis
		extBytes += 41 + int(ei.UnlockingScriptLength)
	}
	for _, wi := range walletIns {
		inSum += wi.Satoshis
	}
	for _, po := range plannedOuts {
		outSum += po.Satoshis
	}

	dust := DefaultNetworkFees.Dust
	estSizeWithChange := 10 + extBytes + len(walletIns)*149 + plannedOutputsWireBytes(plannedOuts) + 34
	feeSats, err := fees.For(estSizeWithChange)
	if err != nil {
		e.releaseTxReservation(ctx, txRowID)
		return nil, err
	}
	if inSum < outSum+feeSats {
		e.releaseTxReservation(ctx, txRowID)
		return nil, fmt.Errorf("%w: inputs %d < outputs %d + fee %d", ErrInsufficient, inSum, outSum, feeSats)
	}

	outsWithChange := slices.Clone(plannedOuts)
	if rest := inSum - outSum - feeSats; rest >= dust {
		outsWithChange = append(outsWithChange, pendingPlannedOutput{
			LockingScript: append([]byte(nil), (*e.fundScript)...),
			Satoshis:      rest,
			Basket:        BasketDefault,
			KeyKind:       KeyKindFund,
			IsChange:      true,
		})
	} else {
		feeSats = inSum - outSum
	}

	tx := e.assembleUnsignedSkeleton(extInputs, inBeef, walletIns, outsWithChange, version, lockTime)
	signableBEEF, err := SafeAtomicBEEF(tx)
	if err != nil {
		e.releaseTxReservation(ctx, txRowID)
		return nil, fmt.Errorf("wallet: encode signable BEEF: %w", err)
	}

	meta := pendingActionMeta{
		ExternalInputs: extInputs,
		WalletInputs:   walletIns,
		Outputs:        outsWithChange,
		LockTime:       lockTime,
		Version:        version,
		FeeSats:        feeSats,
		ExternalSpend:  extSpend,
	}
	metaBytes, _ := json.Marshal(meta)

	var rawInBeef []byte
	if inBeef != nil {
		rawInBeef, _ = inBeef.Bytes()
	}

	e.utxoMu.Lock()
	_, uErr := e.sqlDB.ExecContext(ctx, `
		UPDATE wallet_txs
		SET pending_json = ?, atomic_beef = ?, fee_sats = ?, external_spend = ?, version = ?, lock_time = ?, updated_at = ?
		WHERE id = ?`,
		string(metaBytes), rawInBeef, feeSats, extSpend, version, lockTime, time.Now().Unix(), txRowID,
	)
	e.utxoMu.Unlock()
	if uErr != nil {
		e.releaseTxReservation(ctx, txRowID)
		return nil, uErr
	}

	return &sdkwallet.CreateActionResult{
		SignableTransaction: &sdkwallet.SignableTransaction{
			Reference: []byte(ref),
			Tx:        signableBEEF,
		},
	}, nil
}

func (e *Engine) assembleUnsignedSkeleton(
	extInputs []pendingExternalInput,
	inBeef *transaction.Beef,
	walletIns []reservedUTXO,
	outs []pendingPlannedOutput,
	version, lockTime uint32,
) *transaction.Transaction {
	tx := transaction.NewTransaction()
	tx.Version = version
	tx.LockTime = lockTime
	for _, ei := range extInputs {
		var srcTx *transaction.Transaction
		if inBeef != nil {
			srcTx = inBeef.FindTransaction(ei.TxID)
		}
		h, _ := chainhash.NewHashFromHex(ei.TxID)
		var us *script.Script
		if len(ei.UnlockingScript) > 0 {
			s := script.Script(append([]byte(nil), ei.UnlockingScript...))
			us = &s
		}
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:        h,
			SourceTxOutIndex:  ei.Vout,
			SourceTransaction: srcTx,
			UnlockingScript:   us,
			SequenceNumber:    ei.SequenceNumber,
		})
	}
	for _, wi := range walletIns {
		h, _ := chainhash.NewHashFromHex(wi.TxID)
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:        h,
			SourceTxOutIndex:  wi.Vout,
			SourceTransaction: wi.SourceTx,
			SequenceNumber:    transaction.DefaultSequenceNumber,
		})
	}
	for _, po := range outs {
		ls := script.Script(append([]byte(nil), po.LockingScript...))
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      po.Satoshis,
			LockingScript: &ls,
		})
	}
	return tx
}

func (e *Engine) finishSignedAction(
	ctx context.Context,
	txRowID int64,
	ref, desc string,
	labels []string,
	extInputs []pendingExternalInput,
	inBeef *transaction.Beef,
	walletIns []reservedUTXO,
	plannedOuts []pendingPlannedOutput,
	version, lockTime uint32,
	extSpend uint64,
	fees interface{ For(int) (uint64, error) },
	noSend, acceptDelayed bool,
) (*sdkwallet.CreateActionResult, error) {
	release := func() {
		if txRowID > 0 {
			e.releaseTxReservation(ctx, txRowID)
		} else {
			e.releaseMemoryUTXOs(walletIns)
		}
	}
	commitFn := func(tx *transaction.Transaction, storedBeef []byte, finalOuts []pendingPlannedOutput, st string, feeSats uint64, mp *transaction.MerklePath, height uint32) error {
		if txRowID > 0 {
			return e.commitActionTx(ctx, txRowID, tx, storedBeef, walletIns, finalOuts, st, feeSats, extSpend, mp, height)
		}
		return e.commitSinglePassActionTx(ctx, ref, desc, labels, extInputs, tx, storedBeef, walletIns, finalOuts, st, feeSats, extSpend, mp, height)
	}

	tx, finalOuts, feeSats, err := e.buildAndSignIterative(extInputs, inBeef, walletIns, plannedOuts, version, lockTime, fees)
	if err != nil {
		release()
		return nil, err
	}
	if err := chronicleVerifyAllInputs(tx); err != nil {
		release()
		return nil, err
	}

	txidHash := tx.TxID()
	txid := txidHash.String()
	beef, bErr := SafeAtomicBEEF(tx)
	if bErr != nil {
		release()
		return nil, bErr
	}

	if noSend {
		if err := commitFn(tx, beef, finalOuts, StatusNoSend, feeSats, nil, 0); err != nil {
			release()
			return nil, err
		}
		e.txCache.Put(txid, tx)
		return &sdkwallet.CreateActionResult{Txid: *txidHash, Tx: beef}, nil
	}

	if acceptDelayed {
		if err := commitFn(tx, beef, finalOuts, StatusSending, feeSats, nil, 0); err != nil {
			release()
			return nil, err
		}
		e.txCache.Put(txid, tx)
		return &sdkwallet.CreateActionResult{Txid: *txidHash, Tx: beef}, nil
	}

	mp, height, sendErr := e.broadcastGuarded(ctx, tx, feeSats, extSpend)
	if sendErr != nil {
		if errors.Is(sendErr, ErrSpendRejected) {
			release()
			return nil, sendErr
		}
		// Broadcast outcome uncertain or post-submit error: persist as submission_unknown so inputs stay locked!
		if cErr := commitFn(tx, beef, finalOuts, StatusSubmissionUnknown, feeSats, nil, 0); cErr != nil {
			release()
		}
		e.txCache.Put(txid, tx)
		return nil, sendErr
	}

	st := StatusUnproven
	storedBeef := beef
	if mp != nil {
		st = StatusCompleted
		tx.MerklePath = mp
		if mb, mErr := SafeAtomicBEEF(tx); mErr == nil {
			storedBeef = mb
		}
	}
	if err := commitFn(tx, storedBeef, finalOuts, st, feeSats, mp, height); err != nil {
		release()
		return nil, err
	}
	e.txCache.Put(txid, tx)
	e.fuel.Wake()
	return &sdkwallet.CreateActionResult{Txid: *txidHash, Tx: beef}, nil
}

// buildAndSignIterative mirrors bcommon/mint's exact iterative fee loop while supporting mixed
// external covenant inputs + multiple wallet inputs (signed via bwallet.Signer unlockers outside SQLite locks).
func (e *Engine) buildAndSignIterative(
	extInputs []pendingExternalInput,
	inBeef *transaction.Beef,
	walletIns []reservedUTXO,
	plannedOuts []pendingPlannedOutput,
	version, lockTime uint32,
	fees interface{ For(int) (uint64, error) },
) (*transaction.Transaction, []pendingPlannedOutput, uint64, error) {
	var inSum, outSum uint64
	for _, ei := range extInputs {
		inSum += ei.Satoshis
	}
	for _, wi := range walletIns {
		inSum += wi.Satoshis
	}
	for _, po := range plannedOuts {
		outSum += po.Satoshis
	}
	unlockers := make([]transaction.UnlockingScriptTemplate, len(walletIns))
	for i, wi := range walletIns {
		u, err := e.unlockerForUTXO(wi)
		if err != nil {
			return nil, nil, 0, err
		}
		unlockers[i] = u
	}

	fee, err := fees.For(0)
	if err != nil {
		return nil, nil, 0, err
	}
	dust := DefaultNetworkFees.Dust

	freePoolCoins := e.freeSpendableCoinCount()
	for range 6 {
		if inSum < outSum+fee {
			return nil, nil, 0, fmt.Errorf("%w: inputs %d < outputs %d + fee %d", ErrInsufficient, inSum, outSum, fee)
		}
		outs := slices.Clone(plannedOuts)
		if rest := inSum - outSum - fee; rest >= dust {
			outs = append(outs, e.planSplitChangeOutputs(rest, dust, freePoolCoins, len(plannedOuts))...)
		}
		tx := transaction.NewTransaction()
		tx.Version = version
		tx.LockTime = lockTime
		for _, ei := range extInputs {
			var srcTx *transaction.Transaction
			if inBeef != nil {
				srcTx = inBeef.FindTransaction(ei.TxID)
			}
			h, _ := chainhash.NewHashFromHex(ei.TxID)
			s := script.Script(append([]byte(nil), ei.UnlockingScript...))
			tx.AddInput(&transaction.TransactionInput{
				SourceTXID:        h,
				SourceTxOutIndex:  ei.Vout,
				SourceTransaction: srcTx,
				UnlockingScript:   &s,
				SequenceNumber:    ei.SequenceNumber,
			})
		}
		for i, wi := range walletIns {
			tx.AddInputFromTx(wi.SourceTx, wi.Vout, unlockers[i])
		}
		for _, po := range outs {
			ls := script.Script(append([]byte(nil), po.LockingScript...))
			tx.AddOutput(&transaction.TransactionOutput{
				Satoshis:      po.Satoshis,
				LockingScript: &ls,
			})
		}
		if err := e.signWalletInputsOnly(tx, len(extInputs), unlockers); err != nil {
			return nil, nil, 0, err
		}
		need, err := fees.For(tx.Size())
		if err != nil {
			return nil, nil, 0, err
		}
		actualFee := inSum - tx.TotalOutputSatoshis()
		if need <= actualFee {
			return tx, outs, actualFee, nil
		}
		fee, err = fees.For(tx.Size() + 2*len(tx.Inputs))
		if err != nil {
			return nil, nil, 0, err
		}
	}
	return nil, nil, 0, errors.New("wallet: fee calculation did not converge")
}

func (e *Engine) signWalletInputsOnly(tx *transaction.Transaction, offset int, unlockers []transaction.UnlockingScriptTemplate) error {
	for i, u := range unlockers {
		idx := offset + i
		us, err := u.Sign(tx, uint32(idx))
		if err != nil {
			return fmt.Errorf("wallet: sign input %d: %w", idx, err)
		}
		tx.Inputs[idx].UnlockingScript = us
	}
	return nil
}

func (e *Engine) commitActionTx(
	ctx context.Context,
	txRowID int64,
	tx *transaction.Transaction,
	beef []byte,
	walletIns []reservedUTXO,
	outs []pendingPlannedOutput,
	status string,
	feeSats, extSpend uint64,
	mp *transaction.MerklePath,
	height uint32,
) error {
	txid := tx.TxID().String()
	maxInDepth := 0
	for _, wi := range walletIns {
		if wi.UTXOStatus != "mined" && wi.UnprovenDepth+1 > maxInDepth {
			maxInDepth = wi.UnprovenDepth + 1
		}
	}
	if mp == nil && maxInDepth == 0 {
		maxInDepth = 1
	}
	if mp != nil {
		maxInDepth = 0
	}

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	// Detach caller cancellation so an already-broadcast transaction NEVER fails to commit
	// its spent inputs and change outputs into wallet.sqlite (which would strand change sats).
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	ctx = dbCtx

	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = dbTx.Rollback() }()

	now := time.Now().Unix()
	var bumpBytes []byte
	if mp != nil {
		bumpBytes = mp.Bytes()
		if height == 0 {
			height = mp.BlockHeight
		}
	}

	if _, err := dbTx.ExecContext(ctx, `
		UPDATE wallet_txs
		SET txid = ?, status = ?, satoshis = ?, external_spend = ?, fee_sats = ?,
		    raw_tx = ?, atomic_beef = ?, pending_json = '', bump = ?, block_height = ?,
		    version = ?, lock_time = ?, updated_at = ?
		WHERE id = ?`,
		txid, status, -int64(extSpend+feeSats), extSpend, feeSats,
		tx.Bytes(), beef, bumpBytes, height, tx.Version, tx.LockTime, now, txRowID,
	); err != nil {
		return err
	}

	switch status {
	case StatusNoSend, StatusSending:
		// Keep inputs reserved (spendable=1, reserved_by_tx_id=txRowID) until broadcast completes.
	default:
		// Completed, unproven, or submission_unknown: mark wallet inputs spent!
		for _, wi := range walletIns {
			if _, err := dbTx.ExecContext(ctx, `
				UPDATE wallet_outputs
				SET spendable = 0, reserved_by_tx_id = 0, spent_by_tx_id = ?
				WHERE id = ?`, txRowID, wi.ID); err != nil {
				return err
			}
		}
		for _, in := range tx.Inputs {
			if in != nil && in.SourceTXID != nil {
				_, _ = dbTx.ExecContext(ctx, `
					UPDATE wallet_outputs
					SET spendable = 0, reserved_by_tx_id = 0, spent_by_tx_id = ?
					WHERE txid = ? AND vout = ? AND id NOT IN (SELECT id FROM wallet_outputs WHERE tx_row_id = ?)`,
					txRowID, in.SourceTXID.String(), in.SourceTxOutIndex, txRowID,
				)
			}
		}
	}

	outSpendable := 0
	if status == StatusCompleted || status == StatusUnproven {
		outSpendable = 1
	}
	utxoSt := "unproven"
	if status == StatusCompleted {
		utxoSt = "mined"
	}

	for vout, po := range outs {
		if po.Basket == "" && po.KeyKind == KeyKindCustom {
			// External recipient output (not tracked in a wallet basket).
			continue
		}
		sp := outSpendable
		if po.Satoshis == 0 {
			sp = 0
		}
		tagsJSON, _ := json.Marshal(po.Tags)
		if _, err := dbTx.ExecContext(ctx, `
			INSERT INTO wallet_outputs (
				tx_row_id, txid, vout, satoshis, locking_script, basket, spendable,
				utxo_status, key_kind, tags_json, custom_instructions, output_description,
				block_height, unproven_depth, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(txid, vout) DO UPDATE SET
				tx_row_id = excluded.tx_row_id,
				spendable = excluded.spendable,
				utxo_status = excluded.utxo_status,
				block_height = excluded.block_height`,
			txRowID, txid, uint32(vout), po.Satoshis, po.LockingScript, po.Basket, sp,
			utxoSt, po.KeyKind, string(tagsJSON), po.CustomInstructions, po.OutputDescription,
			height, maxInDepth, now,
		); err != nil {
			return err
		}
	}

	if err := dbTx.Commit(); err != nil {
		return err
	}
	e.invalidatePoolLocked()
	return nil
}

func (e *Engine) SignAction(ctx context.Context, args sdkwallet.SignActionArgs, _ string) (*sdkwallet.SignActionResult, error) {
	ref := string(args.Reference)
	if ref == "" {
		return nil, fmt.Errorf("%w: SignAction requires Reference", ErrInvalidArgs)
	}
	noSend := false
	acceptDelayed := false
	if args.Options != nil {
		if args.Options.NoSend != nil {
			noSend = *args.Options.NoSend
		}
		if args.Options.AcceptDelayedBroadcast != nil {
			acceptDelayed = *args.Options.AcceptDelayedBroadcast
		}
	}

	var txRowID int64
	var status, pendingJSON string
	var rawInBeef []byte
	if err := e.readDB.QueryRowContext(ctx,
		`SELECT id, status, pending_json, atomic_beef FROM wallet_txs WHERE reference = ? LIMIT 1`,
		ref,
	).Scan(&txRowID, &status, &pendingJSON, &rawInBeef); err != nil {
		return nil, fmt.Errorf("wallet: SignAction reference %q not found: %w", ref, err)
	}
	if status != StatusUnsigned || pendingJSON == "" {
		return nil, fmt.Errorf("wallet: SignAction reference %q has status %q (expected unsigned)", ref, status)
	}

	var meta pendingActionMeta
	if err := json.Unmarshal([]byte(pendingJSON), &meta); err != nil {
		return nil, fmt.Errorf("wallet: decode pending action %q: %w", ref, err)
	}
	var inBeef *transaction.Beef
	if len(rawInBeef) > 0 {
		inBeef, _, _, _ = guard.ParseBEEF(rawInBeef, guard.DefaultBound)
	}
	if err := e.attachReservedParents(ctx, meta.WalletInputs); err != nil {
		return nil, err
	}

	for idx, sp := range args.Spends {
		if int(idx) >= len(meta.ExternalInputs) {
			return nil, fmt.Errorf("%w: SignAction spend index %d out of external input range %d", ErrInvalidArgs, idx, len(meta.ExternalInputs))
		}
		meta.ExternalInputs[idx].UnlockingScript = append([]byte(nil), sp.UnlockingScript...)
		if sp.SequenceNumber != nil {
			meta.ExternalInputs[idx].SequenceNumber = *sp.SequenceNumber
		}
	}

	// Build exact transaction preserving exact input & output indices (critical for Rúnar BIP-143 sighashes!).
	tx := e.assembleUnsignedSkeleton(meta.ExternalInputs, inBeef, meta.WalletInputs, meta.Outputs, meta.Version, meta.LockTime)
	unlockers := make([]transaction.UnlockingScriptTemplate, len(meta.WalletInputs))
	for i, wi := range meta.WalletInputs {
		u, err := e.unlockerForUTXO(wi)
		if err != nil {
			return nil, err
		}
		unlockers[i] = u
	}
	if err := e.signWalletInputsOnly(tx, len(meta.ExternalInputs), unlockers); err != nil {
		return nil, err
	}
	if err := chronicleVerifyAllInputs(tx); err != nil {
		return nil, err
	}

	txidHash := tx.TxID()
	txid := txidHash.String()
	feeSats := ComputeTxFee(tx)
	if feeSats == 0 {
		feeSats = meta.FeeSats
	}

	if noSend {
		beef, err := SafeAtomicBEEF(tx)
		if err != nil {
			return nil, err
		}
		if err := e.commitActionTx(ctx, txRowID, tx, beef, meta.WalletInputs, meta.Outputs, StatusNoSend, feeSats, meta.ExternalSpend, nil, 0); err != nil {
			return nil, err
		}
		e.txCache.Put(txid, tx)
		return &sdkwallet.SignActionResult{Txid: *txidHash, Tx: beef}, nil
	}

	if acceptDelayed {
		beef, err := SafeAtomicBEEF(tx)
		if err != nil {
			return nil, err
		}
		if err := e.commitActionTx(ctx, txRowID, tx, beef, meta.WalletInputs, meta.Outputs, StatusSending, feeSats, meta.ExternalSpend, nil, 0); err != nil {
			return nil, err
		}
		e.txCache.Put(txid, tx)
		return &sdkwallet.SignActionResult{Txid: *txidHash, Tx: beef}, nil
	}

	mp, height, bErr := e.broadcastGuarded(ctx, tx, feeSats, meta.ExternalSpend)
	if bErr != nil {
		if _, refused := chainview.RefusedAnswer(bErr); errors.Is(bErr, ErrSpendRejected) || refused {
			e.releaseTxReservation(ctx, txRowID)
			return nil, bErr
		}
		beef, _ := SafeAtomicBEEF(tx)
		_ = e.commitActionTx(ctx, txRowID, tx, beef, meta.WalletInputs, meta.Outputs, StatusSubmissionUnknown, feeSats, meta.ExternalSpend, nil, 0)
		e.txCache.Put(txid, tx)
		return nil, bErr
	}

	st := StatusUnproven
	if mp != nil {
		st = StatusCompleted
		tx.MerklePath = mp
	}
	beef, err := SafeAtomicBEEF(tx)
	if err != nil {
		return nil, err
	}
	if err := e.commitActionTx(ctx, txRowID, tx, beef, meta.WalletInputs, meta.Outputs, st, feeSats, meta.ExternalSpend, mp, height); err != nil {
		return nil, err
	}
	e.txCache.Put(txid, tx)
	e.fuel.Wake()
	return &sdkwallet.SignActionResult{Txid: *txidHash, Tx: beef}, nil
}

func (e *Engine) AbortAction(ctx context.Context, args sdkwallet.AbortActionArgs, _ string) (*sdkwallet.AbortActionResult, error) {
	ref := string(args.Reference)
	if ref == "" {
		return nil, fmt.Errorf("%w: AbortAction requires Reference", ErrInvalidArgs)
	}
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	var rowID int64
	var status, txid string
	if err := e.sqlDB.QueryRowContext(ctx, `SELECT id, status, txid FROM wallet_txs WHERE reference = ? LIMIT 1`, ref).Scan(&rowID, &status, &txid); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return &sdkwallet.AbortActionResult{Aborted: false}, nil
		}
		return nil, err
	}
	if status == StatusCompleted || status == StatusUnproven || status == StatusSubmissionUnknown {
		return nil, fmt.Errorf("wallet: cannot abort %s transaction %s", status, ref)
	}
	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dbTx.Rollback() }()

	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_outputs SET reserved_by_tx_id = 0 WHERE reserved_by_tx_id = ?`, rowID)
	_, _ = dbTx.ExecContext(ctx, `DELETE FROM wallet_outputs WHERE tx_row_id = ?`, rowID)
	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_txs SET status = ?, pending_json = '', updated_at = ? WHERE id = ?`, StatusAborted, time.Now().Unix(), rowID)
	if txid != "" {
		e.txCache.Delete(txid)
	}
	if err := dbTx.Commit(); err != nil {
		return nil, err
	}
	e.invalidatePoolLocked()
	return &sdkwallet.AbortActionResult{Aborted: true}, nil
}
