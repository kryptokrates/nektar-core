package wallet

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/mint"
)

// AbsorbFundingBasket consolidates spendable static FundAddress() deposits in BasketFunding ("nektar funding")
// into BasketDefault ("default") in a single zero-external-spend transaction routed through broadcastGuarded.
func (e *Engine) AbsorbFundingBasket(ctx context.Context) (int, error) {
	if !e.svc.hasBroadcaster() {
		return 0, nil
	}
	utxos, totalIn, err := e.reserveBasketBatch(ctx, "absorb-"+randomActionRef()[4:], "Absorb funding basket into default", []string{"nektar", "absorb"}, []string{BasketFunding, BasketFundingLegacy}, 0, DefaultSweepChunkInputs)
	if err != nil || len(utxos) == 0 {
		return 0, err
	}
	txRowID := utxos[0].reservedTxRowID
	rollback := func() { e.releaseTxReservation(ctx, txRowID) }

	rawIns := toReservedSlice(utxos)
	if err := e.attachReservedParents(ctx, rawIns); err != nil {
		rollback()
		return 0, err
	}

	fees := e.activeFees(ctx)
	estFee, fErr := fees.For(10 + len(rawIns)*149 + 34)
	if fErr != nil || totalIn <= estFee {
		rollback()
		return 0, fErr
	}

	tx, finalOuts, feeSats, err := e.buildSweepToInternalBasket(rawIns, BasketDefault, fees)
	if err != nil {
		rollback()
		return 0, err
	}
	if err := chronicleVerifyAllInputs(tx); err != nil {
		rollback()
		return 0, err
	}

	mp, height, bErr := e.broadcastGuarded(withExternalSpend(ctx, 0), tx, feeSats, 0)
	if bErr != nil {
		if errors.Is(bErr, ErrSpendRejected) {
			rollback()
			return 0, bErr
		}
		beef, _ := SafeAtomicBEEF(tx)
		_ = e.commitActionTx(ctx, txRowID, tx, beef, rawIns, finalOuts, StatusSubmissionUnknown, feeSats, 0, nil, 0)
		e.txCache.Put(tx.TxID().String(), tx)
		return 0, bErr
	}

	st := StatusUnproven
	if mp != nil {
		st = StatusCompleted
		tx.MerklePath = mp
	}
	beef, err := SafeAtomicBEEF(tx)
	if err != nil {
		return 0, err
	}
	if err := e.commitActionTx(ctx, txRowID, tx, beef, rawIns, finalOuts, st, feeSats, 0, mp, height); err != nil {
		return 0, err
	}
	e.txCache.Put(tx.TxID().String(), tx)
	return len(rawIns), nil
}

// Consolidate merges fragmented small UTXOs (below args.BelowSats) into one clean output in targetBasket.
func (e *Engine) Consolidate(ctx context.Context, args ConsolidateArgs) (*ConsolidateResult, error) {
	if args.OverrideGuard {
		ctx = WithOverrideGuard(ctx)
	}
	_, _ = e.AbsorbFundingBasket(ctx)

	below := args.BelowSats
	if below == 0 {
		below = e.profile.DustThresholdSats
		if below == 0 {
			below = 500
		}
	}
	maxIn := args.MaxInputs
	if maxIn <= 0 {
		maxIn = 100
	}
	targetBasket := strings.TrimSpace(args.TargetBasket)
	if targetBasket == "" {
		targetBasket = BasketReserve
	}

	if args.OverrideGuard {
		ctx = WithOverrideGuard(ctx)
	}
	baskets := []string{BasketDefault, BasketFunding}
	if !args.ExcludeFuel {
		baskets = append(baskets, BasketFuel)
	}
	utxos, totalIn, err := e.reserveBasketBatch(ctx, "cons-"+randomActionRef()[4:], "Consolidate small UTXOs", []string{"nektar", "consolidate"}, baskets, below, maxIn)
	if err != nil {
		return nil, err
	}
	if len(utxos) < 2 {
		if len(utxos) > 0 {
			e.releaseTxReservation(ctx, utxos[0].reservedTxRowID)
		}
		return &ConsolidateResult{TargetBasket: targetBasket}, nil
	}
	txRowID := utxos[0].reservedTxRowID
	rollback := func() { e.releaseTxReservation(ctx, txRowID) }

	rawIns := toReservedSlice(utxos)
	if err := e.attachReservedParents(ctx, rawIns); err != nil {
		rollback()
		return nil, err
	}

	fees := e.activeFees(ctx)
	estFee, fErr := fees.For(10 + len(rawIns)*149 + 34)
	if fErr != nil || totalIn <= estFee+100 {
		rollback()
		return &ConsolidateResult{TargetBasket: targetBasket}, fErr
	}

	tx, finalOuts, feeSats, err := e.buildSweepToInternalBasket(rawIns, targetBasket, fees)
	if err != nil {
		rollback()
		return nil, err
	}
	if err := chronicleVerifyAllInputs(tx); err != nil {
		rollback()
		return nil, err
	}

	mp, height, bErr := e.broadcastGuarded(withExternalSpend(ctx, 0), tx, feeSats, 0)
	if bErr != nil {
		if errors.Is(bErr, ErrSpendRejected) {
			rollback()
			return nil, bErr
		}
		beef, _ := SafeAtomicBEEF(tx)
		_ = e.commitActionTx(ctx, txRowID, tx, beef, rawIns, finalOuts, StatusSubmissionUnknown, feeSats, 0, nil, 0)
		e.txCache.Put(tx.TxID().String(), tx)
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
	if err := e.commitActionTx(ctx, txRowID, tx, beef, rawIns, finalOuts, st, feeSats, 0, mp, height); err != nil {
		return nil, err
	}
	txid := tx.TxID().String()
	e.txCache.Put(txid, tx)
	return &ConsolidateResult{
		TxID:         txid,
		MergedCount:  len(rawIns),
		OutputSats:   totalIn - feeSats,
		FeeSats:      feeSats,
		TargetBasket: targetBasket,
	}, nil
}

// fanOutBasket mints `count` internal outputs of `satsEach` locked to FundScript() inside `targetBasket`
// using lightwebinc/bcommon/mint.Many + bwallet.Signer.
func (e *Engine) fanOutBasket(ctx context.Context, targetBasket string, count int, satsEach uint64) (int, error) {
	if count <= 0 || satsEach == 0 {
		return 0, nil
	}
	if count > mint.MaxFundingOutputs {
		count = mint.MaxFundingOutputs
	}
	outs := make([]sdkwallet.CreateActionOutput, count)
	lockBytes := append([]byte(nil), (*e.fundScript)...)
	for i := range count {
		outs[i] = sdkwallet.CreateActionOutput{
			LockingScript:     lockBytes,
			Satoshis:          satsEach,
			Basket:             targetBasket,
			OutputDescription: fmt.Sprintf("fan-out %s slot", targetBasket),
		}
	}
	acceptDelayed := false
	noSend := false
	randomize := false
	_, err := e.CreateAction(withExternalSpend(ctx, 0), sdkwallet.CreateActionArgs{
		Description: fmt.Sprintf("Nektar fan-out %d x %d sats into %s", count, satsEach, targetBasket),
		Labels:      []string{"nektar", "fanout", targetBasket},
		Outputs:     outs,
		Options: &sdkwallet.CreateActionOptions{
			AcceptDelayedBroadcast: &acceptDelayed,
			NoSend:                 &noSend,
			RandomizeOutputs:       &randomize,
		},
	}, e.cfg.Originator)
	if err != nil {
		return 0, err
	}
	return count, nil
}

type reservedBatchItem struct {
	reservedUTXO
	reservedTxRowID int64
}

func toReservedSlice(items []reservedBatchItem) []reservedUTXO {
	out := make([]reservedUTXO, len(items))
	for i := range items {
		out[i] = items[i].reservedUTXO
	}
	return out
}

type basketReserveReq struct {
	ref            string
	desc           string
	labels         []string
	baskets        []string
	belowSats      uint64
	minSats        uint64
	minCarrierSats uint64
	maxIn          int
	anchorFirst    bool
}

func (e *Engine) reserveBasketBatch(
	ctx context.Context,
	ref, desc string,
	labels []string,
	baskets []string,
	belowSats uint64,
	maxIn int,
) ([]reservedBatchItem, uint64, error) {
	return e.reserveBasketBatchFiltered(ctx, basketReserveReq{
		ref: ref, desc: desc, labels: labels, baskets: baskets, belowSats: belowSats, maxIn: maxIn,
	})
}

func (e *Engine) isEligibleBasketUTXO(u reservedUTXO, isCB int, blkH, tip uint32, maxDepth int, req basketReserveReq) bool {
	if e.isInFlightLocked(u.ID) || !slices.Contains(req.baskets, u.Basket) {
		return false
	}
	if u.Basket == BasketCarriers {
		if req.minCarrierSats > 0 && u.Satoshis < req.minCarrierSats {
			return false
		}
		if _, ok := carrierFundingDerivationForScript(u.LockingScript); !ok {
			return false
		}
	} else if req.minSats > 0 && u.Satoshis < req.minSats {
		return false
	}
	if req.belowSats > 0 && (u.Satoshis >= req.belowSats || u.Satoshis <= 20) {
		return false
	}
	if isCB != 0 && tip > 0 && uint64(blkH)+bwallet.CoinbaseMaturity > uint64(tip) {
		return false
	}
	return u.UTXOStatus == "mined" || u.UnprovenDepth < maxDepth
}

func (e *Engine) reserveBasketBatchFiltered(ctx context.Context, req basketReserveReq) ([]reservedBatchItem, uint64, error) {
	tip := e.currentTipBestEffort(ctx)
	maxDepth := e.svc.maxDepth()

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = dbTx.Rollback() }()

	rows, err := dbTx.QueryContext(ctx, `
		SELECT o.id, o.txid, o.vout, o.satoshis, o.locking_script, o.basket, o.key_kind,
		       o.derivation_prefix, o.derivation_suffix, o.sender_identity_key,
		       o.utxo_status, o.is_coinbase, o.block_height, o.unproven_depth
		FROM wallet_outputs o
		LEFT JOIN wallet_txs owner ON owner.id = o.tx_row_id
		WHERE o.spendable = 1
		  AND o.reserved_by_tx_id = 0
		  AND o.spent_by_tx_id = 0
		  AND o.satoshis > 0
		  AND (o.tx_row_id = 0 OR owner.status NOT IN (`+sqlNonSpendableParentStatuses+`))
		ORDER BY o.satoshis ASC, o.id ASC`)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	var eligible []reservedUTXO
	for rows.Next() {
		var u reservedUTXO
		var isCB int
		var blkH uint32
		if sErr := rows.Scan(
			&u.ID, &u.TxID, &u.Vout, &u.Satoshis, &u.LockingScript, &u.Basket, &u.KeyKind,
			&u.DerivationPrefix, &u.DerivationSuffix, &u.SenderIdentityKey,
			&u.UTXOStatus, &isCB, &blkH, &u.UnprovenDepth,
		); sErr != nil {
			return nil, 0, sErr
		}
		if !e.isEligibleBasketUTXO(u, isCB, blkH, tip, maxDepth, req) {
			continue
		}
		eligible = append(eligible, u)
		if !req.anchorFirst && req.maxIn > 0 && len(eligible) >= req.maxIn {
			break
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return nil, 0, rErr
	}
	_ = rows.Close()
	if len(eligible) == 0 {
		return nil, 0, nil
	}

	var picked []reservedUTXO
	if req.anchorFirst && req.maxIn > 0 && len(eligible) > req.maxIn {
		// Pair the largest spendable UTXO as input 0 alongside `maxIn-1` smallest UTXOs so chunk #1
		// ALWAYS has positive net fee headroom even when sweeping hundreds of 1-sat carrier slots!
		picked = make([]reservedUTXO, 0, req.maxIn)
		picked = append(picked, eligible[len(eligible)-1])
		picked = append(picked, eligible[:req.maxIn-1]...)
	} else if req.maxIn > 0 && len(eligible) > req.maxIn {
		picked = eligible[:req.maxIn]
	} else {
		picked = eligible
	}
	var sum uint64
	for _, u := range picked {
		sum += u.Satoshis
	}
	ref, desc, labels := req.ref, req.desc, req.labels

	now := time.Now().Unix()
	txRes, err := dbTx.ExecContext(ctx, `
		INSERT INTO wallet_txs (txid, reference, status, is_outgoing, description, labels_json, created_at, updated_at)
		VALUES ('', ?, ?, 1, ?, '["internal"]', ?, ?)`,
		ref, StatusUnsigned, desc, now, now,
	)
	if err != nil {
		return nil, 0, err
	}
	_ = labels
	txRowID, _ := txRes.LastInsertId()
	out := make([]reservedBatchItem, len(picked))
	for i, u := range picked {
		if _, uErr := dbTx.ExecContext(ctx, `UPDATE wallet_outputs SET reserved_by_tx_id = ? WHERE id = ?`, txRowID, u.ID); uErr != nil {
			return nil, 0, uErr
		}
		out[i] = reservedBatchItem{reservedUTXO: u, reservedTxRowID: txRowID}
	}
	if err := dbTx.Commit(); err != nil {
		return nil, 0, err
	}
	for _, u := range picked {
		e.deletePoolCoinByIDLocked(u.ID)
	}
	return out, sum, nil
}

func (e *Engine) buildSweepToInternalBasket(
	walletIns []reservedUTXO,
	targetBasket string,
	fees mint.Fees,
) (*mintTxAlias, []pendingPlannedOutput, uint64, error) {
	return e.buildExactSingleOutputSweep(walletIns, e.fundScript, targetBasket, KeyKindFund, fees)
}

func (e *Engine) buildExactSingleOutputSweep(
	walletIns []reservedUTXO,
	destLock *script.Script,
	basket, keyKind string,
	fees mint.Fees,
) (*mintTxAlias, []pendingPlannedOutput, uint64, error) {
	var inSum uint64
	unlockers := make([]mintInputUnlockerAlias, len(walletIns))
	for i, wi := range walletIns {
		inSum += wi.Satoshis
		u, err := e.unlockerForUTXO(wi)
		if err != nil {
			return nil, nil, 0, err
		}
		unlockers[i] = u
	}
	fee, err := fees.For(10 + len(walletIns)*149 + 34)
	if err != nil {
		return nil, nil, 0, err
	}
	for pass := 0; pass < 6; pass++ {
		if inSum <= fee {
			return nil, nil, 0, fmt.Errorf("%w: sweep inputs %d <= fee %d", ErrInsufficient, inSum, fee)
		}
		sendSats := inSum - fee
		outs := []pendingPlannedOutput{{
			LockingScript: append([]byte(nil), (*destLock)...),
			Satoshis:      sendSats,
			Basket:        basket,
			KeyKind:       keyKind,
		}}
		tx := e.assembleUnsignedSkeleton(nil, nil, walletIns, outs, 1, 0)
		if err := e.signWalletInputsOnly(tx, 0, unlockers); err != nil {
			return nil, nil, 0, err
		}
		need, fErr := fees.For(tx.Size())
		if fErr != nil {
			return nil, nil, 0, fErr
		}
		if need <= fee {
			return tx, outs, fee, nil
		}
		fee, fErr = fees.For(tx.Size() + 2*len(tx.Inputs))
		if fErr != nil {
			return nil, nil, 0, fErr
		}
	}
	return nil, nil, 0, errors.New("wallet: sweep fee did not converge")
}
