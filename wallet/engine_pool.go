package wallet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/bwallet"
)

type memPoolCoin struct {
	reservedUTXO
	isCoinbase  bool
	blockHeight uint32
}

// spendablePool mirrors LightBSV bcommon/bwallet.Pool by keeping spendable spending-basket
// coins in memory under Engine.utxoMu, avoiding per-CreateAction SQLite table scans and
// enabling single-transaction SQLite commits for signAndProcess actions.
type spendablePool struct {
	loaded      bool
	byID        map[int64]memPoolCoin
	byOutpoint  map[string]int64
	inFlight    map[int64]uint64 // id -> satoshis transiently reserved in RAM
	inFlightSum uint64
	notifyCh    chan struct{} // closed and replaced whenever coins are added or released
}

func poolOutpointKey(txid string, vout uint32) string {
	return txid + ":" + strconv.FormatUint(uint64(vout), 10)
}

func (e *Engine) poolNotifyChLocked() <-chan struct{} {
	if e.pool.notifyCh == nil {
		e.pool.notifyCh = make(chan struct{})
	}
	return e.pool.notifyCh
}

func (e *Engine) signalPoolLocked() {
	if e.pool.notifyCh != nil {
		close(e.pool.notifyCh)
		e.pool.notifyCh = nil
	}
}

func (e *Engine) invalidatePoolLocked() {
	e.pool.loaded = false
	e.signalPoolLocked()
}

func (e *Engine) freeSpendableCoinCount() int {
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()
	if !e.pool.loaded {
		return 0
	}
	free := 0
	for id := range e.pool.byID {
		if _, busy := e.pool.inFlight[id]; !busy {
			free++
		}
	}
	return free
}

// planSplitChangeOutputs implements LightBSV bcommon/purse-style zero-extra-TX change splitting:
// when a wallet has few free parallel UTXOs (<8) and enough change above the 546-sat ARC dust floor,
// split the change into 2-8 equal default outputs (pre-accounting for extra ~34B output fees) so
// concurrent micro-spends never starve or hit MaxUnprovenDepth on 1 serial UTXO.
func (e *Engine) planSplitChangeOutputs(rest, dust uint64, freePoolCoins, plannedOutCount int) []pendingPlannedOutput {
	minSplit := max(dust, uint64(546))
	split := 1
	if freePoolCoins < 8 && plannedOutCount < 8 {
		candidates := []int{8, 4, 2}
		if freePoolCoins >= 4 {
			candidates = []int{4, 2}
		}
		for _, cand := range candidates {
			// Reserve ~10 sats per extra P2PKH output (~34 B) so the fee-convergence loop
			// never drops below policy min fee rate after adding split outputs.
			extraFeeHeadroom := uint64(cand-1) * 10
			if rest >= uint64(cand)*minSplit+extraFeeHeadroom {
				split = cand
				break
			}
		}
	}
	if split == 1 || rest/uint64(split) < minSplit {
		return []pendingPlannedOutput{{
			LockingScript: append([]byte(nil), (*e.fundScript)...),
			Satoshis:      rest,
			Basket:        BasketDefault,
			KeyKind:       KeyKindFund,
			IsChange:      true,
		}}
	}
	each := rest / uint64(split)
	rem := rest - each*uint64(split)
	outs := make([]pendingPlannedOutput, 0, split)
	for i := range split {
		sats := each
		if i == 0 {
			sats += rem
		}
		outs = append(outs, pendingPlannedOutput{
			LockingScript: append([]byte(nil), (*e.fundScript)...),
			Satoshis:      sats,
			Basket:        BasketDefault,
			KeyKind:       KeyKindFund,
			IsChange:      true,
		})
	}
	return outs
}

func (e *Engine) isInFlightLocked(id int64) bool {
	if e.pool.inFlight == nil {
		return false
	}
	_, ok := e.pool.inFlight[id]
	return ok
}

func (e *Engine) ensurePoolLocked(ctx context.Context) error {
	if e.pool.loaded {
		return nil
	}
	if e.sqlDB == nil {
		return errors.New("wallet: sqlDB unavailable")
	}
	rows, err := e.sqlDB.QueryContext(ctx, `
		SELECT o.id, o.txid, o.vout, o.satoshis, o.locking_script, o.basket, o.key_kind,
		       o.derivation_prefix, o.derivation_suffix, o.sender_identity_key,
		       o.utxo_status, o.is_coinbase, o.block_height, o.unproven_depth
		FROM wallet_outputs o
		LEFT JOIN wallet_txs owner ON owner.id = o.tx_row_id
		WHERE o.spendable = 1
		  AND o.reserved_by_tx_id = 0
		  AND o.spent_by_tx_id = 0
		  AND o.satoshis > 0
		  AND o.basket IN ('fuel','reserve','default','nektar fund','nektar funding')
		  AND (o.tx_row_id = 0 OR owner.status NOT IN (`+sqlNonSpendableParentStatuses+`))`,
	)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	byID := make(map[int64]memPoolCoin, 256)
	byOP := make(map[string]int64, 256)
	for rows.Next() {
		var c memPoolCoin
		var isCB int
		if sErr := rows.Scan(
			&c.ID, &c.TxID, &c.Vout, &c.Satoshis, &c.LockingScript, &c.Basket, &c.KeyKind,
			&c.DerivationPrefix, &c.DerivationSuffix, &c.SenderIdentityKey,
			&c.UTXOStatus, &isCB, &c.blockHeight, &c.UnprovenDepth,
		); sErr != nil {
			return sErr
		}
		c.isCoinbase = isCB != 0
		byID[c.ID] = c
		if c.TxID != "" {
			byOP[poolOutpointKey(c.TxID, c.Vout)] = c.ID
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	e.pool.byID = byID
	e.pool.byOutpoint = byOP
	if e.pool.inFlight == nil {
		e.pool.inFlight = make(map[int64]uint64, 64)
	}
	e.pool.loaded = true
	return nil
}

func (e *Engine) putPoolCoinLocked(c memPoolCoin) {
	if !e.pool.loaded || !IsSpendingBasket(c.Basket) || c.Satoshis == 0 || c.ID <= 0 {
		return
	}
	if prevID, exists := e.pool.byOutpoint[poolOutpointKey(c.TxID, c.Vout)]; exists && prevID != c.ID {
		delete(e.pool.byID, prevID)
	}
	e.pool.byID[c.ID] = c
	if c.TxID != "" {
		e.pool.byOutpoint[poolOutpointKey(c.TxID, c.Vout)] = c.ID
	}
	e.signalPoolLocked()
}

func (e *Engine) deletePoolCoinByIDLocked(id int64) {
	if !e.pool.loaded {
		return
	}
	if c, ok := e.pool.byID[id]; ok {
		delete(e.pool.byID, id)
		if c.TxID != "" {
			delete(e.pool.byOutpoint, poolOutpointKey(c.TxID, c.Vout))
		}
	}
}

func (e *Engine) deletePoolCoinByOutpointLocked(txid string, vout uint32) {
	if !e.pool.loaded || txid == "" {
		return
	}
	key := poolOutpointKey(txid, vout)
	if id, ok := e.pool.byOutpoint[key]; ok {
		delete(e.pool.byOutpoint, key)
		delete(e.pool.byID, id)
	}
}

func (e *Engine) releaseInFlightLocked(ins []reservedUTXO) {
	if e.pool.inFlight == nil {
		return
	}
	for _, u := range ins {
		if sats, ok := e.pool.inFlight[u.ID]; ok {
			delete(e.pool.inFlight, u.ID)
			if e.pool.inFlightSum >= sats {
				e.pool.inFlightSum -= sats
			} else {
				e.pool.inFlightSum = 0
			}
		}
	}
	if len(ins) > 0 {
		e.signalPoolLocked()
	}
}

func (e *Engine) releaseMemoryUTXOs(ins []reservedUTXO) {
	if len(ins) == 0 {
		return
	}
	e.utxoMu.Lock()
	e.releaseInFlightLocked(ins)
	e.utxoMu.Unlock()
}

func (e *Engine) reserveMemoryUTXOs(
	ctx context.Context,
	targetSats uint64,
	preferredBaskets []string,
) ([]reservedUTXO, uint64, error) {
	if targetSats == 0 {
		return nil, 0, nil
	}
	tip := e.currentTipBestEffort(ctx)
	maxDepth := e.svc.maxDepth()

	baskets := preferredBaskets
	if len(baskets) == 0 {
		baskets = []string{BasketFuel, BasketReserve, BasketDefault, BasketFunding}
	}

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	if err := e.ensurePoolLocked(ctx); err != nil {
		return nil, 0, err
	}

	cands := make([]reservedUTXO, 0, len(e.pool.byID))
	for id, c := range e.pool.byID {
		if _, busy := e.pool.inFlight[id]; busy {
			continue
		}
		if !slices.Contains(baskets, c.Basket) && (c.Basket != BasketFundingLegacy || !slices.Contains(baskets, BasketFunding)) {
			continue
		}
		if c.isCoinbase && tip > 0 && uint64(c.blockHeight)+bwallet.CoinbaseMaturity > uint64(tip) {
			continue
		}
		if c.UTXOStatus != "mined" && c.UnprovenDepth >= maxDepth {
			continue
		}
		cands = append(cands, c.reservedUTXO)
	}

	selected, selSum := pickBestUTXOs(cands, targetSats, baskets)
	if selSum < targetSats {
		return nil, 0, fmt.Errorf("%w: need %d sats, spendable %d sats", ErrInsufficient, targetSats, selSum)
	}
	for _, u := range selected {
		e.pool.inFlight[u.ID] = u.Satoshis
		e.pool.inFlightSum += u.Satoshis
	}
	return selected, selSum, nil
}

func (e *Engine) reserveMemoryUTXOsWithWait(
	ctx context.Context,
	targetSats uint64,
	preferredBaskets []string,
) ([]reservedUTXO, uint64, error) {
	deadline := time.Now().Add(25 * time.Second)
	for {
		ins, sum, err := e.reserveMemoryUTXOs(ctx, targetSats, preferredBaskets)
		if err == nil || !errors.Is(err, ErrInsufficient) {
			return ins, sum, err
		}
		if time.Now().After(deadline) {
			return nil, 0, err
		}
		e.utxoMu.Lock()
		inFlight := e.pool.inFlightSum
		waitCh := e.poolNotifyChLocked()
		e.utxoMu.Unlock()
		if inFlight == 0 && e.reservedSpendingPoolSats(ctx) == 0 {
			return nil, 0, err
		}
		rem := time.Until(deadline)
		if rem > 150*time.Millisecond {
			rem = 150 * time.Millisecond
		}
		timer := time.NewTimer(rem)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, 0, ctx.Err()
		case <-waitCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (e *Engine) commitSinglePassActionTx(
	ctx context.Context,
	ref, desc string,
	labels []string,
	extInputs []pendingExternalInput,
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

	now := time.Now().Unix()
	labelsJSON, _ := json.Marshal(NormalizeActionLabels(labels...))
	var bumpBytes []byte
	if mp != nil {
		bumpBytes = mp.Bytes()
		if height == 0 {
			height = mp.BlockHeight
		}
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

	txRes, err := dbTx.ExecContext(ctx, `
		INSERT INTO wallet_txs (
			txid, reference, status, is_outgoing, satoshis, external_spend, fee_sats,
			description, labels_json, raw_tx, atomic_beef, pending_json, bump, block_height,
			version, lock_time, created_at, updated_at
		) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?)`,
		txid, ref, status, -int64(extSpend+feeSats), extSpend, feeSats,
		desc, string(labelsJSON), tx.Bytes(), beef, bumpBytes, height,
		tx.Version, tx.LockTime, now, now,
	)
	if err != nil {
		return err
	}
	txRowID, err := txRes.LastInsertId()
	if err != nil {
		return err
	}

	switch status {
	case StatusNoSend, StatusSending:
		for _, wi := range walletIns {
			if _, err := dbTx.ExecContext(ctx, `
				UPDATE wallet_outputs SET reserved_by_tx_id = ? WHERE id = ?`, txRowID, wi.ID); err != nil {
				return err
			}
		}
	default:
		for _, wi := range walletIns {
			if _, err := dbTx.ExecContext(ctx, `
				UPDATE wallet_outputs
				SET spendable = 0, reserved_by_tx_id = 0, spent_by_tx_id = ?
				WHERE id = ?`, txRowID, wi.ID); err != nil {
				return err
			}
		}
		for _, ei := range extInputs {
			if ei.TxID != "" {
				_, _ = dbTx.ExecContext(ctx, `
					UPDATE wallet_outputs
					SET spendable = 0, reserved_by_tx_id = 0, spent_by_tx_id = ?
					WHERE txid = ? AND vout = ? AND tx_row_id != ?`,
					txRowID, ei.TxID, ei.Vout, txRowID,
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

	var addedCoins []memPoolCoin
	needInvalidate := false
	for vout, po := range outs {
		if po.Basket == "" && po.KeyKind == KeyKindCustom {
			continue
		}
		sp := outSpendable
		if po.Satoshis == 0 {
			sp = 0
		}
		tagsJSON, _ := json.Marshal(po.Tags)
		oRes, err := dbTx.ExecContext(ctx, `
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
		)
		if err != nil {
			return err
		}
		if sp == 1 && IsSpendingBasket(po.Basket) && e.pool.loaded {
			if _, existed := e.pool.byOutpoint[poolOutpointKey(txid, uint32(vout))]; existed {
				needInvalidate = true
			} else if outID, idErr := oRes.LastInsertId(); idErr == nil && outID > 0 {
				addedCoins = append(addedCoins, memPoolCoin{
					reservedUTXO: reservedUTXO{
						ID:            outID,
						TxID:          txid,
						Vout:          uint32(vout),
						Satoshis:      po.Satoshis,
						LockingScript: append([]byte(nil), po.LockingScript...),
						Basket:        po.Basket,
						KeyKind:       po.KeyKind,
						UnprovenDepth: maxInDepth,
						UTXOStatus:    utxoSt,
					},
					blockHeight: height,
				})
			} else {
				needInvalidate = true
			}
		}
	}

	if err := dbTx.Commit(); err != nil {
		return err
	}

	e.releaseInFlightLocked(walletIns)
	for _, wi := range walletIns {
		e.deletePoolCoinByIDLocked(wi.ID)
	}
	for _, ei := range extInputs {
		e.deletePoolCoinByOutpointLocked(ei.TxID, ei.Vout)
	}
	if needInvalidate {
		e.invalidatePoolLocked()
	} else {
		for _, c := range addedCoins {
			e.putPoolCoinLocked(c)
		}
	}
	return nil
}
