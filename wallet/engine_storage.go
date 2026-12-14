package wallet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
)

func randomActionRef() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "nkt-" + hex.EncodeToString(b[:])
}

func (e *Engine) currentTipBestEffort(ctx context.Context) uint32 {
	if e.cfg.Tracker == nil {
		return 0
	}
	h, err := e.cfg.Tracker.CurrentHeight(ctx)
	if err != nil {
		return 0
	}
	return h
}

func (e *Engine) estimateFeeSats(ctx context.Context, inputs, outputs int) uint64 {
	fees := e.activeFees(ctx)
	size := 10 + inputs*149 + outputs*34
	f, err := fees.For(size)
	if err != nil || f == 0 {
		rate := e.FeeRateSatPerKB(ctx)
		return max((uint64(size)*rate+999)/1000, 1)
	}
	return f
}

// CacheTx stores a parsed transaction in the Engine's 64-shard LRU cache.
func (e *Engine) CacheTx(tx *transaction.Transaction) {
	if tx != nil && e.txCache != nil {
		e.txCache.Put(tx.TxID().String(), tx)
	}
}

func (e *Engine) loadTxFromStorage(ctx context.Context, txid string) *transaction.Transaction {
	if e.readDB == nil || txid == "" {
		return nil
	}
	var rawTx, atomicBeef, bump []byte
	err := e.readDB.QueryRowContext(ctx,
		`SELECT raw_tx, atomic_beef, bump FROM wallet_txs WHERE txid = ? ORDER BY id DESC LIMIT 1`,
		txid,
	).Scan(&rawTx, &atomicBeef, &bump)
	if err != nil {
		return nil
	}
	if len(bump) == 0 && len(atomicBeef) > 0 {
		if _, parsed, _, bErr := guard.ParseBEEF(atomicBeef, guard.DefaultBound); bErr == nil && parsed != nil {
			return parsed
		}
	}
	if len(rawTx) == 0 {
		return nil
	}
	tx, pErr := guard.ParseTransaction(rawTx, guard.DefaultBound)
	if pErr != nil {
		return nil
	}
	if len(bump) > 0 {
		if mp, mpErr := guard.ParseBUMP(bump, guard.DefaultBound); mpErr == nil {
			tx.MerklePath = mp
		}
	}
	return tx
}

func (e *Engine) loadBeefFromStorage(ctx context.Context, txid string) (*transaction.Beef, error) {
	if e.readDB == nil || txid == "" {
		return nil, errors.New("wallet: storage unavailable")
	}
	var atomicBeef []byte
	if err := e.readDB.QueryRowContext(ctx,
		`SELECT atomic_beef FROM wallet_txs WHERE txid = ? AND length(atomic_beef) > 0 ORDER BY id DESC LIMIT 1`,
		txid,
	).Scan(&atomicBeef); err == nil && len(atomicBeef) > 0 {
		if beef, _, _, pErr := guard.ParseBEEF(atomicBeef, guard.DefaultBound); pErr == nil && beef != nil {
			return beef, nil
		}
	}
	tx := e.loadTxFromStorage(ctx, txid)
	if tx == nil {
		return nil, fmt.Errorf("wallet: tx %s not found in storage", txid)
	}
	if tx.MerklePath == nil {
		hydrateInputs(tx, nil, e.txCache, e.svc.dbLoader(ctx), 0, e.cfg.MaxUnprovenDepth)
	}
	return transaction.NewBeefFromTransaction(tx)
}

// LoadParsedTx resolves a transaction by txid from LRU cache or wallet.sqlite, hydrating unmined inputs.
func (e *Engine) LoadParsedTx(ctx context.Context, txid string) (*transaction.Transaction, error) {
	if tx, ok := e.txCache.Get(txid); ok && tx != nil {
		return tx, nil
	}
	tx := e.loadTxFromStorage(ctx, txid)
	if tx == nil {
		return nil, fmt.Errorf("wallet: tx %s not found", txid)
	}
	if tx.MerklePath == nil {
		hydrateInputs(tx, nil, e.txCache, e.svc.dbLoader(ctx), 0, e.cfg.MaxUnprovenDepth)
	}
	e.txCache.Put(txid, tx)
	return tx, nil
}

// TxStatus returns the persisted wallet_txs.status for txid.
func (e *Engine) TxStatus(ctx context.Context, txid string) (string, bool) {
	if e.readDB == nil || txid == "" {
		return "", false
	}
	var st string
	if err := e.readDB.QueryRowContext(ctx, `SELECT status FROM wallet_txs WHERE txid = ? ORDER BY id DESC LIMIT 1`, txid).Scan(&st); err != nil || st == "" {
		return "", false
	}
	return st, true
}

// TxFeeSats returns the persisted or computed fee in satoshis for txid.
func (e *Engine) TxFeeSats(ctx context.Context, txid string) uint64 {
	if e.readDB != nil && txid != "" {
		var fee int64
		if err := e.readDB.QueryRowContext(ctx, `SELECT fee_sats FROM wallet_txs WHERE txid = ? ORDER BY id DESC LIMIT 1`, txid).Scan(&fee); err == nil && fee > 0 {
			return uint64(fee)
		}
	}
	tx, err := e.LoadParsedTx(ctx, txid)
	if err != nil || tx == nil {
		return 0
	}
	return ComputeTxFee(tx)
}

// HasOutput reports whether outpoint (txid, vout) is already persisted in wallet_outputs.
func (e *Engine) HasOutput(ctx context.Context, txid string, vout uint32) bool {
	if e.readDB == nil || txid == "" {
		return false
	}
	var one int
	return e.readDB.QueryRowContext(ctx, `SELECT 1 FROM wallet_outputs WHERE txid = ? AND vout = ? LIMIT 1`, txid, vout).Scan(&one) == nil
}

// SeedCoinbase defines one pre-mined coinbase/funding output for batch seeding.
type SeedCoinbase struct {
	Tx         *transaction.Transaction
	Vout       uint32
	MerklePath *transaction.MerklePath
	Height     uint32
	Basket     string
}

// SeedCoinbaseOutput seeds a single mature coinbase output into BasketFunding.
func (e *Engine) SeedCoinbaseOutput(tx *transaction.Transaction, vout uint32, mp *transaction.MerklePath, height uint32) error {
	return e.SeedCoinbaseOutputsBatch(context.Background(), []SeedCoinbase{{
		Tx:         tx,
		Vout:       vout,
		MerklePath: mp,
		Height:     height,
		Basket:     BasketFunding,
	}})
}

// SeedCoinbaseOutputCtx seeds a single mature coinbase output with caller context.
func (e *Engine) SeedCoinbaseOutputCtx(ctx context.Context, tx *transaction.Transaction, vout uint32, mp *transaction.MerklePath) error {
	var h uint32
	if mp != nil {
		h = mp.BlockHeight
	}
	return e.SeedCoinbaseOutputsBatch(ctx, []SeedCoinbase{{
		Tx:         tx,
		Vout:       vout,
		MerklePath: mp,
		Height:     h,
		Basket:     BasketFunding,
	}})
}

// SeedCoinbaseOutputsBatch atomically inserts one or more confirmed funding outputs in a single SQLite transaction.
func (e *Engine) SeedCoinbaseOutputsBatch(ctx context.Context, items []SeedCoinbase) error {
	if len(items) == 0 {
		return nil
	}
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = dbTx.Rollback() }()

	now := time.Now().Unix()
	for _, item := range items {
		if item.Tx == nil || int(item.Vout) >= len(item.Tx.Outputs) {
			continue
		}
		out := item.Tx.Outputs[item.Vout]
		if out == nil || out.LockingScript == nil || out.Satoshis == 0 {
			continue
		}
		cp := *item.Tx
		if item.MerklePath != nil {
			cp.MerklePath = item.MerklePath
		}
		txid := cp.TxID().String()
		var exists int
		if dbTx.QueryRowContext(ctx, `SELECT 1 FROM wallet_outputs WHERE txid = ? AND vout = ? LIMIT 1`, txid, item.Vout).Scan(&exists) == nil {
			continue
		}
		h := item.Height
		if h == 0 && cp.MerklePath != nil {
			h = cp.MerklePath.BlockHeight
		}
		var bumpBytes []byte
		st := StatusUnproven
		utxoSt := "unproven"
		if cp.MerklePath != nil {
			bumpBytes = cp.MerklePath.Bytes()
			st = StatusCompleted
			utxoSt = "mined"
		}
		beefBytes, _ := SafeAtomicBEEF(&cp)
		res, iErr := dbTx.ExecContext(ctx, `
			INSERT INTO wallet_txs (txid, reference, status, is_outgoing, satoshis, fee_sats, description, labels_json, raw_tx, atomic_beef, bump, block_height, version, lock_time, created_at, updated_at)
			VALUES (?, ?, ?, 0, ?, 0, 'Seeded funding output', '["seed"]', ?, ?, ?, ?, ?, ?, ?, ?)`,
			txid, "seed-"+txid+fmt.Sprintf("-%d", item.Vout), st, int64(out.Satoshis), cp.Bytes(), beefBytes, bumpBytes, h, cp.Version, cp.LockTime, now, now,
		)
		if iErr != nil {
			return iErr
		}
		rowID, _ := res.LastInsertId()
		basket := item.Basket
		if basket == "" {
			basket = BasketFunding
		}
		isCB := 0
		if len(cp.Inputs) > 0 && cp.Inputs[0].SourceTxOutIndex == 0xffffffff {
			isCB = 1
		}
		if _, oErr := dbTx.ExecContext(ctx, `
			INSERT INTO wallet_outputs (tx_row_id, txid, vout, satoshis, locking_script, basket, spendable, utxo_status, key_kind, is_coinbase, block_height, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)`,
			rowID, txid, item.Vout, out.Satoshis, []byte(*out.LockingScript), basket, utxoSt, KeyKindFund, isCB, h, now,
		); oErr != nil {
			return oErr
		}
		e.txCache.Put(txid, &cp)
	}
	if err := dbTx.Commit(); err != nil {
		return err
	}
	e.invalidatePoolLocked()
	return nil
}

func (e *Engine) importPoolOutput(ctx context.Context, o bwallet.Output, tx *transaction.Transaction) error {
	out := tx.Outputs[o.Vout]
	var preB64, sufB64, senderHex string
	keyKind := KeyKindFund
	basket := BasketFunding
	if o.Derivation != nil {
		keyKind = KeyKindBRC29
		basket = BasketDefault
		senderHex = o.Derivation.CounterpartyHex
		parts := strings.SplitN(o.Derivation.KeyID, " ", 2)
		if len(parts) == 2 {
			preB64, sufB64 = parts[0], parts[1]
		}
	}
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()
	if e.HasOutput(ctx, o.TxID, o.Vout) {
		return nil
	}
	now := time.Now().Unix()
	st := StatusUnproven
	utxoSt := "unproven"
	var bumpBytes []byte
	if tx.MerklePath != nil {
		st = StatusCompleted
		utxoSt = "mined"
		bumpBytes = tx.MerklePath.Bytes()
	}
	beefBytes, _ := SafeAtomicBEEF(tx)
	res, err := e.sqlDB.ExecContext(ctx, `
		INSERT INTO wallet_txs (txid, reference, status, is_outgoing, satoshis, fee_sats, description, labels_json, raw_tx, atomic_beef, bump, block_height, version, lock_time, created_at, updated_at)
		VALUES (?, ?, ?, 0, ?, 0, 'Migrated bwallet output', '["migrated"]', ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.TxID, "mig-"+o.Outpoint(), st, int64(o.Satoshis), tx.Bytes(), beefBytes, bumpBytes, o.Height, tx.Version, tx.LockTime, now, now,
	)
	if err != nil {
		return err
	}
	rowID, _ := res.LastInsertId()
	isCB := 0
	if o.Coinbase {
		isCB = 1
	}
	_, err = e.sqlDB.ExecContext(ctx, `
		INSERT INTO wallet_outputs (tx_row_id, txid, vout, satoshis, locking_script, basket, spendable, utxo_status, key_kind, derivation_prefix, derivation_suffix, sender_identity_key, is_coinbase, block_height, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rowID, o.TxID, o.Vout, out.Satoshis, []byte(*out.LockingScript), basket, utxoSt, keyKind, preB64, sufB64, senderHex, isCB, o.Height, now,
	)
	if err == nil {
		e.txCache.Put(o.TxID, tx)
		e.invalidatePoolLocked()
	}
	return err
}

// PruneUnrecognizedTxs removes outputs/transactions from previous ephemeral testchain runs not present in keep(txid).
func (e *Engine) PruneUnrecognizedTxs(ctx context.Context, keep func(txid string) bool) error {
	if e.sqlDB == nil || keep == nil {
		return nil
	}
	rows, err := e.readDB.QueryContext(ctx, `SELECT id, txid FROM wallet_txs WHERE txid != ''`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var dropIDs []int64
	var dropTxIDs []string
	for rows.Next() {
		var id int64
		var txid string
		if rows.Scan(&id, &txid) == nil && !keep(txid) {
			dropIDs = append(dropIDs, id)
			dropTxIDs = append(dropTxIDs, txid)
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return rErr
	}
	_ = rows.Close()
	if len(dropIDs) == 0 {
		return nil
	}
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()
	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = dbTx.Rollback() }()
	for i, id := range dropIDs {
		e.txCache.Delete(dropTxIDs[i])
		_, _ = dbTx.ExecContext(ctx, `DELETE FROM wallet_outputs WHERE tx_row_id = ?`, id)
		_, _ = dbTx.ExecContext(ctx, `DELETE FROM wallet_txs WHERE id = ?`, id)
	}
	if err := dbTx.Commit(); err != nil {
		return err
	}
	e.invalidatePoolLocked()
	return nil
}

// HandleReorg resets mined transactions and UTXOs at or above forkHeight (or matching orphanedHashes) back to unproven.
func (e *Engine) HandleReorg(ctx context.Context, forkHeight uint32, orphanedHashes []string) error {
	e.txCache.EvictFromHeight(forkHeight)
	if e.monitor != nil {
		e.monitor.ResetProofTips()
	}
	if e.sqlDB == nil {
		return nil
	}
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = dbTx.Rollback() }()

	now := time.Now().Unix()
	for _, bh := range orphanedHashes {
		if bh == "" {
			continue
		}
		_, _ = dbTx.ExecContext(ctx, `
			UPDATE wallet_outputs SET utxo_status = 'unproven', block_height = 0
			WHERE tx_row_id IN (SELECT id FROM wallet_txs WHERE block_hash = ?)`, bh)
		_, _ = dbTx.ExecContext(ctx, `
			UPDATE wallet_txs SET status = 'unproven', bump = NULL, block_height = 0, block_hash = '', merkle_root = '', updated_at = ?
			WHERE block_hash = ? AND status = 'completed'`, now, bh)
	}
	if forkHeight > 0 {
		if _, err := dbTx.ExecContext(ctx, `
			UPDATE wallet_outputs SET utxo_status = 'unproven', block_height = 0
			WHERE utxo_status = 'mined' AND (block_height >= ? OR tx_row_id IN (SELECT id FROM wallet_txs WHERE block_height >= ? AND block_height > 0))`,
			forkHeight, forkHeight,
		); err != nil {
			return err
		}
		if _, err := dbTx.ExecContext(ctx, `
			UPDATE wallet_txs SET status = 'unproven', bump = NULL, block_height = 0, block_hash = '', merkle_root = '', last_checked_tip = 0, updated_at = ?
			WHERE block_height >= ? AND block_height > 0 AND status = 'completed'`,
			now, forkHeight,
		); err != nil {
			return err
		}
		_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_txs SET last_checked_tip = 0 WHERE status = 'unproven'`)
	}
	if err := dbTx.Commit(); err != nil {
		return err
	}
	e.invalidatePoolLocked()
	return nil
}

type promoteTxRequest struct {
	dbTxRowID  int64
	txid       string
	newStatus  string
	txObj      *transaction.Transaction
	mp         *transaction.MerklePath
	height     uint32
	blockHash  string
	merkleRoot string
}

func (e *Engine) promoteTxStatusAtomic(ctx context.Context, req promoteTxRequest) error {
	if e.sqlDB == nil || req.txid == "" {
		return errors.New("wallet: sqlDB unavailable")
	}
	// Detach caller cancellation so a post-broadcast promotion NEVER fails with context.Canceled
	// and leaves outputs unspendable in wallet.sqlite.
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	ctx = dbCtx

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	rowID := req.dbTxRowID
	if rowID == 0 {
		_ = e.sqlDB.QueryRowContext(ctx, `SELECT id FROM wallet_txs WHERE txid = ? ORDER BY id DESC LIMIT 1`, req.txid).Scan(&rowID)
	}
	if rowID == 0 {
		return fmt.Errorf("wallet: transaction row not found for %s", req.txid)
	}

	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = dbTx.Rollback() }()

	now := time.Now().Unix()
	var rawTx, beefBytes, bumpBytes []byte
	if req.txObj != nil {
		cp := *req.txObj
		if req.mp != nil {
			cp.MerklePath = req.mp
		}
		rawTx = cp.Bytes()
		beefBytes, _ = SafeAtomicBEEF(&cp)
	}
	if req.mp != nil {
		bumpBytes = req.mp.Bytes()
	}

	if _, err := dbTx.ExecContext(ctx, `
		UPDATE wallet_txs
		SET status = ?,
		    raw_tx = CASE WHEN length(?) > 0 THEN ? ELSE raw_tx END,
		    atomic_beef = CASE WHEN length(?) > 0 THEN ? ELSE atomic_beef END,
		    bump = CASE WHEN length(?) > 0 THEN ? ELSE bump END,
		    block_height = CASE WHEN ? > 0 THEN ? ELSE block_height END,
		    block_hash = CASE WHEN ? != '' THEN ? ELSE block_hash END,
		    merkle_root = CASE WHEN ? != '' THEN ? ELSE merkle_root END,
		    updated_at = ?
		WHERE id = ?`,
		req.newStatus, rawTx, rawTx, beefBytes, beefBytes, bumpBytes, bumpBytes,
		req.height, req.height, req.blockHash, req.blockHash, req.merkleRoot, req.merkleRoot, now, rowID,
	); err != nil {
		return err
	}

	if req.txObj != nil {
		for _, in := range req.txObj.Inputs {
			if in == nil || in.SourceTXID == nil {
				continue
			}
			_, _ = dbTx.ExecContext(ctx, `
				UPDATE wallet_outputs
				SET spendable = 0, reserved_by_tx_id = 0, spent_by_tx_id = ?
				WHERE txid = ? AND vout = ?`,
				rowID, in.SourceTXID.String(), in.SourceTxOutIndex,
			)
		}
	}
	_, _ = dbTx.ExecContext(ctx, `
		UPDATE wallet_outputs SET spendable = 0, reserved_by_tx_id = 0, spent_by_tx_id = ?
		WHERE reserved_by_tx_id = ?`, rowID, rowID)

	utxoStatus := "unproven"
	if req.newStatus == StatusCompleted {
		utxoStatus = "mined"
	}
	if _, err := dbTx.ExecContext(ctx, `
		UPDATE wallet_outputs
		SET spendable = CASE WHEN satoshis > 0 THEN 1 ELSE 0 END,
		    utxo_status = ?,
		    block_height = CASE WHEN ? > 0 THEN ? ELSE block_height END,
		    unproven_depth = CASE WHEN ? = 'mined' THEN 0 ELSE unproven_depth END
		WHERE tx_row_id = ? AND spent_by_tx_id = 0`,
		utxoStatus, req.height, req.height, utxoStatus, rowID,
	); err != nil {
		return err
	}

	if err := dbTx.Commit(); err != nil {
		return err
	}
	e.invalidatePoolLocked()
	return nil
}

// MarkSubmissionUnknown transitions a transaction whose broadcast outcome was ambiguous into submission_unknown,
// keeping its inputs locked and its outputs unspendable until Monitor.UnFail reconciles against the chain.
func (e *Engine) MarkSubmissionUnknown(ctx context.Context, txid string) error {
	if e.sqlDB == nil || txid == "" {
		return nil
	}
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	ctx = dbCtx

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	var rowID int64
	if err := e.sqlDB.QueryRowContext(ctx, `SELECT id FROM wallet_txs WHERE txid = ? ORDER BY id DESC LIMIT 1`, txid).Scan(&rowID); err != nil {
		return nil
	}
	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = dbTx.Rollback() }()

	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_txs SET status = ?, updated_at = ? WHERE id = ? AND status != ?`,
		StatusSubmissionUnknown, time.Now().Unix(), rowID, StatusCompleted)
	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_outputs SET spendable = 0, reserved_by_tx_id = 0, spent_by_tx_id = ? WHERE reserved_by_tx_id = ?`,
		rowID, rowID)
	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_outputs SET spendable = 0 WHERE tx_row_id = ?`, rowID)
	if err := dbTx.Commit(); err != nil {
		return err
	}
	e.invalidatePoolLocked()
	return nil
}

// AbortNoSendByTxID aborts an unbroadcast nosend/unsigned transaction and releases its reserved inputs.
func (e *Engine) AbortNoSendByTxID(ctx context.Context, txid string) error {
	if e.sqlDB == nil || txid == "" {
		return nil
	}
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	ctx = dbCtx

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	var rowID int64
	var st string
	if err := e.sqlDB.QueryRowContext(ctx, `SELECT id, status FROM wallet_txs WHERE txid = ? ORDER BY id DESC LIMIT 1`, txid).Scan(&rowID, &st); err != nil {
		return nil
	}
	if st == StatusCompleted || st == StatusUnproven {
		return nil
	}
	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = dbTx.Rollback() }()

	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_outputs SET reserved_by_tx_id = 0, spent_by_tx_id = 0, spendable = 1 WHERE reserved_by_tx_id = ? OR (spent_by_tx_id = ? AND ? != 'completed')`,
		rowID, rowID, st)
	_, _ = dbTx.ExecContext(ctx, `DELETE FROM wallet_outputs WHERE tx_row_id = ?`, rowID)
	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_txs SET status = ?, updated_at = ? WHERE id = ?`, StatusAborted, time.Now().Unix(), rowID)
	e.txCache.Delete(txid)
	if err := dbTx.Commit(); err != nil {
		return err
	}
	e.invalidatePoolLocked()
	return nil
}

// SendNoSendTx broadcasts a previously prepared NoSend transaction through the single SpendGuard chokepoint.
func (e *Engine) SendNoSendTx(ctx context.Context, txid string) error {
	if txid == "" {
		return ErrInvalidArgs
	}
	var rowID int64
	var status string
	var extSpend, feeSats int64
	if err := e.readDB.QueryRowContext(ctx,
		`SELECT id, status, external_spend, fee_sats FROM wallet_txs WHERE txid = ? ORDER BY id DESC LIMIT 1`,
		txid,
	).Scan(&rowID, &status, &extSpend, &feeSats); err != nil {
		return fmt.Errorf("wallet: nosend tx %s not found: %w", txid, err)
	}
	if status == StatusCompleted || status == StatusUnproven {
		return nil
	}
	tx, err := e.LoadParsedTx(ctx, txid)
	if err != nil || tx == nil {
		return fmt.Errorf("wallet: load nosend tx %s: %w", txid, err)
	}
	if feeSats <= 0 {
		feeSats = int64(ComputeTxFee(tx))
	}
	mp, height, bErr := e.broadcastGuarded(ctx, tx, uint64(max(feeSats, 0)), uint64(max(extSpend, 0)))
	if bErr != nil {
		if errors.Is(bErr, ErrSpendRejected) {
			_ = e.AbortNoSendByTxID(ctx, txid)
			return bErr
		}
		if mErr := e.MarkSubmissionUnknown(ctx, txid); mErr != nil {
			e.logf("wallet: mark submission unknown %s: %v", txid, mErr)
		}
		return bErr
	}
	newSt := StatusUnproven
	if mp != nil {
		newSt = StatusCompleted
		tx.MerklePath = mp
	}
	if err := e.promoteTxStatusAtomic(ctx, promoteTxRequest{
		dbTxRowID: rowID,
		txid:      txid,
		newStatus: newSt,
		txObj:     tx,
		mp:        mp,
		height:    height,
	}); err != nil {
		return err
	}
	e.txCache.Put(txid, tx)
	e.fuel.Wake()
	return nil
}

// MarkNoSendSubmitted promotes a previously prepared NoSend transaction to StatusUnproven
// after the counterparty has verified and broadcast it (Paper 011 §10 / BRC-105 payee-broadcasts-once),
// preventing ReconcileOrphanedNoSend from aborting it while keeping its change UTXO spendable.
func (e *Engine) MarkNoSendSubmitted(ctx context.Context, txid string) error {
	if e.sqlDB == nil || txid == "" {
		return nil
	}
	var rowID int64
	var status string
	var extSpend, feeSats int64
	if err := e.readDB.QueryRowContext(ctx,
		`SELECT id, status, external_spend, fee_sats FROM wallet_txs WHERE txid = ? ORDER BY id DESC LIMIT 1`,
		txid,
	).Scan(&rowID, &status, &extSpend, &feeSats); err != nil {
		return fmt.Errorf("wallet: nosend tx %s not found: %w", txid, err)
	}
	if status == StatusCompleted || status == StatusUnproven {
		return nil
	}
	if status != StatusNoSend {
		return nil
	}
	txObj, _ := e.LoadParsedTx(ctx, txid)
	if !isOverrideGuard(ctx) {
		if feeSats <= 0 && txObj != nil {
			feeSats = int64(ComputeTxFee(txObj))
		}
		uFee := uint64(max(feeSats, 0))
		uSpend := uint64(max(extSpend, 0))
		if e.cfg.SpendGuard != nil {
			if err := e.cfg.SpendGuard(txid, uFee, uSpend, false); err != nil {
				return err
			}
		} else if e.cfg.SpendGuardCheck != nil {
			if err := e.cfg.SpendGuardCheck(uFee, uSpend); err != nil {
				return err
			}
		}
	}
	newStatus := StatusUnproven
	var mp *transaction.MerklePath
	var height uint32
	if e.cfg.ProofLookup != nil {
		if gotMP, gotH, ok, pErr := e.cfg.ProofLookup(ctx, txid); pErr == nil && ok && gotMP != nil {
			mp = gotMP
			height = gotH
			if height == 0 {
				height = gotMP.BlockHeight
			}
			newStatus = StatusCompleted
		}
	}
	if err := e.promoteTxStatusAtomic(ctx, promoteTxRequest{
		dbTxRowID: rowID,
		txid:      txid,
		newStatus: newStatus,
		txObj:     txObj,
		mp:        mp,
		height:    height,
	}); err != nil {
		return err
	}
	if txObj != nil {
		e.txCache.Put(txid, txObj)
	}
	e.fuel.Wake()
	return nil
}

// ReconcileOrphanedNoSend reclaims nosend transactions abandoned past ReservationTTL.
func (e *Engine) ReconcileOrphanedNoSend(ctx context.Context) (int, error) {
	if e.sqlDB == nil {
		return 0, nil
	}
	cutoff := time.Now().Add(-e.cfg.ReservationTTL).Unix()
	rows, err := e.readDB.QueryContext(ctx,
		`SELECT txid FROM wallet_txs WHERE status = 'nosend' AND updated_at <= ? LIMIT 100`,
		cutoff,
	)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	var stale []string
	for rows.Next() {
		var txid string
		if rows.Scan(&txid) == nil && txid != "" {
			stale = append(stale, txid)
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return 0, rErr
	}
	_ = rows.Close()
	aborted := 0
	for _, txid := range stale {
		if e.AbortNoSendByTxID(ctx, txid) == nil {
			aborted++
		}
	}
	return aborted, nil
}

func (e *Engine) verifyOutpointSpent(ctx context.Context, txid string, vout uint32, satoshis uint64, lockScript []byte) (bool, error) {
	if e.cfg.Chain == nil {
		return false, nil
	}
	spenderID, err := e.cfg.Chain.Spender(ctx, txid, vout)
	if err != nil || spenderID == "" {
		return false, err
	}
	raw, err := e.cfg.Chain.TxRaw(ctx, spenderID)
	if err != nil || len(raw) == 0 {
		return false, err
	}
	spendTx, err := guard.ParseTransaction(raw, guard.DefaultBound)
	if err != nil || !strings.EqualFold(spendTx.TxID().String(), spenderID) {
		return false, err
	}
	vin := -1
	for i, in := range spendTx.Inputs {
		if in != nil && in.SourceTXID != nil && strings.EqualFold(in.SourceTXID.String(), txid) && in.SourceTxOutIndex == vout {
			vin = i
			break
		}
	}
	if vin < 0 {
		return false, nil
	}
	if mp, _, ok, pErr := e.svc.lookupProof(ctx, spenderID); pErr == nil && ok && mp != nil {
		return true, nil
	}
	ls := new(transaction.TransactionOutput)
	ls.Satoshis = satoshis
	lsScript := make([]byte, len(lockScript))
	copy(lsScript, lockScript)
	ls.LockingScript = (*
		// script.Script is []byte
		scriptAlias)(&lsScript)
	if err := chronicleVerifyInput(spendTx, vin, ls); err == nil {
		return true, nil
	}
	return false, nil
}

// SavePendingBRC29 persists BRC-29 derivation nonces BEFORE broadcasting a desktop fund/sweep tx.
func (e *Engine) SavePendingBRC29(ctx context.Context, rec PendingBRC29Record) (int64, error) {
	if e.sqlDB == nil {
		return 0, nil
	}
	now := time.Now().Unix()
	if rec.Status == "" {
		rec.Status = "pending"
	}
	res, err := e.sqlDB.ExecContext(ctx, `
		INSERT INTO nektar_pending_brc29
		(direction, wire_url, counterparty_pub, derivation_prefix, derivation_suffix, locking_script_hex, satoshis, tx_id, output_index, atomic_beef, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Direction, rec.WireURL, rec.CounterpartyPub, rec.DerivationPrefix, rec.DerivationSuffix,
		rec.LockingScriptHex, rec.Satoshis, rec.TxID, rec.OutputIndex, rec.AtomicBEEF, rec.Status, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdatePendingBRC29Tx attaches the broadcast txid, outputIndex, and AtomicBEEF to a pending BRC-29 row.
func (e *Engine) UpdatePendingBRC29Tx(ctx context.Context, id int64, txid string, outIdx uint32, beef []byte, sats uint64) error {
	if e.sqlDB == nil || id <= 0 {
		return nil
	}
	_, err := e.sqlDB.ExecContext(ctx, `
		UPDATE nektar_pending_brc29
		SET tx_id = ?, output_index = ?, atomic_beef = ?, satoshis = CASE WHEN ? > 0 THEN ? ELSE satoshis END, updated_at = ?
		WHERE id = ?`,
		txid, outIdx, beef, sats, sats, time.Now().Unix(), id)
	return err
}

// MarkPendingBRC29Done marks a pending BRC-29 transfer internalized and complete.
func (e *Engine) MarkPendingBRC29Done(ctx context.Context, id int64) error {
	if e.sqlDB == nil || id <= 0 {
		return nil
	}
	_, err := e.sqlDB.ExecContext(ctx, `UPDATE nektar_pending_brc29 SET status = 'done', updated_at = ? WHERE id = ?`, time.Now().Unix(), id)
	return err
}

// DeletePendingBRC29 deletes a pending BRC-29 journal row after a definite pre-broadcast failure.
func (e *Engine) DeletePendingBRC29(ctx context.Context, id int64) error {
	if e.sqlDB == nil || id <= 0 {
		return nil
	}
	_, err := e.sqlDB.ExecContext(ctx, `DELETE FROM nektar_pending_brc29 WHERE id = ?`, id)
	return err
}

// MarkPendingBRC29DoneByTx marks a pending BRC-29 transfer complete by its broadcast txid and vout.
func (e *Engine) MarkPendingBRC29DoneByTx(ctx context.Context, txid string, outIdx uint32) error {
	if e.sqlDB == nil || txid == "" {
		return nil
	}
	_, err := e.sqlDB.ExecContext(ctx, `UPDATE nektar_pending_brc29 SET status = 'done', updated_at = ? WHERE tx_id = ? AND output_index = ?`, time.Now().Unix(), txid, outIdx)
	return err
}

// ListPendingBRC29 returns all incomplete pending BRC-29 transfers ordered oldest first.
func (e *Engine) ListPendingBRC29(ctx context.Context) ([]PendingBRC29Record, error) {
	if e.readDB == nil {
		return nil, nil
	}
	rows, err := e.readDB.QueryContext(ctx, `
		SELECT id, direction, wire_url, counterparty_pub, derivation_prefix, derivation_suffix, locking_script_hex, satoshis, tx_id, output_index, atomic_beef, status, created_at, updated_at
		FROM nektar_pending_brc29 WHERE status = 'pending' ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingBRC29Record
	for rows.Next() {
		var r PendingBRC29Record
		if err := rows.Scan(&r.ID, &r.Direction, &r.WireURL, &r.CounterpartyPub, &r.DerivationPrefix, &r.DerivationSuffix,
			&r.LockingScriptHex, &r.Satoshis, &r.TxID, &r.OutputIndex, &r.AtomicBEEF, &r.Status, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (e *Engine) findTxByLockingScript(ctx context.Context, lockScriptHex string) (string, uint32, []byte) {
	if e.readDB == nil || lockScriptHex == "" {
		return "", 0, nil
	}
	wantBytes, err := hex.DecodeString(strings.TrimSpace(lockScriptHex))
	if err != nil || len(wantBytes) == 0 {
		return "", 0, nil
	}
	var txid string
	var vout uint32
	if err := e.readDB.QueryRowContext(ctx,
		`SELECT txid, vout FROM wallet_outputs WHERE locking_script = ? AND txid != '' ORDER BY id DESC LIMIT 1`,
		wantBytes,
	).Scan(&txid, &vout); err != nil || txid == "" {
		return "", 0, nil
	}
	tx, tErr := e.LoadParsedTx(ctx, txid)
	if tErr != nil || tx == nil {
		return txid, vout, nil
	}
	beef, _ := SafeAtomicBEEF(tx)
	return txid, vout, beef
}
