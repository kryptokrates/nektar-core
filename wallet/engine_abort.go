package wallet

import (
	"context"
	"time"
)

type conflictOutpoint struct {
	txid string
	vout uint32
}

// AbortNoSendByTxID aborts an unbroadcast nosend/unsigned transaction and releases its reserved inputs.
func (e *Engine) AbortNoSendByTxID(ctx context.Context, txid string) error {
	return e.abortWithConflicts(ctx, txid, 0, nil)
}

// abortWithConflicts atomically aborts txid, marks it failed/aborted, releases non-conflicted inputs,
// and keeps every conflicted input locked (spendable = 0) inside ONE utxoMu-guarded SQLite transaction
// so concurrent CreateAction/Send goroutines never observe a transient spendable=1 TOCTOU window.
func (e *Engine) abortWithConflicts(ctx context.Context, txid string, forceFailedRowID int64, conflicted []conflictOutpoint) error {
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
	for _, ci := range conflicted {
		_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_outputs SET spendable = 0 WHERE txid = ? AND vout = ?`, ci.txid, ci.vout)
	}
	_, _ = dbTx.ExecContext(ctx, `DELETE FROM wallet_outputs WHERE tx_row_id = ?`, rowID)
	nextStatus := StatusAborted
	if forceFailedRowID > 0 {
		nextStatus = "failed"
	}
	_, _ = dbTx.ExecContext(ctx, `UPDATE wallet_txs SET status = ?, updated_at = ? WHERE id = ?`, nextStatus, time.Now().Unix(), rowID)
	e.txCache.Delete(txid)
	if err := dbTx.Commit(); err != nil {
		return err
	}
	e.invalidatePoolLocked()
	return nil
}
