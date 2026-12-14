package wallet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"
)

// ImportBEEF verifies a BEEF/AtomicBEEF payload and internalizes any outputs paying FundAddress().
func (e *Engine) ImportBEEF(ctx context.Context, beefBytes []byte) (*ImportResult, error) {
	if len(beefBytes) == 0 {
		return nil, fmt.Errorf("%w: empty BEEF bytes", ErrInvalidArgs)
	}
	beef, tx, txHash, err := guard.ParseBEEF(beefBytes, guard.DefaultBound)
	if err != nil {
		return nil, fmt.Errorf("wallet: parse BEEF: %w", err)
	}
	if beef != nil && txHash != nil {
		if linked := beef.FindAtomicTransactionByHash(txHash); linked != nil {
			tx = linked
		}
	}
	if tx == nil {
		return nil, errors.New("wallet: parse BEEF: nil transaction")
	}
	return e.importTxToFundingBasket(ctx, tx, beefBytes, "imported BEEF payment")
}

// ImportTxID fetches a transaction and its complete ancestor BEEF, SPV-verifies it,
// and internalizes outputs paying FundAddress().
func (e *Engine) ImportTxID(ctx context.Context, txid string) (*ImportResult, error) {
	txid = strings.TrimSpace(txid)
	if len(txid) != 64 {
		return nil, fmt.Errorf("%w: txid must be 64 hex chars", ErrInvalidArgs)
	}
	beef, err := e.svc.GetBEEF(ctx, txid, nil)
	if err != nil || beef == nil {
		return nil, fmt.Errorf("wallet: assemble complete ancestor BEEF for %s: %w", txid, err)
	}
	tx := beef.FindTransaction(txid)
	if tx == nil {
		return nil, fmt.Errorf("wallet: tx %s missing from assembled BEEF", txid)
	}
	hydrateInputs(tx, beef, e.txCache, e.svc.dbLoader(ctx), 0, e.cfg.MaxUnprovenDepth)
	atomicBeef, err := SafeAtomicBEEF(tx)
	if err != nil {
		return nil, fmt.Errorf("wallet: encode strict AtomicBEEF for %s: %w", txid, err)
	}
	return e.importTxToFundingBasket(ctx, tx, atomicBeef, "imported txid payment")
}

// AdoptReceivedTx credits any outputs in a verified counterparty payment tx paying FundAddress().
func (e *Engine) AdoptReceivedTx(ctx context.Context, tx *transaction.Transaction) (uint64, error) {
	if tx == nil {
		return 0, nil
	}
	atomicBeef, err := SafeAtomicBEEF(tx)
	if err != nil {
		return 0, err
	}
	res, err := e.importTxToFundingBasket(ctx, tx, atomicBeef, "adopted received payment")
	if err != nil {
		return 0, err
	}
	return res.Sats, nil
}

func (e *Engine) importTxToFundingBasket(ctx context.Context, tx *transaction.Transaction, beefBytes []byte, desc string) (*ImportResult, error) {
	if PreverifiedTxFromCtx(ctx) == nil {
		if e.cfg.Tracker == nil {
			return nil, ErrNoChain
		}
		ok, err := spv.Verify(ctx, tx, e.cfg.Tracker, nil)
		if err != nil || !ok {
			return nil, fmt.Errorf("wallet: SPV verification failed: %w", err)
		}
	}

	txid := tx.TxID().String()
	if tx.MerklePath == nil && e.cfg.Tracker != nil {
		if mp, _, ok, _ := e.svc.lookupProof(ctx, txid); ok && mp != nil {
			tx.MerklePath = mp
		}
	}

	fundBytes := []byte(*e.fundScript)
	type matchedOut struct {
		vout uint32
		sats uint64
	}
	var matched []matchedOut
	var totalSats uint64
	for idx, o := range tx.Outputs {
		if o != nil && o.LockingScript != nil && o.Satoshis > 0 && bytes.Equal(*o.LockingScript, fundBytes) {
			matched = append(matched, matchedOut{vout: uint32(idx), sats: o.Satoshis})
			totalSats += o.Satoshis
		}
	}
	if len(matched) == 0 {
		return &ImportResult{TxID: txid}, nil
	}

	st := StatusUnproven
	utxoSt := "unproven"
	var bumpBytes []byte
	var height uint32
	if tx.MerklePath != nil {
		st = StatusCompleted
		utxoSt = "mined"
		bumpBytes = tx.MerklePath.Bytes()
		height = tx.MerklePath.BlockHeight
	}
	if len(beefBytes) == 0 {
		beefBytes, _ = SafeAtomicBEEF(tx)
	}
	unprovenDepth := 0
	if tx.MerklePath == nil {
		unprovenDepth = countTxAncestryDepth(tx, 1)
	}

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	dbTx, err := e.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dbTx.Rollback() }()

	now := time.Now().Unix()
	var txRowID int64
	if qErr := dbTx.QueryRowContext(ctx, `SELECT id FROM wallet_txs WHERE txid = ? LIMIT 1`, txid).Scan(&txRowID); qErr != nil {
		res, iErr := dbTx.ExecContext(ctx, `
			INSERT INTO wallet_txs (txid, reference, status, is_outgoing, satoshis, fee_sats, description, labels_json, raw_tx, atomic_beef, bump, block_height, version, lock_time, created_at, updated_at)
			VALUES (?, ?, ?, 0, ?, 0, ?, '["import"]', ?, ?, ?, ?, ?, ?, ?, ?)`,
			txid, "imp-"+txid[:16]+"-"+randomActionRef()[4:12], st, int64(totalSats), desc,
			tx.Bytes(), beefBytes, bumpBytes, height, tx.Version, tx.LockTime, now, now,
		)
		if iErr != nil {
			return nil, iErr
		}
		txRowID, _ = res.LastInsertId()
	}

	added := 0
	var addedSats uint64
	for _, m := range matched {
		var exists int
		if dbTx.QueryRowContext(ctx, `SELECT 1 FROM wallet_outputs WHERE txid = ? AND vout = ? LIMIT 1`, txid, m.vout).Scan(&exists) == nil {
			continue
		}
		if _, oErr := dbTx.ExecContext(ctx, `
			INSERT INTO wallet_outputs (
				tx_row_id, txid, vout, satoshis, locking_script, basket, spendable,
				utxo_status, key_kind, output_description, block_height, unproven_depth, created_at
			) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`,
			txRowID, txid, m.vout, m.sats, fundBytes, BasketFunding,
			utxoSt, KeyKindFund, desc, height, unprovenDepth, now,
		); oErr != nil {
			return nil, oErr
		}
		added++
		addedSats += m.sats
	}
	if err := dbTx.Commit(); err != nil {
		return nil, err
	}
	if added > 0 {
		e.invalidatePoolLocked()
	}
	e.txCache.Put(txid, tx)
	return &ImportResult{
		TxID:    txid,
		Outputs: added,
		Sats:    addedSats,
		Mined:   tx.MerklePath != nil,
		Height:  height,
	}, nil
}
