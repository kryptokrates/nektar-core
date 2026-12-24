package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

func isConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "constraint") || strings.Contains(low, "unique")
}

// ClaimPaymentAtomic atomically claims txid and all of its spent input outpoints inside one
// SQLite transaction. Shared by BOTH HTTP 402 paywall and /v1/market/purchase so a payment tx
// or double-spent UTXO can never be accepted twice across interfaces or restarts.
func (d *DB) ClaimPaymentAtomic(txid string, inputs []string) error {
	if txid == "" {
		return errors.New("store: empty payment txid")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().Unix()
	b, err := json.Marshal(inputs)
	if err != nil {
		return fmt.Errorf("store: marshal payment inputs: %w", err)
	}
	if _, err := tx.ExecContext(context.Background(), `INSERT INTO payment_claims (txid, inputs_json, claimed_at) VALUES (?, ?, ?)`, txid, b, now); err != nil {
		if isConstraintErr(err) {
			return ErrPaymentClaimReplay
		}
		return err
	}
	for _, op := range inputs {
		if op == "" {
			continue
		}
		if _, err := tx.ExecContext(context.Background(), `INSERT INTO payment_claim_inputs (outpoint, txid, claimed_at) VALUES (?, ?, ?)`, op, txid, now); err != nil {
			if isConstraintErr(err) {
				return ErrPaymentClaimConflict
			}
			return err
		}
	}
	return tx.Commit()
}

// ReleasePaymentClaim deletes a previously claimed txid and its input outpoints (used strictly
// when payment internalization/verification fails before delivering goods/services).
func (d *DB) ReleasePaymentClaim(txid string) error {
	if txid == "" {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(context.Background(), `DELETE FROM payment_claim_inputs WHERE txid = ?`, txid); err != nil {
		return err
	}
	if _, err := tx.ExecContext(context.Background(), `DELETE FROM payment_claims WHERE txid = ?`, txid); err != nil {
		return err
	}
	return tx.Commit()
}

// ListPaymentClaims loads persisted payment claims for replay protection across restarts
// and deterministic book reconciliation (optional limit caps rows returned).
func (d *DB) ListPaymentClaims(limits ...int) ([]PaymentClaimRecord, error) {
	rdb, release := d.rdb()
	defer release()
	var (
		rows *sql.Rows
		err  error
	)
	if len(limits) > 0 && limits[0] > 0 {
		rows, err = rdb.QueryContext(context.Background(), `SELECT txid, inputs_json, claimed_at FROM payment_claims ORDER BY claimed_at DESC LIMIT ?`, limits[0])
	} else {
		rows, err = rdb.QueryContext(context.Background(), `SELECT txid, inputs_json, claimed_at FROM payment_claims ORDER BY claimed_at ASC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PaymentClaimRecord
	for rows.Next() {
		var r PaymentClaimRecord
		var raw []byte
		if err := rows.Scan(&r.TxID, &raw, &r.ClaimedAt); err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &r.Inputs); err != nil {
				return nil, fmt.Errorf("store: corrupt payment claim inputs for %s: %w", r.TxID, err)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
