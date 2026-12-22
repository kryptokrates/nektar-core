package store

import (
	"context"
	"database/sql"
	"errors"
)

const escalationsSchema = `
DROP TABLE IF EXISTS brc181_allowances;
DROP TABLE IF EXISTS brc181_accepted_envelopes;

CREATE TABLE IF NOT EXISTS brc181_escalations (
	id                TEXT PRIMARY KEY,
	kind              TEXT NOT NULL,
	status            TEXT NOT NULL,
	vault_id          TEXT NOT NULL DEFAULT '',
	account_id        INTEGER NOT NULL,
	origin_token      TEXT NOT NULL,
	shard             TEXT NOT NULL DEFAULT '',
	escalation_kind   TEXT NOT NULL,
	escalation_reason TEXT NOT NULL,
	amount_sats       INTEGER NOT NULL,
	fee_sats          INTEGER NOT NULL,
	dest_summary      TEXT NOT NULL,
	policy_digest_hex TEXT NOT NULL,
	request_sha256    TEXT NOT NULL,
	request_json      BLOB NOT NULL,
	result_txid       TEXT NOT NULL DEFAULT '',
	result_error      TEXT NOT NULL DEFAULT '',
	operator_note     TEXT NOT NULL DEFAULT '',
	created_at        INTEGER NOT NULL,
	expires_at        INTEGER NOT NULL,
	decided_at        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_brc181_escalations_status_created
	ON brc181_escalations(status, created_at DESC);
`

func migrateEscalationsTx(tx *sql.Tx) error {
	_, err := tx.ExecContext(context.Background(), escalationsSchema)
	return err
}

// BRC181EscalationRecord persists an attended operator escalation (Secret Door Top-tier unlock
// or iLang f_v5 M6/M7 safety gate). RequestJSON is never exposed on list APIs and is scrubbed to `{}`
// upon transitioning to any terminal status.
type BRC181EscalationRecord struct {
	ID               string `json:"id"`
	Kind             string `json:"kind"`   // door_unlock | ilang_judge
	Status           string `json:"status"` // pending | deciding | approved_executed | approved_rejected_on_reentry | denied | uncertain | expired
	VaultID          string `json:"vaultId,omitempty"`
	AccountID        int64  `json:"accountId"`
	OriginToken      string `json:"originToken"`
	Shard            string `json:"shard,omitempty"`
	EscalationKind   string `json:"escalationKind"`
	EscalationReason string `json:"escalationReason"`
	AmountSats       int64  `json:"amountSats"`
	FeeSats          int64  `json:"feeSats"`
	DestSummary      string `json:"destSummary"`
	PolicyDigestHex  string `json:"policyDigestHex"`
	RequestSHA256    string `json:"requestSha256"`
	RequestJSON      []byte `json:"-"`
	ResultTxID       string `json:"resultTxid,omitempty"`
	ResultError      string `json:"resultError,omitempty"`
	OperatorNote     string `json:"operatorNote,omitempty"`
	CreatedAt        int64  `json:"createdAt"`
	ExpiresAt        int64  `json:"expiresAt"`
	DecidedAt        int64  `json:"decidedAt,omitempty"`
}

func (d *DB) CreateBRC181Escalation(rec BRC181EscalationRecord) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if rec.Status == "" {
		rec.Status = "pending"
	}
	if len(rec.RequestJSON) == 0 {
		rec.RequestJSON = []byte("{}")
	}
	_, err := d.sql.ExecContext(
		context.Background(),
		`INSERT INTO brc181_escalations (
			id, kind, status, vault_id, account_id, origin_token, shard,
			escalation_kind, escalation_reason, amount_sats, fee_sats, dest_summary,
			policy_digest_hex, request_sha256, request_json,
			result_txid, result_error, operator_note, created_at, expires_at, decided_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Kind, rec.Status, rec.VaultID, rec.AccountID, rec.OriginToken, rec.Shard,
		rec.EscalationKind, rec.EscalationReason, rec.AmountSats, rec.FeeSats, rec.DestSummary,
		rec.PolicyDigestHex, rec.RequestSHA256, rec.RequestJSON,
		rec.ResultTxID, rec.ResultError, rec.OperatorNote, rec.CreatedAt, rec.ExpiresAt, rec.DecidedAt,
	)
	return err
}

func (d *DB) GetBRC181Escalation(id string) (*BRC181EscalationRecord, bool, error) {
	rdb, release := d.rdb()
	defer release()
	var rec BRC181EscalationRecord
	err := rdb.QueryRowContext(
		context.Background(),
		`SELECT id, kind, status, vault_id, account_id, origin_token, shard,
		        escalation_kind, escalation_reason, amount_sats, fee_sats, dest_summary,
		        policy_digest_hex, request_sha256, request_json,
		        result_txid, result_error, operator_note, created_at, expires_at, decided_at
		 FROM brc181_escalations WHERE id = ?`,
		id,
	).Scan(
		&rec.ID, &rec.Kind, &rec.Status, &rec.VaultID, &rec.AccountID, &rec.OriginToken, &rec.Shard,
		&rec.EscalationKind, &rec.EscalationReason, &rec.AmountSats, &rec.FeeSats, &rec.DestSummary,
		&rec.PolicyDigestHex, &rec.RequestSHA256, &rec.RequestJSON,
		&rec.ResultTxID, &rec.ResultError, &rec.OperatorNote, &rec.CreatedAt, &rec.ExpiresAt, &rec.DecidedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &rec, true, nil
}

func (d *DB) ListBRC181Escalations(status, vaultID string, limit int) ([]BRC181EscalationRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rdb, release := d.rdb()
	defer release()
	query := `SELECT id, kind, status, vault_id, account_id, origin_token, shard,
	                 escalation_kind, escalation_reason, amount_sats, fee_sats, dest_summary,
	                 policy_digest_hex, request_sha256,
	                 result_txid, result_error, operator_note, created_at, expires_at, decided_at
	          FROM brc181_escalations WHERE 1=1`
	var args []any
	if status != "" {
		query += ` AND status = ?`
		args = append(args, status)
	}
	if vaultID != "" {
		query += ` AND vault_id = ?`
		args = append(args, vaultID)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := rdb.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]BRC181EscalationRecord, 0)
	for rows.Next() {
		var rec BRC181EscalationRecord
		if err := rows.Scan(
			&rec.ID, &rec.Kind, &rec.Status, &rec.VaultID, &rec.AccountID, &rec.OriginToken, &rec.Shard,
			&rec.EscalationKind, &rec.EscalationReason, &rec.AmountSats, &rec.FeeSats, &rec.DestSummary,
			&rec.PolicyDigestHex, &rec.RequestSHA256,
			&rec.ResultTxID, &rec.ResultError, &rec.OperatorNote, &rec.CreatedAt, &rec.ExpiresAt, &rec.DecidedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (d *DB) ClaimBRC181EscalationForDecision(id string, nowUnix int64) (*BRC181EscalationRecord, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.sql.ExecContext(
		context.Background(),
		`UPDATE brc181_escalations SET status = 'deciding' WHERE id = ? AND status = 'pending' AND expires_at > ?`,
		id, nowUnix,
	)
	if err != nil {
		return nil, false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return nil, false, err
	}
	var rec BRC181EscalationRecord
	err = d.sql.QueryRowContext(
		context.Background(),
		`SELECT id, kind, status, vault_id, account_id, origin_token, shard,
		        escalation_kind, escalation_reason, amount_sats, fee_sats, dest_summary,
		        policy_digest_hex, request_sha256, request_json,
		        result_txid, result_error, operator_note, created_at, expires_at, decided_at
		 FROM brc181_escalations WHERE id = ?`,
		id,
	).Scan(
		&rec.ID, &rec.Kind, &rec.Status, &rec.VaultID, &rec.AccountID, &rec.OriginToken, &rec.Shard,
		&rec.EscalationKind, &rec.EscalationReason, &rec.AmountSats, &rec.FeeSats, &rec.DestSummary,
		&rec.PolicyDigestHex, &rec.RequestSHA256, &rec.RequestJSON,
		&rec.ResultTxID, &rec.ResultError, &rec.OperatorNote, &rec.CreatedAt, &rec.ExpiresAt, &rec.DecidedAt,
	)
	if err != nil {
		return nil, false, err
	}
	return &rec, true, nil
}

func (d *DB) FinalizeBRC181Escalation(id, status, resultTxID, resultError, note string, decidedAt int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(
		context.Background(),
		`UPDATE brc181_escalations
		 SET status = ?, result_txid = ?, result_error = ?, operator_note = ?, decided_at = ?, request_json = ?
		 WHERE id = ?`,
		status, resultTxID, resultError, note, decidedAt, []byte("{}"), id,
	)
	return err
}

func (d *DB) ExpireStaleBRC181Escalations(nowUnix int64) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.sql.ExecContext(
		context.Background(),
		`UPDATE brc181_escalations
		 SET status = 'expired', result_error = 'escalation expired before operator decision', decided_at = ?, request_json = ?
		 WHERE status = 'pending' AND expires_at <= ?`,
		nowUnix, []byte("{}"), nowUnix,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (d *DB) RecoverStaleBRC181Escalations(nowUnix int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.sql.ExecContext(
		context.Background(),
		`UPDATE brc181_escalations
		 SET status = CASE WHEN result_txid != '' THEN 'uncertain' ELSE 'expired' END,
		     result_error = CASE WHEN result_error != '' THEN result_error ELSE 'interrupted during operator decision; check chain before retrying' END,
		     decided_at = CASE WHEN decided_at > 0 THEN decided_at ELSE ? END,
		     request_json = ?
		 WHERE status = 'deciding'`,
		nowUnix, []byte("{}"),
	); err != nil {
		return err
	}
	_, err := d.sql.ExecContext(
		context.Background(),
		`UPDATE brc181_escalations
		 SET status = 'expired', result_error = 'escalation expired before operator decision', decided_at = ?, request_json = ?
		 WHERE status = 'pending' AND expires_at <= ?`,
		nowUnix, []byte("{}"), nowUnix,
	)
	return err
}

func (d *DB) CountPendingBRC181Escalations(nowUnix int64) int {
	rdb, release := d.rdb()
	defer release()
	var n int
	if err := rdb.QueryRowContext(
		context.Background(),
		`SELECT COUNT(*) FROM brc181_escalations WHERE status = 'pending' AND expires_at > ?`,
		nowUnix,
	).Scan(&n); err != nil {
		return 0
	}
	return n
}
