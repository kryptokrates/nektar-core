package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const brc181Schema = `
CREATE TABLE IF NOT EXISTS brc181_allowances (
	account_id   INTEGER NOT NULL,
	origin_token TEXT NOT NULL,
	state_json   BLOB NOT NULL,
	updated_at   INTEGER NOT NULL,
	PRIMARY KEY (account_id, origin_token)
);

CREATE TABLE IF NOT EXISTS brc181_accepted_envelopes (
	envelope_sha256 TEXT PRIMARY KEY,
	account_id      INTEGER NOT NULL,
	origin_token    TEXT NOT NULL,
	issued_at       INTEGER NOT NULL,
	nonce           TEXT NOT NULL,
	accepted_at     INTEGER NOT NULL
);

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

func migrateBRC181Tx(tx *sql.Tx) error {
	_, err := tx.ExecContext(context.Background(), brc181Schema)
	return err
}

// LoadBRC181AllowanceState loads persisted BRC-181 allowance ledger state for (accountID, originToken).
func (d *DB) LoadBRC181AllowanceState(accountID int64, originToken string) ([]byte, bool, error) {
	rdb, release := d.rdb()
	defer release()
	var raw []byte
	err := rdb.QueryRowContext(
		context.Background(),
		`SELECT state_json FROM brc181_allowances WHERE account_id = ? AND origin_token = ?`,
		accountID, originToken,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

// SaveBRC181AllowanceState durably persists BRC-181 allowance counters, freeze state, reservations,
// and supersession high-water marks in SQLite WAL so restarts cannot reset caps or unfreeze breakers.
func (d *DB) SaveBRC181AllowanceState(accountID int64, originToken string, stateJSON []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(
		context.Background(),
		`INSERT OR REPLACE INTO brc181_allowances (account_id, origin_token, state_json, updated_at) VALUES (?, ?, ?, ?)`,
		accountID, originToken, stateJSON, time.Now().Unix(),
	)
	return err
}

// ListBRC181AllowanceStates returns all persisted BRC-181 allowance state blobs for health inspection.
func (d *DB) ListBRC181AllowanceStates() ([][]byte, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT state_json FROM brc181_allowances ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out [][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, append([]byte(nil), raw...))
	}
	return out, rows.Err()
}

// ClaimBRC181Envelope atomically claims an accepted BRC-181 policy envelope digest so one envelope
// can never authorize two separate allowance ledgers across restarts (BRC-181 §9).
// Returns (true, nil) if this exact digest was already claimed previously.
func (d *DB) ClaimBRC181Envelope(digestHex string, accountID int64, originToken string, issuedAt int64, nonce string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.sql.ExecContext(
		context.Background(),
		`INSERT OR IGNORE INTO brc181_accepted_envelopes (envelope_sha256, account_id, origin_token, issued_at, nonce, accepted_at) VALUES (?, ?, ?, ?, ?, ?)`,
		digestHex, accountID, originToken, issuedAt, nonce, time.Now().Unix(),
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 0, nil
}

// HasBRC181Envelope reports whether envelope digestHex has already been accepted into a ledger.
func (d *DB) HasBRC181Envelope(digestHex string) (bool, error) {
	rdb, release := d.rdb()
	defer release()
	var exists int
	err := rdb.QueryRowContext(
		context.Background(),
		`SELECT 1 FROM brc181_accepted_envelopes WHERE envelope_sha256 = ?`,
		digestHex,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// BRC181EscalationRecord is one durably held attended BRC-181 §5.2 / Door Gate ESCALATE referral.
// RequestJSON is NEVER exposed on public list APIs and is scrubbed unconditionally to `{}`
// upon transitioning to any terminal status so GGM KeyRing seeds or request payloads never linger in SQLite.
type BRC181EscalationRecord struct {
	ID               string `json:"id"`
	Kind             string `json:"kind"`   // vault_cosign | autonomous_action | door_unlock
	Status           string `json:"status"` // pending | deciding | approved_executed | approved_rejected_on_reentry | denied | uncertain | expired
	VaultID          string `json:"vaultId,omitempty"`
	AccountID        int64  `json:"accountId"`
	OriginToken      string `json:"originToken"`
	Shard            string `json:"shard,omitempty"`
	EscalationKind   string `json:"escalationKind"`   // over_per_tx | off_allowlist | over_per_tx_and_off_allowlist
	EscalationReason string `json:"escalationReason"` // normative BRC-181 reason
	AmountSats       int64  `json:"amountSats"`
	FeeSats          int64  `json:"feeSats"`
	DestSummary      string `json:"destSummary"`
	PolicyDigestHex  string `json:"policyDigestHex"`
	RequestSHA256    string `json:"requestSha256"`
	RequestJSON      []byte `json:"-"` // NEVER serialized to HTTP JSON!
	ResultTxID       string `json:"resultTxid,omitempty"`
	ResultError      string `json:"resultError,omitempty"`
	OperatorNote     string `json:"operatorNote,omitempty"`
	CreatedAt        int64  `json:"createdAt"`
	ExpiresAt        int64  `json:"expiresAt"`
	DecidedAt        int64  `json:"decidedAt,omitempty"`
}

// CreateBRC181Escalation durably holds a new pending BRC-181 ESCALATE referral without signing or debiting.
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

// GetBRC181Escalation loads a single escalation record by ID (internal use; includes RequestJSON while pending).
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

// ListBRC181Escalations returns sanitized escalation summaries (NEVER loading request_json) ordered newest-first.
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

// ClaimBRC181EscalationForDecision atomically transitions an unexpired 'pending' escalation to
// 'deciding' (RowsAffected == 1) under d.mu so concurrent double-clicks or multi-tab operator
// approvals can NEVER execute the same spend twice.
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

// FinalizeBRC181Escalation transitions an escalation to its terminal status and unconditionally
// scrubs request_json to `{}` so raw KeyRing seeds or agent payloads never persist in history.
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

// ExpireStaleBRC181Escalations transitions expired 'pending' escalations to 'expired' and scrubs request_json.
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

// RecoverStaleBRC181Escalations sweeps crash-stranded 'deciding' rows and expired 'pending' rows on daemon startup,
// scrubbing request_json unconditionally so no GGM KeyRing seeds survive crashes or expiries.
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

// CountPendingBRC181Escalations returns the count of active unexpired pending escalations.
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
