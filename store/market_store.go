package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/sqliteutil"
)

// HostRecord tracks a configured, discovered, or user-blocked hub host URL.
type HostRecord struct {
	URL      string `json:"url"`
	State    string `json:"state"`  // up | down | unknown
	Source   string `json:"source"` // seed | joined | dir
	Blocked  bool   `json:"blocked"`
	LastSeen int64  `json:"lastSeen"`
}

// OperatorPolicyRecord persists an operator-approved policy.
type OperatorPolicyRecord struct {
	PolicyID     string   `json:"policyId"`
	PolicyHash   string   `json:"policyHash"`
	Roles        []string `json:"roles"` // buyer | seller
	Domains      []string `json:"domains,omitempty"`
	MaxPerDeal   uint64   `json:"maxPerDeal"`
	MaxPerDay    uint64   `json:"maxPerDay"`
	ZeroConfMax  uint64   `json:"zeroConfMax"`
	AIPolicyJSON string   `json:"aiPolicyJson,omitempty"`
	OperatorPub  string   `json:"operatorPub,omitempty"`
	OperatorSig  string   `json:"operatorSig,omitempty"`
	Active       bool     `json:"active"`
	ApprovedBy   string   `json:"approvedBy"`
	ApprovedAt   int64    `json:"approvedAt"`
	RevokedAt    int64    `json:"revokedAt,omitempty"`
}

// Error sentinels for atomic CAS and replay-protection operations.
var (
	ErrPaymentClaimReplay   = errors.New("store: payment txid already claimed")
	ErrPaymentClaimConflict = errors.New("store: payment input outpoint already claimed by another tx")
)

// BorgGroupRecord persists a Borg group and its epoch keys in SQLite.
type BorgGroupRecord struct {
	GroupID          string `json:"groupId"`
	Name             string `json:"name"`
	CurrentEpoch     int64  `json:"currentEpoch"`
	MembersJSON      []byte `json:"membersJson"`
	RevokedJSON      []byte `json:"revokedJson"`
	EpochsJSON       []byte `json:"epochsJson"`
	EpochMembersJSON []byte `json:"epochMembersJson"`
	UpdatedAt        int64  `json:"updatedAt"`
}

// PaymentClaimRecord persists claimed payment txids/inputs across restarts for replay protection.
type PaymentClaimRecord struct {
	TxID      string   `json:"txid"`
	Inputs    []string `json:"inputs"`
	ClaimedAt int64    `json:"claimedAt"`
}

const marketBaseSchema = `
CREATE TABLE IF NOT EXISTS hosts (
	url       TEXT PRIMARY KEY,
	state     TEXT NOT NULL DEFAULT 'unknown',
	source    TEXT NOT NULL DEFAULT 'joined',
	blocked   INTEGER NOT NULL DEFAULT 0,
	last_seen INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS operator_policies (
	policy_id      TEXT PRIMARY KEY,
	policy_hash    TEXT NOT NULL,
	roles_json     TEXT NOT NULL DEFAULT '[]',
	domains_json   TEXT NOT NULL DEFAULT '[]',
	max_per_deal   INTEGER NOT NULL DEFAULT 0,
	max_per_day    INTEGER NOT NULL DEFAULT 0,
	zero_conf_max  INTEGER NOT NULL DEFAULT 0,
	ai_policy_json TEXT NOT NULL DEFAULT '',
	operator_pub   TEXT NOT NULL DEFAULT '',
	operator_sig   TEXT NOT NULL DEFAULT '',
	active         INTEGER NOT NULL DEFAULT 1,
	approved_by    TEXT NOT NULL DEFAULT 'operator',
	approved_at    INTEGER NOT NULL,
	revoked_at     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS borg_groups (
	group_id           TEXT PRIMARY KEY,
	name               TEXT NOT NULL,
	current_epoch      INTEGER NOT NULL,
	members_json       BLOB NOT NULL,
	revoked_json       BLOB NOT NULL,
	epochs_json        BLOB NOT NULL,
	epoch_members_json BLOB NOT NULL,
	updated_at         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_claims (
	txid        TEXT PRIMARY KEY,
	inputs_json BLOB NOT NULL,
	claimed_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_claim_inputs (
	outpoint   TEXT PRIMARY KEY,
	txid       TEXT NOT NULL,
	claimed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payment_claim_inputs_txid ON payment_claim_inputs(txid);
`

func (d *DB) migrateMarket() error {
	ctx := context.Background()
	var userVer int
	_ = d.sql.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&userVer)
	return sqliteutil.RunAtomicMigrationTx(ctx, d.sql, "nektar.sqlite", latestStoreUserVersion, func(tx *sql.Tx) error {
		return migrateMarketTx(tx, userVer)
	})
}

func migrateMarketTx(tx *sql.Tx, userVer int) error {
	if _, err := tx.ExecContext(context.Background(), marketBaseSchema); err != nil {
		return err
	}
	if _, err := tx.ExecContext(context.Background(), `DROP TABLE IF EXISTS faucet_claims`); err != nil {
		return fmt.Errorf("store: drop legacy faucet_claims: %w", err)
	}
	if _, err := tx.ExecContext(context.Background(), `DROP TABLE IF EXISTS reputation`); err != nil {
		return fmt.Errorf("store: drop legacy 1d reputation: %w", err)
	}
	steps := []struct {
		target int
		fn     func(tx *sql.Tx) error
	}{
		{2, func(tx *sql.Tx) error { return migrateMarketV2Tx(tx, userVer) }},
		{3, migrateMarketV3Tx},
		{5, migrateMarketV5Tx},
		{11, migrateMarketV11Tx},
	}
	for _, step := range steps {
		if userVer < step.target {
			if err := step.fn(tx); err != nil {
				return fmt.Errorf("store: market migration v%d: %w", step.target, err)
			}
		}
	}
	_, err := tx.ExecContext(context.Background(), `
		DROP TABLE IF EXISTS sell_listings;
		DROP TABLE IF EXISTS deals;
		DROP TABLE IF EXISTS approvals;
		DROP TABLE IF EXISTS obligations;
		DROP TABLE IF EXISTS pending_sales;
		DROP TABLE IF EXISTS unmatched_wants;
		DROP TABLE IF EXISTS spend_reservations;
		DROP TABLE IF EXISTS muted_sellers;
		DROP TABLE IF EXISTS spend_ledger;
	`)
	return err
}

func migrateMarketV2Tx(tx *sql.Tx, userVer int) error {
	if userVer < 1 {
		return backfillPaymentClaimInputsTx(tx)
	}
	return nil
}

func backfillPaymentClaimInputsTx(tx *sql.Tx) error {
	rows, err := tx.QueryContext(context.Background(), `SELECT txid, inputs_json, claimed_at FROM payment_claims`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	type legacyClaim struct {
		txid      string
		inputs    []string
		claimedAt int64
	}
	var legacy []legacyClaim
	for rows.Next() {
		var txid string
		var raw []byte
		var at int64
		if err := rows.Scan(&txid, &raw, &at); err != nil {
			_ = rows.Close()
			return err
		}
		var ins []string
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &ins); err != nil {
				_ = rows.Close()
				return fmt.Errorf("parse payment_claims inputs for %s: %w", txid, err)
			}
		}
		legacy = append(legacy, legacyClaim{txid: txid, inputs: ins, claimedAt: at})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, c := range legacy {
		for _, op := range c.inputs {
			if op != "" {
				if _, err := tx.ExecContext(context.Background(), `INSERT OR IGNORE INTO payment_claim_inputs (outpoint, txid, claimed_at) VALUES (?, ?, ?)`, op, c.txid, c.claimedAt); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func migrateMarketV3Tx(tx *sql.Tx) error {
	return ensureColumnTx(tx, "operator_policies", "ai_policy_json", "TEXT NOT NULL DEFAULT ''")
}

func migrateMarketV5Tx(tx *sql.Tx) error {
	if err := ensureColumnTx(tx, "operator_policies", "operator_pub", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	return ensureColumnTx(tx, "operator_policies", "operator_sig", "TEXT NOT NULL DEFAULT ''")
}

func migrateMarketV11Tx(tx *sql.Tx) error {
	const scaleDDL = `
CREATE TABLE IF NOT EXISTS public_chirp_hashes (
	hash       TEXT PRIMARY KEY,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payment_claims_at ON payment_claims(claimed_at);
CREATE INDEX IF NOT EXISTS idx_fragments_leaf ON fragments(shard, leaf);
CREATE INDEX IF NOT EXISTS idx_fragments_distilled ON fragments(distilled);
CREATE INDEX IF NOT EXISTS idx_anchors_settled ON anchors(settled, block_height);
CREATE INDEX IF NOT EXISTS idx_receipts_seq ON receipts(shard_seq);
CREATE INDEX IF NOT EXISTS idx_receipts_created ON receipts(created_at DESC);
`
	_, err := tx.ExecContext(context.Background(), scaleDDL)
	return err
}

// AllowPublicChirpHashes inserts hex-encoded 32-byte CHIRP hashes into public_chirp_hashes in O(k).
func (d *DB) AllowPublicChirpHashes(hexHashes []string, nowUnix int64) error {
	if len(hexHashes) == 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(context.Background(), `INSERT OR IGNORE INTO public_chirp_hashes (hash, created_at) VALUES (?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, h := range hexHashes {
		if h = strings.ToLower(strings.TrimSpace(h)); len(h) == 64 {
			if _, eErr := stmt.ExecContext(context.Background(), h, nowUnix); eErr != nil {
				return eErr
			}
		}
	}
	return tx.Commit()
}

// RevokePublicChirpHashes deletes hex-encoded 32-byte CHIRP hashes from public_chirp_hashes in O(k).
func (d *DB) RevokePublicChirpHashes(hexHashes []string) error {
	if len(hexHashes) == 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(context.Background(), `DELETE FROM public_chirp_hashes WHERE hash = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, h := range hexHashes {
		if h = strings.ToLower(strings.TrimSpace(h)); len(h) == 64 {
			if _, eErr := stmt.ExecContext(context.Background(), h); eErr != nil {
				return eErr
			}
		}
	}
	return tx.Commit()
}

// ListPublicChirpHashes loads all persisted public CHIRP hashes on startup.
func (d *DB) ListPublicChirpHashes() ([]string, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT hash FROM public_chirp_hashes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if rows.Scan(&h) == nil && len(h) == 64 {
			out = append(out, h)
		}
	}
	return out, rows.Err()
}
