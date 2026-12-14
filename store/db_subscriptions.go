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

// ShardSubscription persists a LightBSV `blogs`/`borg` multi-device sync or paid Shard Feed subscription.
type ShardSubscription struct {
	SubID                string   `json:"subId"`
	Role                 string   `json:"role,omitempty"` // "seller" (default) | "buyer"
	Shard                string   `json:"shard"`
	BuyerPub             string   `json:"buyerPub"`
	SellerPub            string   `json:"sellerPub,omitempty"`
	PricingMode          string   `json:"pricingMode"` // "subscription"
	PriceSats            uint64   `json:"priceSats"`
	PaymentTxID          string   `json:"paymentTxid"`
	UsageRights          string   `json:"usageRights"`
	StartedAt            int64    `json:"startedAt"`
	ExpiresAt            int64    `json:"expiresAt"`
	LastSeq              int64    `json:"lastSeq"`
	Active               bool     `json:"active"`
	FeedURL              string   `json:"feedUrl,omitempty"`
	OntologyID           string   `json:"ontologyId,omitempty"`
	Domains              []string `json:"domains,omitempty"`
	TargetShard          string   `json:"targetShard,omitempty"`
	DealReceiptJSON      []byte   `json:"dealReceiptJson,omitempty"`
	Slashed              bool     `json:"slashed,omitempty"`
	LastEventAt          int64    `json:"lastEventAt,omitempty"`
	Mode                 string   `json:"mode,omitempty"` // "" | "self" | "subscription"
	BlogsStream          string   `json:"blogsStream,omitempty"`
	BorgHall             string   `json:"borgHall,omitempty"`
	BorgGroup            string   `json:"borgGroup,omitempty"`
	BorgOrgPub           string   `json:"borgOrgPub,omitempty"`
	LastBlogsSeq         int64    `json:"lastBlogsSeq,omitempty"`
	LastVerifiedInterval int64    `json:"lastVerifiedInterval,omitempty"`
}

func migrateSubscriptionsTx(tx *sql.Tx) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS shard_subscriptions (
	sub_id                 TEXT PRIMARY KEY,
	role                   TEXT NOT NULL DEFAULT 'seller',
	shard                  TEXT NOT NULL,
	buyer_pub              TEXT NOT NULL,
	seller_pub             TEXT NOT NULL DEFAULT '',
	pricing_mode           TEXT NOT NULL DEFAULT 'subscription',
	price_sats             INTEGER NOT NULL DEFAULT 0,
	payment_txid           TEXT NOT NULL UNIQUE,
	usage_rights           TEXT NOT NULL DEFAULT 'inference_only',
	started_at             INTEGER NOT NULL,
	expires_at             INTEGER NOT NULL,
	last_seq               INTEGER NOT NULL DEFAULT 0,
	active                 INTEGER NOT NULL DEFAULT 1,
	feed_url               TEXT NOT NULL DEFAULT '',
	ontology_id            TEXT NOT NULL DEFAULT '',
	domains_json           TEXT NOT NULL DEFAULT '[]',
	target_shard           TEXT NOT NULL DEFAULT '',
	deal_receipt_json      BLOB,
	slashed                INTEGER NOT NULL DEFAULT 0,
	last_event_at          INTEGER NOT NULL DEFAULT 0,
	mode                   TEXT NOT NULL DEFAULT '',
	blogs_stream           TEXT NOT NULL DEFAULT '',
	borg_hall              TEXT NOT NULL DEFAULT '',
	borg_group             TEXT NOT NULL DEFAULT '',
	borg_org_pub           TEXT NOT NULL DEFAULT '',
	last_blogs_seq         INTEGER NOT NULL DEFAULT 0,
	last_verified_interval INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_shard_subs_active ON shard_subscriptions(shard, active, expires_at);
CREATE INDEX IF NOT EXISTS idx_shard_subs_buyer ON shard_subscriptions(buyer_pub, active);
CREATE INDEX IF NOT EXISTS idx_shard_subs_role_active ON shard_subscriptions(role, active, expires_at);
`
	if _, err := tx.ExecContext(context.Background(), ddl); err != nil {
		return fmt.Errorf("store: migrate shard_subscriptions: %w", err)
	}
	subCols := []struct{ col, def string }{
		{"mode", "TEXT NOT NULL DEFAULT ''"},
		{"blogs_stream", "TEXT NOT NULL DEFAULT ''"},
		{"borg_hall", "TEXT NOT NULL DEFAULT ''"},
		{"borg_group", "TEXT NOT NULL DEFAULT ''"},
		{"borg_org_pub", "TEXT NOT NULL DEFAULT ''"},
		{"last_blogs_seq", "INTEGER NOT NULL DEFAULT 0"},
		{"last_verified_interval", "INTEGER NOT NULL DEFAULT 0"},
	}
	for _, c := range subCols {
		if err := ensureColumnTx(tx, "shard_subscriptions", c.col, c.def); err != nil {
			return fmt.Errorf("store: shard_subscriptions add %s: %w", c.col, err)
		}
	}
	sellCols := []struct{ col, def string }{
		{"price_per_unit", "INTEGER NOT NULL DEFAULT 0"},
		{"query_price_sats", "INTEGER NOT NULL DEFAULT 0"},
		{"subscription_price_sats", "INTEGER NOT NULL DEFAULT 0"},
		{"subscription_duration_sec", "INTEGER NOT NULL DEFAULT 0"},
		{"freshness_class", "TEXT NOT NULL DEFAULT ''"},
		{"usage_rights", "TEXT NOT NULL DEFAULT 'inference_only'"},
		{"min_advertised_grade", "TEXT NOT NULL DEFAULT ''"},
		{"preview_sample", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, c := range sellCols {
		if err := ensureColumnTx(tx, "sell_listings", c.col, c.def); err != nil {
			return fmt.Errorf("store: sell_listings add %s: %w", c.col, err)
		}
	}
	return nil
}

const shardSubSelectCols = `sub_id, role, shard, buyer_pub, seller_pub, pricing_mode, price_sats, payment_txid, usage_rights, started_at, expires_at, last_seq, active, feed_url, ontology_id, domains_json, target_shard, deal_receipt_json, slashed, last_event_at, mode, blogs_stream, borg_hall, borg_group, borg_org_pub, last_blogs_seq, last_verified_interval`

func scanShardSubscriptionFull(s scanner) (ShardSubscription, error) {
	var sub ShardSubscription
	var active, slashed int
	var domainsJSON string
	err := s.Scan(
		&sub.SubID, &sub.Role, &sub.Shard, &sub.BuyerPub, &sub.SellerPub, &sub.PricingMode,
		&sub.PriceSats, &sub.PaymentTxID, &sub.UsageRights, &sub.StartedAt,
		&sub.ExpiresAt, &sub.LastSeq, &active, &sub.FeedURL, &sub.OntologyID,
		&domainsJSON, &sub.TargetShard, &sub.DealReceiptJSON, &slashed, &sub.LastEventAt,
		&sub.Mode, &sub.BlogsStream, &sub.BorgHall, &sub.BorgGroup, &sub.BorgOrgPub,
		&sub.LastBlogsSeq, &sub.LastVerifiedInterval,
	)
	sub.Active = active != 0
	sub.Slashed = slashed != 0
	if domainsJSON != "" {
		_ = json.Unmarshal([]byte(domainsJSON), &sub.Domains)
	}
	return sub, err
}

// CreateShardSubscription persists a new paid Shard Feed subscription (fail closed on duplicate payment_txid).
func (d *DB) CreateShardSubscription(sub ShardSubscription) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.TrimSpace(sub.SubID) == "" || strings.TrimSpace(sub.Shard) == "" || strings.TrimSpace(sub.BuyerPub) == "" {
		return errors.New("store: subscription requires subId, shard, and buyerPub")
	}
	if strings.TrimSpace(sub.PaymentTxID) == "" {
		return errors.New("store: subscription requires paymentTxid")
	}
	if sub.StartedAt == 0 {
		sub.StartedAt = time.Now().Unix()
	}
	if sub.PricingMode == "" {
		sub.PricingMode = "subscription"
	}
	if sub.UsageRights == "" {
		sub.UsageRights = "inference_only"
	}
	_, err := d.sql.ExecContext(context.Background(), `
		INSERT INTO shard_subscriptions (
			sub_id, shard, buyer_pub, seller_pub, pricing_mode, price_sats, payment_txid, usage_rights, started_at, expires_at, last_seq, active
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sub.SubID, sub.Shard, strings.ToLower(strings.TrimSpace(sub.BuyerPub)),
		strings.ToLower(strings.TrimSpace(sub.SellerPub)), sub.PricingMode, sub.PriceSats,
		strings.ToLower(strings.TrimSpace(sub.PaymentTxID)), strings.ToLower(strings.TrimSpace(sub.UsageRights)),
		sub.StartedAt, sub.ExpiresAt, sub.LastSeq, boolToInt(sub.Active),
	)
	return err
}

// GetShardSubscription fetches one subscription by subId.
func (d *DB) GetShardSubscription(subID string) (*ShardSubscription, error) {
	rdb, release := d.rdb()
	defer release()
	sub, err := scanShardSubscriptionFull(rdb.QueryRowContext(context.Background(), `
		SELECT `+shardSubSelectCols+`
		FROM shard_subscriptions WHERE sub_id = ?`, subID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &sub, nil
}

// GetShardSubscriptionByPaymentTx fetches a subscription by its unique BRC-29 payment txid.
func (d *DB) GetShardSubscriptionByPaymentTx(txid string) (*ShardSubscription, error) {
	rdb, release := d.rdb()
	defer release()
	sub, err := scanShardSubscriptionFull(rdb.QueryRowContext(context.Background(), `
		SELECT `+shardSubSelectCols+`
		FROM shard_subscriptions WHERE payment_txid = ?`, strings.ToLower(strings.TrimSpace(txid))))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &sub, nil
}

// ListActiveSubscriptions returns active, non-expired subscriptions (optionally filtered by shard).
func (d *DB) ListActiveSubscriptions(shard string, nowUnix int64) ([]ShardSubscription, error) {
	rdb, release := d.rdb()
	defer release()
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(shard) != "" {
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT `+shardSubSelectCols+`
			FROM shard_subscriptions WHERE shard = ? AND active = 1 AND (expires_at = 0 OR expires_at > ?) ORDER BY started_at DESC`, shard, nowUnix)
	} else {
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT `+shardSubSelectCols+`
			FROM shard_subscriptions WHERE active = 1 AND (expires_at = 0 OR expires_at > ?) ORDER BY started_at DESC`, nowUnix)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShardSubscription
	for rows.Next() {
		sub, err := scanShardSubscriptionFull(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// UpdateSubscriptionLastSeq advances the delivered sequence cursor for a subscription.
func (d *DB) UpdateSubscriptionLastSeq(subID string, lastSeq int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(context.Background(), `UPDATE shard_subscriptions SET last_seq = MAX(last_seq, ?) WHERE sub_id = ?`, lastSeq, subID)
	return err
}

// RevokeShardSubscription marks a subscription inactive.
func (d *DB) RevokeShardSubscription(subID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(context.Background(), `UPDATE shard_subscriptions SET active = 0 WHERE sub_id = ?`, subID)
	return err
}

// UpsertBuyerSubscription persists (or refreshes) a paid buyer-side subscription.
func (d *DB) UpsertBuyerSubscription(sub ShardSubscription) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.TrimSpace(sub.SubID) == "" || strings.TrimSpace(sub.Shard) == "" || strings.TrimSpace(sub.FeedURL) == "" {
		return errors.New("store: buyer subscription requires subId, shard, and feedUrl")
	}
	if strings.TrimSpace(sub.PaymentTxID) == "" {
		return errors.New("store: buyer subscription requires paymentTxid")
	}
	if sub.StartedAt == 0 {
		sub.StartedAt = time.Now().Unix()
	}
	if sub.PricingMode == "" {
		sub.PricingMode = "subscription"
	}
	if sub.UsageRights == "" {
		sub.UsageRights = "inference_only"
	}
	if strings.TrimSpace(sub.TargetShard) == "" {
		sub.TargetShard = "sub-" + sub.Shard
	}
	domRaw, _ := json.Marshal(sub.Domains)
	if len(domRaw) == 0 || string(domRaw) == "null" {
		domRaw = []byte("[]")
	}
	_, err := d.sql.ExecContext(context.Background(), `
		INSERT INTO shard_subscriptions (
			sub_id, role, shard, buyer_pub, seller_pub, pricing_mode, price_sats, payment_txid,
			usage_rights, started_at, expires_at, last_seq, active, feed_url, ontology_id,
			domains_json, target_shard, deal_receipt_json, slashed, last_event_at
		) VALUES (?, 'buyer', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(sub_id) DO UPDATE SET
			role = 'buyer',
			feed_url = excluded.feed_url,
			ontology_id = excluded.ontology_id,
			domains_json = excluded.domains_json,
			target_shard = excluded.target_shard,
			deal_receipt_json = COALESCE(excluded.deal_receipt_json, shard_subscriptions.deal_receipt_json),
			expires_at = MAX(shard_subscriptions.expires_at, excluded.expires_at),
			last_seq = MAX(shard_subscriptions.last_seq, excluded.last_seq),
			active = excluded.active`,
		sub.SubID, sub.Shard, strings.ToLower(strings.TrimSpace(sub.BuyerPub)),
		strings.ToLower(strings.TrimSpace(sub.SellerPub)), sub.PricingMode, sub.PriceSats,
		strings.ToLower(strings.TrimSpace(sub.PaymentTxID)), strings.ToLower(strings.TrimSpace(sub.UsageRights)),
		sub.StartedAt, sub.ExpiresAt, sub.LastSeq, boolToInt(sub.Active),
		strings.TrimSpace(sub.FeedURL), strings.TrimSpace(sub.OntologyID), string(domRaw),
		strings.TrimSpace(sub.TargetShard), sub.DealReceiptJSON, boolToInt(sub.Slashed), sub.LastEventAt,
	)
	return err
}

// ListActiveBuyerSubscriptions returns all active, unexpired, non-slashed buyer subscriptions.
func (d *DB) ListActiveBuyerSubscriptions(nowUnix int64) ([]ShardSubscription, error) {
	rdb, release := d.rdb()
	defer release()
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT `+shardSubSelectCols+`
		FROM shard_subscriptions
		WHERE role = 'buyer' AND active = 1 AND slashed = 0 AND (expires_at = 0 OR expires_at > ?)
		ORDER BY started_at ASC`, nowUnix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShardSubscription
	for rows.Next() {
		sub, err := scanShardSubscriptionFull(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// UpdateSubscriptionCursor advances last_seq monotonically and stamps last_event_at atomically.
func (d *DB) UpdateSubscriptionCursor(subID string, lastSeq, lastEventAt int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if lastEventAt <= 0 {
		lastEventAt = time.Now().Unix()
	}
	_, err := d.sql.ExecContext(context.Background(), `
		UPDATE shard_subscriptions
		SET last_seq = MAX(last_seq, ?), last_event_at = MAX(last_event_at, ?)
		WHERE sub_id = ?`, lastSeq, lastEventAt, subID)
	return err
}

// MarkSubscriptionSlashed marks a buyer subscription inactive after feed drop.
func (d *DB) MarkSubscriptionSlashed(subID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(context.Background(), `UPDATE shard_subscriptions SET slashed = 1, active = 0 WHERE sub_id = ?`, subID)
	return err
}

// DeactivateExpiredSubscriptions marks all expired subscriptions inactive and returns the count updated.
func (d *DB) DeactivateExpiredSubscriptions(nowUnix int64) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	res, err := d.sql.ExecContext(context.Background(), `UPDATE shard_subscriptions SET active = 0 WHERE active = 1 AND expires_at > 0 AND expires_at <= ?`, nowUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListExpiredActiveSubscriptions returns active subscriptions whose finite expires_at has elapsed.
func (d *DB) ListExpiredActiveSubscriptions(nowUnix int64) ([]ShardSubscription, error) {
	rdb, release := d.rdb()
	defer release()
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT `+shardSubSelectCols+`
		FROM shard_subscriptions
		WHERE active = 1 AND expires_at > 0 AND expires_at <= ?
		ORDER BY expires_at ASC`, nowUnix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShardSubscription
	for rows.Next() {
		sub, err := scanShardSubscriptionFull(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// UpsertUnifiedSubscription persists or updates a unified 1-way LightBSV subscription (`self` or `subscription`).
func (d *DB) UpsertUnifiedSubscription(sub ShardSubscription) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.TrimSpace(sub.SubID) == "" || strings.TrimSpace(sub.Shard) == "" {
		return errors.New("store: unified subscription requires subId and shard")
	}
	if strings.TrimSpace(sub.Role) == "" {
		sub.Role = "buyer"
	}
	if strings.TrimSpace(sub.PaymentTxID) == "" {
		sub.PaymentTxID = "sub:" + strings.TrimSpace(sub.SubID)
	}
	if sub.StartedAt == 0 {
		sub.StartedAt = time.Now().Unix()
	}
	if sub.PricingMode == "" {
		sub.PricingMode = "subscription"
	}
	if sub.UsageRights == "" {
		sub.UsageRights = "inference_only"
	}
	if strings.TrimSpace(sub.TargetShard) == "" {
		sub.TargetShard = sub.Shard
	}
	domRaw, _ := json.Marshal(sub.Domains)
	if len(domRaw) == 0 || string(domRaw) == "null" {
		domRaw = []byte("[]")
	}
	_, err := d.sql.ExecContext(context.Background(), `
		INSERT INTO shard_subscriptions (
			sub_id, role, shard, buyer_pub, seller_pub, pricing_mode, price_sats, payment_txid,
			usage_rights, started_at, expires_at, last_seq, active, feed_url, ontology_id,
			domains_json, target_shard, deal_receipt_json, slashed, last_event_at,
			mode, blogs_stream, borg_hall, borg_group, borg_org_pub,
			last_blogs_seq, last_verified_interval
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(sub_id) DO UPDATE SET
			role = excluded.role,
			shard = excluded.shard,
			buyer_pub = excluded.buyer_pub,
			seller_pub = excluded.seller_pub,
			price_sats = excluded.price_sats,
			expires_at = excluded.expires_at,
			active = excluded.active,
			feed_url = excluded.feed_url,
			target_shard = excluded.target_shard,
			mode = excluded.mode,
			blogs_stream = excluded.blogs_stream,
			borg_hall = excluded.borg_hall,
			borg_group = excluded.borg_group,
			borg_org_pub = excluded.borg_org_pub,
			last_blogs_seq = MAX(shard_subscriptions.last_blogs_seq, excluded.last_blogs_seq),
			last_verified_interval = MAX(shard_subscriptions.last_verified_interval, excluded.last_verified_interval)`,
		sub.SubID, sub.Role, sub.Shard, strings.ToLower(strings.TrimSpace(sub.BuyerPub)),
		strings.ToLower(strings.TrimSpace(sub.SellerPub)), sub.PricingMode, sub.PriceSats,
		strings.ToLower(strings.TrimSpace(sub.PaymentTxID)), strings.ToLower(strings.TrimSpace(sub.UsageRights)),
		sub.StartedAt, sub.ExpiresAt, sub.LastSeq, boolToInt(sub.Active),
		strings.TrimSpace(sub.FeedURL), strings.TrimSpace(sub.OntologyID), string(domRaw),
		strings.TrimSpace(sub.TargetShard), sub.DealReceiptJSON, boolToInt(sub.Slashed), sub.LastEventAt,
		strings.TrimSpace(sub.Mode), strings.TrimSpace(sub.BlogsStream), strings.TrimSpace(sub.BorgHall),
		strings.TrimSpace(sub.BorgGroup), strings.ToLower(strings.TrimSpace(sub.BorgOrgPub)),
		sub.LastBlogsSeq, sub.LastVerifiedInterval,
	)
	return err
}

// UpdateSubscriptionSyncState monotonically advances blogs sync sequence & verified interval cursors.
func (d *DB) UpdateSubscriptionSyncState(subID string, lastBlogsSeq, lastVerifiedInterval, lastEventAt int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if lastEventAt <= 0 {
		lastEventAt = time.Now().Unix()
	}
	_, err := d.sql.ExecContext(context.Background(), `
		UPDATE shard_subscriptions
		SET last_blogs_seq = MAX(last_blogs_seq, ?),
		    last_verified_interval = MAX(last_verified_interval, ?),
		    last_event_at = MAX(last_event_at, ?)
		WHERE sub_id = ?`, lastBlogsSeq, lastVerifiedInterval, lastEventAt, subID)
	return err
}

// ListUnifiedLightBSVSubscriptions returns all active, non-slashed, unexpired LightBSV `blogs`-backed subscriptions.
func (d *DB) ListUnifiedLightBSVSubscriptions(nowUnix int64) ([]ShardSubscription, error) {
	rdb, release := d.rdb()
	defer release()
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT `+shardSubSelectCols+`
		FROM shard_subscriptions
		WHERE active = 1 AND slashed = 0 AND blogs_stream != '' AND (expires_at = 0 OR expires_at > ?)
		ORDER BY started_at ASC`, nowUnix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShardSubscription
	for rows.Next() {
		sub, err := scanShardSubscriptionFull(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}
