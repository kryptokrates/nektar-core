package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Payment direction and kind constants for the local settled-payments ledger.
const (
	PaymentDirIn  = "in"
	PaymentDirOut = "out"

	PaymentKindAnswer    = "answer"
	PaymentKindPool      = "pool"
	PaymentKindAnchorFee = "anchor_fee"
)

// PaymentRecord stores one settled satoshi inflow or outflow for the local node.
type PaymentRecord struct {
	ID        int64  `json:"id"`
	Direction string `json:"direction"` // in | out
	Sats      uint64 `json:"sats"`
	Space     string `json:"space,omitempty"`
	OfferID   string `json:"offerId,omitempty"`
	TxID      string `json:"txid,omitempty"`
	Kind      string `json:"kind"` // answer | pool | anchor_fee
	CreatedAt int64  `json:"createdAt"`
}

// SpaceEarnings aggregates settled incoming satoshis for one Space or Law Book shard.
type SpaceEarnings struct {
	Space   string `json:"space"`
	Answers int    `json:"answers"`
	Sats    uint64 `json:"sats"`
}

// PaymentSummary aggregates all real settled payments from the `payments` table.
type PaymentSummary struct {
	TotalIn          uint64          `json:"totalIn"`
	TotalOut         uint64          `json:"totalOut"`
	TodayIn          uint64          `json:"todayIn"`
	TodayOut         uint64          `json:"todayOut"`
	RecentDailySpend uint64          `json:"recentDailySpend"`
	CountIn          int             `json:"countIn"`
	CountOut         int             `json:"countOut"`
	BySpace          []SpaceEarnings `json:"bySpace,omitempty"`
}

func migratePaymentsV23Tx(tx *sql.Tx) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS payments (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	direction  TEXT NOT NULL CHECK(direction IN ('in', 'out')),
	sats       INTEGER NOT NULL,
	space      TEXT NOT NULL DEFAULT '',
	offer_id   TEXT NOT NULL DEFAULT '',
	txid       TEXT NOT NULL DEFAULT '',
	kind       TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_payments_dedup ON payments(txid, direction, kind, space) WHERE txid <> '';
CREATE INDEX IF NOT EXISTS idx_payments_created ON payments(created_at DESC, id DESC);
`
	_, err := tx.ExecContext(context.Background(), ddl)
	return err
}

// RecordPayment appends one settled payment record idempotently (deduplicated by txid+direction+kind+space).
func (d *DB) RecordPayment(rec PaymentRecord) error {
	if d == nil || d.sql == nil {
		return nil
	}
	dir := strings.ToLower(strings.TrimSpace(rec.Direction))
	if dir != PaymentDirIn && dir != PaymentDirOut {
		return errors.New("store: payment direction must be in or out")
	}
	if rec.Sats == 0 {
		return nil
	}
	kind := strings.ToLower(strings.TrimSpace(rec.Kind))
	if kind == "" {
		return errors.New("store: payment kind is required")
	}
	ts := rec.CreatedAt
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(
		context.Background(),
		`INSERT OR IGNORE INTO payments (direction, sats, space, offer_id, txid, kind, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		dir,
		int64(rec.Sats), //nolint:gosec // satoshi totals fit comfortably in int64
		strings.TrimSpace(rec.Space),
		strings.TrimSpace(rec.OfferID),
		strings.ToLower(strings.TrimSpace(rec.TxID)),
		kind,
		ts,
	)
	return err
}

// ListPayments returns the most recent settled payments, newest first.
func (d *DB) ListPayments(limit int) ([]PaymentRecord, error) {
	if d == nil || d.sql == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(
		context.Background(),
		`SELECT id, direction, sats, space, offer_id, txid, kind, created_at FROM payments ORDER BY created_at DESC, id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]PaymentRecord, 0)
	for rows.Next() {
		var r PaymentRecord
		var sats int64
		if err := rows.Scan(&r.ID, &r.Direction, &sats, &r.Space, &r.OfferID, &r.TxID, &r.Kind, &r.CreatedAt); err != nil {
			return nil, err
		}
		if sats > 0 {
			r.Sats = uint64(sats)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SummarizePayments computes lifetime, today (UTC), and 7-day average daily spend totals plus per-Space earnings.
func (d *DB) SummarizePayments(nowUnix int64) (PaymentSummary, error) {
	var sum PaymentSummary
	if d == nil || d.sql == nil {
		return sum, nil
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	now := time.Unix(nowUnix, 0).UTC()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Unix()
	weekStart := nowUnix - 7*86400

	rdb, release := d.rdb()
	defer release()
	var totalIn, totalOut, todayIn, todayOut, weekOut int64
	if err := rdb.QueryRowContext(
		context.Background(),
		`SELECT
			COALESCE(SUM(CASE WHEN direction='in' THEN sats ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN direction='out' THEN sats ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN direction='in' AND created_at >= ? THEN sats ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN direction='out' AND created_at >= ? THEN sats ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN direction='out' AND created_at >= ? THEN sats ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN direction='in' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN direction='out' THEN 1 ELSE 0 END), 0)
		FROM payments`,
		dayStart, dayStart, weekStart,
	).Scan(&totalIn, &totalOut, &todayIn, &todayOut, &weekOut, &sum.CountIn, &sum.CountOut); err != nil {
		return sum, err
	}
	sum.TotalIn = uint64(max(totalIn, 0))
	sum.TotalOut = uint64(max(totalOut, 0))
	sum.TodayIn = uint64(max(todayIn, 0))
	sum.TodayOut = uint64(max(todayOut, 0))
	if weekOut > 0 {
		sum.RecentDailySpend = uint64((weekOut + 6) / 7)
	}

	rows, err := rdb.QueryContext(
		context.Background(),
		`SELECT space, COUNT(*), COALESCE(SUM(sats), 0)
		   FROM payments
		  WHERE direction = 'in'
		  GROUP BY space
		  ORDER BY SUM(sats) DESC, space ASC`,
	)
	if err != nil {
		return sum, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var se SpaceEarnings
		var sats int64
		if err := rows.Scan(&se.Space, &se.Answers, &sats); err != nil {
			return sum, err
		}
		se.Sats = uint64(max(sats, 0))
		sum.BySpace = append(sum.BySpace, se)
	}
	return sum, rows.Err()
}
