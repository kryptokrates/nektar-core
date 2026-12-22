package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrStaleDealRevision is returned when a fenced deal write loses a race against a higher-revision
// or terminal ('settled') persisted deal row (DDIA Ch. 9 fencing token).
var ErrStaleDealRevision = errors.New("store: stale deal revision or terminal status regression")

const upsertDealFencedSQL = `
	INSERT INTO deals
	(deal_id, role, status, shard, chosen_offer_id, want_json, chosen_offer_json, match_audit_json, deal_receipt_json, payment_txid, payment_beef,
	 payment_output_index, payment_deriv_prefix, payment_deriv_suffix, payment_sender_key,
	 claim_key_hex, chirp_url, delivered_text, counterparty_pub, price_sats, is_hub_seller, first_offer_ms, confirm_height, error, revision, created_at, updated_at)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(deal_id) DO UPDATE SET
		role = excluded.role,
		status = excluded.status,
		shard = excluded.shard,
		chosen_offer_id = excluded.chosen_offer_id,
		want_json = excluded.want_json,
		chosen_offer_json = excluded.chosen_offer_json,
		match_audit_json = excluded.match_audit_json,
		deal_receipt_json = excluded.deal_receipt_json,
		payment_txid = excluded.payment_txid,
		payment_beef = excluded.payment_beef,
		payment_output_index = excluded.payment_output_index,
		payment_deriv_prefix = excluded.payment_deriv_prefix,
		payment_deriv_suffix = excluded.payment_deriv_suffix,
		payment_sender_key = excluded.payment_sender_key,
		claim_key_hex = excluded.claim_key_hex,
		chirp_url = excluded.chirp_url,
		delivered_text = excluded.delivered_text,
		counterparty_pub = excluded.counterparty_pub,
		price_sats = excluded.price_sats,
		is_hub_seller = excluded.is_hub_seller,
		first_offer_ms = excluded.first_offer_ms,
		confirm_height = excluded.confirm_height,
		error = excluded.error,
		revision = MAX(deals.revision, excluded.revision) + 1,
		updated_at = excluded.updated_at
	WHERE (? = 0 OR excluded.revision >= deals.revision)
	  AND NOT (deals.status = 'settled' AND excluded.status NOT IN ('settled', 'reorged', 'payment_pending'))`

// SaveDeal persists a DealRecord with monotonic revision fencing and terminal 'settled' protection.
func (d *DB) SaveDeal(rec DealRecord) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now().Unix()
	if rec.CreatedAt == 0 {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	fenced := 0
	if rec.Revision > 0 {
		fenced = 1
	} else {
		rec.Revision = 1
	}
	if rec.ChosenOfferID == "" && len(rec.ChosenOfferJSON) > 0 {
		rec.ChosenOfferID = extractOfferIDJSON(rec.ChosenOfferJSON)
	}
	res, err := d.sql.ExecContext(context.Background(), upsertDealFencedSQL,
		rec.DealID, rec.Role, rec.Status, rec.Shard, rec.ChosenOfferID, rec.WantJSON, rec.ChosenOfferJSON, rec.MatchAuditJSON, rec.DealReceiptJSON, rec.PaymentTxID, rec.PaymentBEEF,
		rec.PaymentOutputIndex, rec.PaymentDerivPrefix, rec.PaymentDerivSuffix, rec.PaymentSenderKey,
		rec.ClaimKeyHex, rec.ChirpURL, rec.DeliveredText, rec.CounterpartyPub, rec.PriceSats,
		boolToInt(rec.IsHubSeller), rec.FirstOfferMs, rec.ConfirmHeight, rec.Error, rec.Revision, rec.CreatedAt, rec.UpdatedAt, fenced)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrStaleDealRevision
	}
	return nil
}

// UpdateDealCAS performs an optimistic compare-and-swap update on a DealRecord,
// incrementing revision only if the persisted revision matches rec.Revision.
func (d *DB) UpdateDealCAS(rec DealRecord) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now().Unix()
	if rec.ChosenOfferID == "" && len(rec.ChosenOfferJSON) > 0 {
		rec.ChosenOfferID = extractOfferIDJSON(rec.ChosenOfferJSON)
	}
	res, err := d.sql.ExecContext(context.Background(), `
		UPDATE deals SET
			role = ?, status = ?, shard = ?, chosen_offer_id = ?, want_json = ?, chosen_offer_json = ?, match_audit_json = ?, deal_receipt_json = ?,
			payment_txid = ?, payment_beef = ?,
			payment_output_index = ?, payment_deriv_prefix = ?, payment_deriv_suffix = ?, payment_sender_key = ?,
			claim_key_hex = ?, chirp_url = ?,
			delivered_text = ?, counterparty_pub = ?, price_sats = ?, is_hub_seller = ?,
			first_offer_ms = ?, confirm_height = ?, error = ?, revision = revision + 1, updated_at = ?
		WHERE deal_id = ? AND revision = ?`,
		rec.Role, rec.Status, rec.Shard, rec.ChosenOfferID, rec.WantJSON, rec.ChosenOfferJSON, rec.MatchAuditJSON, rec.DealReceiptJSON,
		rec.PaymentTxID, rec.PaymentBEEF,
		rec.PaymentOutputIndex, rec.PaymentDerivPrefix, rec.PaymentDerivSuffix, rec.PaymentSenderKey,
		rec.ClaimKeyHex, rec.ChirpURL,
		rec.DeliveredText, rec.CounterpartyPub, rec.PriceSats, boolToInt(rec.IsHubSeller),
		rec.FirstOfferMs, rec.ConfirmHeight, rec.Error, now, rec.DealID, rec.Revision)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// GetDeal fetches one deal by dealId.
func (d *DB) GetDeal(dealID string) (DealRecord, error) {
	rdb, release := d.rdb()
	defer release()
	row := rdb.QueryRowContext(context.Background(), `
		SELECT deal_id, role, status, shard, COALESCE(chosen_offer_id, ''), want_json, chosen_offer_json, match_audit_json, deal_receipt_json, payment_txid, payment_beef,
		       COALESCE(payment_output_index, 0), COALESCE(payment_deriv_prefix, ''), COALESCE(payment_deriv_suffix, ''), COALESCE(payment_sender_key, ''),
		       claim_key_hex, chirp_url, delivered_text, counterparty_pub, price_sats, is_hub_seller, first_offer_ms, COALESCE(confirm_height, 0), error, revision, created_at, updated_at
		FROM deals WHERE deal_id = ?`, dealID)
	var r DealRecord
	var hub int
	err := row.Scan(&r.DealID, &r.Role, &r.Status, &r.Shard, &r.ChosenOfferID, &r.WantJSON, &r.ChosenOfferJSON, &r.MatchAuditJSON, &r.DealReceiptJSON, &r.PaymentTxID, &r.PaymentBEEF,
		&r.PaymentOutputIndex, &r.PaymentDerivPrefix, &r.PaymentDerivSuffix, &r.PaymentSenderKey,
		&r.ClaimKeyHex, &r.ChirpURL, &r.DeliveredText, &r.CounterpartyPub, &r.PriceSats, &hub, &r.FirstOfferMs, &r.ConfirmHeight,
		&r.Error, &r.Revision, &r.CreatedAt, &r.UpdatedAt)
	r.IsHubSeller = hub != 0
	return r, err
}

// ListDeals returns persisted deals newest first.
func (d *DB) ListDeals(limit int) ([]DealRecord, error) {
	rdb, release := d.rdb()
	defer release()
	if limit <= 0 {
		limit = 100
	}
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT deal_id, role, status, shard, COALESCE(chosen_offer_id, ''), want_json, chosen_offer_json, match_audit_json, deal_receipt_json, payment_txid, payment_beef,
		       COALESCE(payment_output_index, 0), COALESCE(payment_deriv_prefix, ''), COALESCE(payment_deriv_suffix, ''), COALESCE(payment_sender_key, ''),
		       claim_key_hex, chirp_url, delivered_text, counterparty_pub, price_sats, is_hub_seller, first_offer_ms, COALESCE(confirm_height, 0), error, revision, created_at, updated_at
		FROM deals ORDER BY updated_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DealRecord
	for rows.Next() {
		var r DealRecord
		var hub int
		if err := rows.Scan(&r.DealID, &r.Role, &r.Status, &r.Shard, &r.ChosenOfferID, &r.WantJSON, &r.ChosenOfferJSON, &r.MatchAuditJSON, &r.DealReceiptJSON, &r.PaymentTxID, &r.PaymentBEEF,
			&r.PaymentOutputIndex, &r.PaymentDerivPrefix, &r.PaymentDerivSuffix, &r.PaymentSenderKey,
			&r.ClaimKeyHex, &r.ChirpURL, &r.DeliveredText, &r.CounterpartyPub, &r.PriceSats, &hub, &r.FirstOfferMs, &r.ConfirmHeight,
			&r.Error, &r.Revision, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.IsHubSeller = hub != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountDeals returns total persisted deals in O(1) without loading payment_beef BLOBs.
func (d *DB) CountDeals() (int64, error) {
	rdb, release := d.rdb()
	defer release()
	var n int64
	err := rdb.QueryRowContext(context.Background(), `SELECT COUNT(1) FROM deals`).Scan(&n)
	return n, err
}

// SaveApproval saves or updates a pending operator approval escalation.
func (d *DB) SaveApproval(a ApprovalRecord) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if a.CreatedAt == 0 {
		a.CreatedAt = time.Now().Unix()
	}
	_, err := d.sql.ExecContext(context.Background(), `
		INSERT OR REPLACE INTO approvals (id, deal_id, reason, max_extra_sats, status, awakeable_id, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.DealID, a.Reason, a.MaxExtraSats, a.Status, a.AwakeableID, a.ExpiresAt, a.CreatedAt)
	return err
}

// GetApproval fetches one approval by ID.
func (d *DB) GetApproval(id string) (ApprovalRecord, error) {
	rdb, release := d.rdb()
	defer release()
	var a ApprovalRecord
	err := rdb.QueryRowContext(context.Background(), `SELECT id, deal_id, reason, max_extra_sats, status, COALESCE(awakeable_id,''), expires_at, created_at FROM approvals WHERE id = ?`, id).
		Scan(&a.ID, &a.DealID, &a.Reason, &a.MaxExtraSats, &a.Status, &a.AwakeableID, &a.ExpiresAt, &a.CreatedAt)
	return a, err
}

// ListPendingApprovals returns all unexpired pending operator approvals.
func (d *DB) ListPendingApprovals() ([]ApprovalRecord, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT id, deal_id, reason, max_extra_sats, status, COALESCE(awakeable_id,''), expires_at, created_at
		FROM approvals WHERE status = 'pending' AND expires_at > ? ORDER BY created_at ASC`, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ApprovalRecord
	for rows.Next() {
		var a ApprovalRecord
		if err := rows.Scan(&a.ID, &a.DealID, &a.Reason, &a.MaxExtraSats, &a.Status, &a.AwakeableID, &a.ExpiresAt, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) transitionApprovalStatus(id, targetStatus, updateSQL string) (ApprovalRecord, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now().Unix()
	res, err := d.sql.ExecContext(context.Background(), updateSQL, targetStatus, id, now)
	if err != nil {
		return ApprovalRecord{}, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return ApprovalRecord{}, ErrApprovalNotPending
	}
	var a ApprovalRecord
	err = d.sql.QueryRowContext(context.Background(), `SELECT id, deal_id, reason, max_extra_sats, status, COALESCE(awakeable_id,''), expires_at, created_at FROM approvals WHERE id = ?`, id).
		Scan(&a.ID, &a.DealID, &a.Reason, &a.MaxExtraSats, &a.Status, &a.AwakeableID, &a.ExpiresAt, &a.CreatedAt)
	return a, err
}

// DecideApproval atomically transitions a pending unexpired approval to approved or denied (strict CAS).
func (d *DB) DecideApproval(id string, approve bool) (ApprovalRecord, error) {
	status := "denied"
	if approve {
		status = "approved"
	}
	return d.transitionApprovalStatus(id, status, `UPDATE approvals SET status = ? WHERE id = ? AND status = 'pending' AND expires_at > ?`)
}

// ConsumeApprovalOverride atomically consumes a single-use approved override ID so it cannot be replayed.
func (d *DB) ConsumeApprovalOverride(id string) error {
	return d.ConsumeApprovalOverrideBounded(id, "", 0, 0)
}

// ConsumeApprovalOverrideBounded atomically consumes a single-use approved override ID ONLY when
// its persisted deal_id matches dealID (if non-empty) and spendSats <= baseCapSats + max_extra_sats.
func (d *DB) ConsumeApprovalOverrideBounded(id, dealID string, spendSats, baseCapSats uint64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().Unix()
	var recDealID, status string
	var maxExtra uint64
	var expiresAt int64
	if err := tx.QueryRowContext(context.Background(), `SELECT deal_id, max_extra_sats, status, expires_at FROM approvals WHERE id = ?`, id).
		Scan(&recDealID, &maxExtra, &status, &expiresAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrApprovalNotPending
		}
		return err
	}
	if status != "approved" || expiresAt <= now {
		return ErrApprovalNotPending
	}
	if recDealID != "" && dealID != "" && recDealID != dealID {
		return ErrApprovalNotPending
	}
	if recDealID != "" && dealID == "" && spendSats > 0 {
		return ErrApprovalNotPending
	}
	if spendSats > 0 && maxExtra > 0 {
		if spendSats > baseCapSats && spendSats-baseCapSats > maxExtra {
			return ErrSpendCapExceeded
		}
	}
	res, err := tx.ExecContext(context.Background(), `UPDATE approvals SET status = 'consumed' WHERE id = ? AND status = 'approved' AND expires_at > ?`, id, now)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrApprovalNotPending
	}
	return tx.Commit()
}

// MarkApprovalResolvedAwakeable atomically transitions a pending/approved awakeable approval directly
// to 'consumed' (if approved) or 'denied' (if denied) so it can never be replayed via ApprovedOverrideID.
func (d *DB) MarkApprovalResolvedAwakeable(id string, approve bool) (ApprovalRecord, error) {
	status := "denied"
	if approve {
		status = "consumed"
	}
	return d.transitionApprovalStatus(id, status, `UPDATE approvals SET status = ? WHERE id = ? AND status IN ('pending','approved') AND expires_at > ?`)
}
