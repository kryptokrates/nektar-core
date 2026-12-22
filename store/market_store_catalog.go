package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// ListReceipts returns committed receipts newest first.
func (d *DB) ListReceipts(limit int) ([]ReceiptRecord, error) {
	rdb, release := d.rdb()
	defer release()
	if limit <= 0 {
		limit = 100
	}
	rows, err := rdb.QueryContext(context.Background(), `SELECT receipt_hash, shard_seq, body_json, anchor_txid, created_at FROM receipts ORDER BY created_at DESC, shard_seq DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReceiptRecord
	for rows.Next() {
		var r ReceiptRecord
		if err := rows.Scan(&r.ReceiptHash, &r.ShardSeq, &r.BodyJSON, &r.AnchorTxID, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountReceipts returns total persisted receipts in O(1) without loading body_json BLOBs.
func (d *DB) CountReceipts() (int64, error) {
	rdb, release := d.rdb()
	defer release()
	var n int64
	err := rdb.QueryRowContext(context.Background(), `SELECT COUNT(1) FROM receipts`).Scan(&n)
	return n, err
}

// ListReceiptsForShard returns committed receipts that cite the given shard/memory, newest first.
func (d *DB) ListReceiptsForShard(shard string, limit int) ([]ReceiptRecord, error) {
	rdb, release := d.rdb()
	defer release()
	if limit <= 0 {
		limit = 50
	}
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT DISTINCT r.receipt_hash, r.shard_seq, r.body_json, r.anchor_txid, r.created_at
		FROM receipts r
		JOIN citations c ON c.receipt_hash = r.receipt_hash
		WHERE c.shard = ?
		ORDER BY r.created_at DESC, r.shard_seq DESC
		LIMIT ?`, shard, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReceiptRecord
	for rows.Next() {
		var r ReceiptRecord
		if err := rows.Scan(&r.ReceiptHash, &r.ShardSeq, &r.BodyJSON, &r.AnchorTxID, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountReceiptsForShard returns the distinct count of receipts citing the given shard/memory.
func (d *DB) CountReceiptsForShard(shard string) (int, error) {
	rdb, release := d.rdb()
	defer release()
	var n int
	err := rdb.QueryRowContext(context.Background(), `SELECT COUNT(DISTINCT receipt_hash) FROM citations WHERE shard = ?`, shard).Scan(&n)
	return n, err
}

const userCountShardFilterSQL = `shard NOT IN ('__receipts__', '__deals__', '__policies__', '__ontology__', '__identity__', '__access__', '__decisions__', '__revocations__') AND shard NOT LIKE 'code-%' AND shard NOT LIKE 'repo-%' AND forgotten = 0`

// CountFragments returns total fragments and settled-anchored (mined BUMP) fragments across user shards
// (excluding internal `__*__` system/audit shards and local-only `code-*`/`repo-*` AST indexes).
func (d *DB) CountFragments() (total int, anchored int, err error) {
	rdb, release := d.rdb()
	defer release()
	err = rdb.QueryRowContext(context.Background(), `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN EXISTS (
				SELECT 1 FROM anchors a
				WHERE a.shard = fragments.shard AND a.n = fragments.batch_n AND a.settled = 1
			) THEN 1 ELSE 0 END), 0)
		FROM fragments
		WHERE `+userCountShardFilterSQL).
		Scan(&total, &anchored)
	return total, anchored, err
}

// CountUnanchoredDrafts returns the number of unlocked local user drafts (fragments not yet committed
// to any batch anchor transaction), excluding internal `__*__` system shards and local `code-*` AST indexes.
func (d *DB) CountUnanchoredDrafts() (int, error) {
	rdb, release := d.rdb()
	defer release()
	var drafts int
	err := rdb.QueryRowContext(context.Background(), `
		SELECT COUNT(*)
		FROM fragments
		WHERE `+userCountShardFilterSQL+`
		  AND batch_n < 0 AND COALESCE(anchor_txid, '') = ''`).
		Scan(&drafts)
	return drafts, err
}

// UpsertHost saves or updates a market host record.
func (d *DB) UpsertHost(h HostRecord) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if h.State == "" {
		h.State = "unknown"
	}
	if h.Source == "" {
		h.Source = "joined"
	}
	if h.LastSeen == 0 {
		h.LastSeen = time.Now().Unix()
	}
	_, err := d.sql.ExecContext(context.Background(), `
		INSERT INTO hosts (url, state, source, blocked, last_seen) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(url) DO UPDATE SET state=excluded.state, source=excluded.source, blocked=excluded.blocked, last_seen=excluded.last_seen`,
		h.URL, h.State, h.Source, boolToInt(h.Blocked), h.LastSeen)
	return err
}

// UpdateHostHealth updates state and last_seen ONLY if the host is not user-blocked.
func (d *DB) UpdateHostHealth(url, state string, lastSeen int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if lastSeen == 0 {
		lastSeen = time.Now().Unix()
	}
	_, err := d.sql.ExecContext(context.Background(), `UPDATE hosts SET state = ?, last_seen = ? WHERE url = ? AND blocked = 0`, state, lastSeen, url)
	return err
}

// BlockHost marks a host URL as explicitly disconnected/blocked so seed restarts don't re-add it.
func (d *DB) BlockHost(url string) error {
	return d.UpsertHost(HostRecord{URL: url, State: "down", Source: "blocked", Blocked: true, LastSeen: time.Now().Unix()})
}

// ListHosts returns all persisted hosts ordered by URL.
func (d *DB) ListHosts() ([]HostRecord, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT url, state, source, blocked, last_seen FROM hosts ORDER BY url ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostRecord
	for rows.Next() {
		var h HostRecord
		var blk int
		if err := rows.Scan(&h.URL, &h.State, &h.Source, &blk, &h.LastSeen); err != nil {
			return nil, err
		}
		h.Blocked = blk != 0
		out = append(out, h)
	}
	return out, rows.Err()
}

const mutedSellersKVKey = "muted_sellers_v1"

// MutedSellers returns the locally muted seller public keys (always non-nil, lowercase hex).
func (d *DB) MutedSellers() []string {
	out := []string{}
	if d == nil {
		return out
	}
	var saved []string
	if ok, err := d.GetJSON(mutedSellersKVKey, &saved); err == nil && ok {
		seen := make(map[string]bool, len(saved))
		for _, p := range saved {
			norm := strings.ToLower(strings.TrimSpace(p))
			if norm != "" && !seen[norm] {
				seen[norm] = true
				out = append(out, norm)
			}
		}
	}
	return out
}

// MuteSeller adds sellerPub to the local muted-seller list and returns the updated list.
func (d *DB) MuteSeller(sellerPub string) ([]string, error) {
	norm := strings.ToLower(strings.TrimSpace(sellerPub))
	if norm == "" {
		return nil, errors.New("store: seller pub is required")
	}
	cur := d.MutedSellers()
	if slices.Contains(cur, norm) {
		return cur, nil
	}
	cur = append(cur, norm)
	if err := d.SetJSON(mutedSellersKVKey, cur); err != nil {
		return nil, err
	}
	return cur, nil
}

// UnmuteSeller removes sellerPub from the local muted-seller list and returns the updated list.
func (d *DB) UnmuteSeller(sellerPub string) ([]string, error) {
	norm := strings.ToLower(strings.TrimSpace(sellerPub))
	cur := d.MutedSellers()
	next := make([]string, 0, len(cur))
	for _, existing := range cur {
		if existing != norm {
			next = append(next, existing)
		}
	}
	if err := d.SetJSON(mutedSellersKVKey, next); err != nil {
		return nil, err
	}
	return next, nil
}

// SaveOperatorPolicy persists an approved operator policy.
func (d *DB) SaveOperatorPolicy(p OperatorPolicyRecord) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p.ApprovedAt == 0 {
		p.ApprovedAt = time.Now().Unix()
	}
	roles, _ := json.Marshal(p.Roles)
	doms, _ := json.Marshal(p.Domains)
	_, err := d.sql.ExecContext(context.Background(), `
		INSERT OR REPLACE INTO operator_policies
		(policy_id, policy_hash, roles_json, domains_json, max_per_deal, max_per_day, zero_conf_max, ai_policy_json, operator_pub, operator_sig, active, approved_by, approved_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.PolicyID, p.PolicyHash, string(roles), string(doms), p.MaxPerDeal, p.MaxPerDay, p.ZeroConfMax, p.AIPolicyJSON,
		p.OperatorPub, p.OperatorSig, boolToInt(p.Active), p.ApprovedBy, p.ApprovedAt, p.RevokedAt)
	if err == nil {
		d.policyEpoch.Add(1)
	}
	return err
}

// RevokeOperatorPolicy marks a policy revoked.
func (d *DB) RevokeOperatorPolicy(policyID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(context.Background(), `UPDATE operator_policies SET active = 0, revoked_at = ? WHERE policy_id = ?`, time.Now().Unix(), policyID)
	if err == nil {
		d.policyEpoch.Add(1)
	}
	return err
}

// ListOperatorPolicies returns all persisted policies newest first.
func (d *DB) ListOperatorPolicies() ([]OperatorPolicyRecord, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT policy_id, policy_hash, roles_json, domains_json, max_per_deal, max_per_day, zero_conf_max, COALESCE(ai_policy_json, ''), COALESCE(operator_pub, ''), COALESCE(operator_sig, ''), active, approved_by, approved_at, revoked_at
		FROM operator_policies ORDER BY approved_at DESC, rowid DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OperatorPolicyRecord
	for rows.Next() {
		var p OperatorPolicyRecord
		var rolesJSON, domJSON string
		var active int
		if err := rows.Scan(&p.PolicyID, &p.PolicyHash, &rolesJSON, &domJSON, &p.MaxPerDeal, &p.MaxPerDay, &p.ZeroConfMax, &p.AIPolicyJSON, &p.OperatorPub, &p.OperatorSig, &active, &p.ApprovedBy, &p.ApprovedAt, &p.RevokedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(rolesJSON), &p.Roles)
		_ = json.Unmarshal([]byte(domJSON), &p.Domains)
		p.Active = active != 0
		out = append(out, p)
	}
	return out, rows.Err()
}

// SaveBorgGroup persists a Borg group and its epoch symmetric keys.
func (d *DB) SaveBorgGroup(g BorgGroupRecord) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if g.UpdatedAt == 0 {
		g.UpdatedAt = time.Now().Unix()
	}
	_, err := d.sql.ExecContext(context.Background(), `
		INSERT OR REPLACE INTO borg_groups
		(group_id, name, current_epoch, members_json, revoked_json, epochs_json, epoch_members_json, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		g.GroupID, g.Name, g.CurrentEpoch, g.MembersJSON, g.RevokedJSON, g.EpochsJSON, g.EpochMembersJSON, g.UpdatedAt)
	return err
}

// ListBorgGroups returns all persisted Borg groups.
func (d *DB) ListBorgGroups() ([]BorgGroupRecord, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT group_id, name, current_epoch, members_json, revoked_json, epochs_json, epoch_members_json, updated_at
		FROM borg_groups ORDER BY group_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BorgGroupRecord
	for rows.Next() {
		var r BorgGroupRecord
		if err := rows.Scan(&r.GroupID, &r.Name, &r.CurrentEpoch, &r.MembersJSON, &r.RevokedJSON, &r.EpochsJSON, &r.EpochMembersJSON, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
