package wallet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// -----------------------------------------------------------------------------
// Balance, UTXO & Action Telemetry (Zero-GORM Read-Only WAL Pool)
// -----------------------------------------------------------------------------

// Balance computes confirmed, unproven, reserved, and per-basket telemetry in O(unspent) time
// over the dedicated read-only WAL pool (zero writer contention).
func (e *Engine) Balance(ctx context.Context) (BalanceBreakdown, error) {
	var b BalanceBreakdown
	maxDepth := e.svc.maxDepth()
	rows, err := e.readDB.QueryContext(ctx, `
		SELECT
			o.basket,
			o.key_kind,
			CASE WHEN o.reserved_by_tx_id != 0 THEN 1 ELSE 0 END AS is_reserved,
			CASE WHEN o.utxo_status = 'mined' OR owner.status = 'completed' THEN 1 ELSE 0 END AS is_confirmed,
			CASE WHEN o.utxo_status != 'mined' AND (owner.status IS NULL OR owner.status != 'completed') AND o.unproven_depth >= ? THEN 1 ELSE 0 END AS is_depth_capped,
			COUNT(1) AS cnt,
			COALESCE(SUM(o.satoshis), 0) AS total_sats,
			COALESCE(MAX(o.unproven_depth), 0) AS max_depth
		FROM wallet_outputs o
		LEFT JOIN wallet_txs owner ON owner.id = o.tx_row_id
		WHERE o.spendable = 1
		  AND o.spent_by_tx_id = 0
		  AND o.satoshis > 0
		  AND (o.tx_row_id = 0 OR owner.status NOT IN (`+sqlNonSpendableParentStatuses+`))
		GROUP BY o.basket, o.key_kind, is_reserved, is_confirmed, is_depth_capped`, maxDepth)
	if err != nil {
		return b, err
	}
	defer rows.Close()

	for rows.Next() {
		var basket, keyKind string
		var isReserved, isConfirmed, isDepthCapped, cnt, maxD int
		var sumSats int64
		if err := rows.Scan(&basket, &keyKind, &isReserved, &isConfirmed, &isDepthCapped, &cnt, &sumSats, &maxD); err != nil {
			return b, err
		}
		if sumSats <= 0 || cnt <= 0 {
			continue
		}
		if !IsSpendingBasket(basket) {
			if isReserved == 0 {
				b.CustomCount += cnt
				b.CustomSats += uint64(sumSats)
			}
			continue
		}
		sats := uint64(sumSats)
		b.UTXOCount += cnt
		b.TotalSats += sats
		if isReserved != 0 {
			b.ReservedSats += sats
			continue
		}
		if isDepthCapped == 0 {
			b.SpendableSats += sats
			b.SpendableCount += cnt
			if keyKind == KeyKindBRC29 {
				b.InternalizedCount += cnt
				b.InternalizedSats += sats
			}
		} else {
			b.DepthCappedSats += sats
			b.DepthCappedCount += cnt
		}
		if isConfirmed != 0 {
			b.ConfirmedSats += sats
		} else {
			b.UnprovenSats += sats
			if maxD > b.MaxUnprovenDepth {
				b.MaxUnprovenDepth = maxD
			}
		}
		switch basket {
		case BasketFuel:
			b.FuelCount += cnt
			b.FuelSats += sats
			if isConfirmed != 0 {
				b.ProvenFuelCount += cnt
				b.ProvenFuelSats += sats
			} else {
				b.UnprovenFuelCount += cnt
			}
		case BasketReserve:
			b.ReserveCount += cnt
			b.ReserveSats += sats
		case BasketDefault:
			b.DefaultCount += cnt
			b.DefaultSats += sats
		case BasketFunding, BasketFundingLegacy:
			b.FundingCount += cnt
			b.FundingSats += sats
		}
	}
	if err := rows.Err(); err != nil {
		return b, err
	}

	var intLifeSats, impLifeSats int64
	_ = e.readDB.QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN status IN (`+sqlPendingTxStatuses+`) THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN is_outgoing = 0 AND reference LIKE 'int-%' AND status NOT IN ('failed','aborted') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN is_outgoing = 0 AND reference LIKE 'int-%' AND status NOT IN ('failed','aborted') AND satoshis > 0 THEN satoshis ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN is_outgoing = 0 AND reference LIKE 'imp-%' AND status NOT IN ('failed','aborted') AND satoshis > 0 THEN satoshis ELSE 0 END), 0)
		FROM wallet_txs`,
	).Scan(&b.PendingTxCount, &b.InternalizedActionCount, &intLifeSats, &impLifeSats)
	if intLifeSats > 0 {
		b.InternalizedLifetimeSats = uint64(intLifeSats)
	}
	if impLifeSats > 0 {
		b.ImportedLifetimeSats = uint64(impLifeSats)
	}

	return b, nil
}

func (e *Engine) countDustUTXOs(ctx context.Context, belowSats uint64) int {
	if e.readDB == nil || belowSats == 0 {
		return 0
	}
	var cnt int
	_ = e.readDB.QueryRowContext(ctx, `
		SELECT COUNT(1)
		FROM wallet_outputs o
		LEFT JOIN wallet_txs owner ON owner.id = o.tx_row_id
		WHERE o.spendable = 1
		  AND o.reserved_by_tx_id = 0
		  AND o.spent_by_tx_id = 0
		  AND o.satoshis > 20
		  AND o.satoshis < ?
		  AND o.basket IN ('default','nektar fund','nektar funding','funding')
		  AND (o.tx_row_id = 0 OR owner.status NOT IN (`+sqlNonSpendableParentStatuses+`))`,
		belowSats,
	).Scan(&cnt)
	return cnt
}

// ListUTXOs returns paginated UTXO records from wallet.sqlite.
func (e *Engine) ListUTXOs(ctx context.Context, basket string, includeSpent bool, limit, offset int) ([]OutputRecord, int, error) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	basket = strings.TrimSpace(basket)
	where := `WHERE o.satoshis > 0`
	var qArgs []any
	if !includeSpent {
		where += ` AND o.spendable = 1 AND o.spent_by_tx_id = 0 AND (o.tx_row_id = 0 OR t.status NOT IN (` + sqlNonSpendableParentStatuses + `))`
	}
	if basket != "" && basket != "all" {
		where += ` AND o.basket = ?`
		qArgs = append(qArgs, basket)
	}

	var total int
	countQ := `SELECT COUNT(1) FROM wallet_outputs o LEFT JOIN wallet_txs t ON t.id = o.tx_row_id ` + where
	if err := e.readDB.QueryRowContext(ctx, countQ, qArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	listQ := `
		SELECT o.id, o.txid, o.vout, o.satoshis, o.locking_script, o.basket, o.spendable,
		       o.reserved_by_tx_id, o.key_kind, o.derivation_prefix, o.derivation_suffix,
		       o.sender_identity_key, o.tags_json, o.custom_instructions, o.output_description,
		       o.created_at, COALESCE(t.status, '')
		FROM wallet_outputs o
		LEFT JOIN wallet_txs t ON t.id = o.tx_row_id ` + where + `
		ORDER BY o.id DESC
		LIMIT ? OFFSET ?`
	listArgs := append(append([]any(nil), qArgs...), limit, offset)

	rows, err := e.readDB.QueryContext(ctx, listQ, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]OutputRecord, 0, min(total, limit))
	for rows.Next() {
		var r OutputRecord
		var sp int
		var resBy int64
		var tagsJSON string
		if err := rows.Scan(
			&r.ID, &r.TxID, &r.Vout, &r.Satoshis, &r.LockingScript, &r.Basket, &sp,
			&resBy, &r.KeyKind, &r.DerivationPrefix, &r.DerivationSuffix,
			&r.SenderIdentityKey, &tagsJSON, &r.CustomInstructions, &r.OutputDescription,
			&r.CreatedAt, &r.ParentStatus,
		); err != nil {
			return nil, 0, err
		}
		r.LockingScriptHex = hex.EncodeToString(r.LockingScript)
		r.Reserved = resBy != 0
		r.Spendable = sp == 1 && !r.Reserved
		_ = json.Unmarshal([]byte(tagsJSON), &r.Tags)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// ListRecentActions returns paginated transaction history from wallet.sqlite.
func (e *Engine) ListRecentActions(ctx context.Context, limit, offset int) ([]TxRecord, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	if err := e.readDB.QueryRowContext(ctx, `SELECT COUNT(1) FROM wallet_txs`).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := e.readDB.QueryContext(ctx, `
		SELECT txid, reference, status, is_outgoing, satoshis, fee_sats, description,
		       labels_json, version, lock_time, block_height, created_at, updated_at
		FROM wallet_txs
		ORDER BY id DESC
		LIMIT ? OFFSET ?`,
		limit, offset,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]TxRecord, 0, min(total, limit))
	for rows.Next() {
		var r TxRecord
		var isOut int
		var fee int64
		var labelsJSON string
		if err := rows.Scan(
			&r.TxID, &r.Reference, &r.Status, &isOut, &r.Satoshis, &fee, &r.Description,
			&labelsJSON, &r.Version, &r.LockTime, &r.BlockHeight, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, 0, err
		}
		r.IsOutgoing = isOut != 0
		if fee > 0 {
			r.FeeSats = uint64(fee)
		}
		_ = json.Unmarshal([]byte(labelsJSON), &r.Labels)
		out = append(out, r)
	}
	return out, total, rows.Err()
}
