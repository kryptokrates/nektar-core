package wallet

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// LedgerEntry is one accounting/tax-ready row combining wallet_txs, wallet_outputs, and
// optional Nektar deal/anchor/box metadata.
type LedgerEntry struct {
	TimestampUTC       string  `json:"timestampUtc"`
	Network            string  `json:"network"`
	TxID               string  `json:"txid"`
	Status             string  `json:"status"`
	BlockHeight        uint32  `json:"blockHeight"`
	Direction          string  `json:"direction"` // in | out | self
	Category           string  `json:"category"`  // capsule_buy | capsule_sell | box_sell | anchor | fuel | transfer
	ItemName           string  `json:"itemName,omitempty"`
	CounterpartyHandle string  `json:"counterpartyHandle,omitempty"`
	CounterpartyPub    string  `json:"counterpartyPub,omitempty"`
	GrossSats          uint64  `json:"grossSats"`
	MinerFeeSats       uint64  `json:"minerFeeSats"`
	NetSats            int64   `json:"netSats"`
	FiatRateUSD        float64 `json:"fiatRateUsd,omitempty"`
	NetFiatUSD         float64 `json:"netFiatUsd,omitempty"`
}

// LedgerTxContext holds optional higher-level Nektar context joined by txid (from nektar.sqlite).
type LedgerTxContext struct {
	Category           string
	ItemName           string
	CounterpartyPub    string
	CounterpartyHandle string
}

// LedgerFilter narrows exported ledger rows by time window, direction, and optional BSV/USD spot rate.
type LedgerFilter struct {
	Network     string
	SinceUnix   int64
	UntilUnix   int64
	Direction   string  // "" | "all" | "in" | "out" | "self"
	FiatRateUSD float64 // optional USD per 1 BSV (1e8 sats)
	Limit       int
}

// ExportLedger queries wallet_txs + wallet_outputs and joins optional Nektar metadata into
// chronologically ordered accounting entries ready for CSV or JSON export.
func (e *Engine) ExportLedger(ctx context.Context, metaByTx map[string]LedgerTxContext, f LedgerFilter) ([]LedgerEntry, error) {
	if e == nil || e.readDB == nil {
		return nil, fmt.Errorf("wallet: engine database not open")
	}
	netName := strings.TrimSpace(f.Network)
	if netName == "" {
		if e.cfg.Mainnet {
			netName = "main"
		} else {
			netName = "testnet"
		}
	}
	dirFilter := strings.ToLower(strings.TrimSpace(f.Direction))
	if dirFilter == "" {
		dirFilter = "all"
	}
	limit := f.Limit
	if limit <= 0 || limit > 100000 {
		limit = 10000
	}

	rows, err := e.readDB.QueryContext(ctx, `
		SELECT t.id, LOWER(t.txid), t.status, t.is_outgoing, t.satoshis, t.external_spend, t.fee_sats,
		       COALESCE(t.description, ''), COALESCE(t.block_height, 0), t.created_at,
		       COALESCE((SELECT o.sender_identity_key FROM wallet_outputs o WHERE o.tx_row_id = t.id AND o.sender_identity_key != '' LIMIT 1), '')
		FROM wallet_txs t
		WHERE t.status NOT IN ('aborted', 'failed')
		ORDER BY t.created_at ASC, t.id ASC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("wallet: export ledger query: %w", err)
	}
	defer rows.Close()

	var out []LedgerEntry
	for rows.Next() {
		var (
			id          int64
			txid        string
			status      string
			isOut       int
			satoshis    int64
			extSpend    int64
			feeSats     int64
			desc        string
			blockHeight uint32
			createdAt   int64
			senderPub   string
		)
		if err := rows.Scan(&id, &txid, &status, &isOut, &satoshis, &extSpend, &feeSats, &desc, &blockHeight, &createdAt, &senderPub); err != nil {
			return nil, err
		}
		if f.SinceUnix > 0 && createdAt < f.SinceUnix {
			continue
		}
		if f.UntilUnix > 0 && createdAt > f.UntilUnix {
			continue
		}

		var direction string
		var gross uint64
		var fee uint64
		var netSats int64
		if isOut == 1 {
			fee = uint64(max(feeSats, 0))
			if extSpend <= 0 {
				direction = "self"
				gross = 0
				netSats = -int64(fee)
			} else {
				direction = "out"
				gross = uint64(extSpend)
				netSats = -int64(gross + fee)
			}
		} else {
			direction = "in"
			if satoshis > 0 {
				gross = uint64(satoshis)
				netSats = satoshis
			}
		}
		if dirFilter != "all" && direction != dirFilter {
			continue
		}

		entry := LedgerEntry{
			TimestampUTC:    time.Unix(createdAt, 0).UTC().Format(time.RFC3339),
			Network:         netName,
			TxID:            txid,
			Status:          status,
			BlockHeight:     blockHeight,
			Direction:       direction,
			Category:        inferLedgerCategory(direction, desc),
			ItemName:        desc,
			CounterpartyPub: strings.ToLower(strings.TrimSpace(senderPub)),
			GrossSats:       gross,
			MinerFeeSats:    fee,
			NetSats:         netSats,
		}
		if metaByTx != nil {
			if meta, ok := metaByTx[txid]; ok {
				if meta.Category != "" {
					entry.Category = meta.Category
				}
				if meta.ItemName != "" {
					entry.ItemName = meta.ItemName
				}
				if meta.CounterpartyPub != "" {
					entry.CounterpartyPub = strings.ToLower(strings.TrimSpace(meta.CounterpartyPub))
				}
				if meta.CounterpartyHandle != "" {
					entry.CounterpartyHandle = meta.CounterpartyHandle
				}
			}
		}
		if f.FiatRateUSD > 0 {
			entry.FiatRateUSD = f.FiatRateUSD
			entry.NetFiatUSD = (float64(entry.NetSats) / 1e8) * f.FiatRateUSD
		}
		out = append(out, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func inferLedgerCategory(direction, desc string) string {
	low := strings.ToLower(strings.TrimSpace(desc))
	switch {
	case strings.Contains(low, "anchor"):
		return "anchor"
	case strings.Contains(low, "fuel") || strings.Contains(low, "consolidat") || direction == "self":
		return "fuel"
	case strings.Contains(low, "skill") || strings.Contains(low, "box"):
		if direction == "in" {
			return "box_sell"
		}
		return "box_call"
	case strings.Contains(low, "brc-105") || strings.Contains(low, "brc-29"):
		if direction == "in" {
			return "market_sell"
		}
		return "market_buy"
	default:
		return "transfer"
	}
}

// WriteLedgerCSV encodes entries as RFC 4180 CSV suitable for corporate bookkeeping & tax tools.
func WriteLedgerCSV(w io.Writer, entries []LedgerEntry) error {
	cw := csv.NewWriter(w)
	header := []string{
		"timestamp_utc", "network", "txid", "status", "block_height",
		"direction", "category", "item_name", "counterparty_handle", "counterparty_pub",
		"gross_sats", "miner_fee_sats", "net_sats", "fiat_rate_usd", "net_fiat_usd",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, e := range entries {
		rateStr, fiatStr := "", ""
		if e.FiatRateUSD > 0 {
			rateStr = strconv.FormatFloat(e.FiatRateUSD, 'f', 4, 64)
			fiatStr = strconv.FormatFloat(e.NetFiatUSD, 'f', 6, 64)
		}
		row := []string{
			e.TimestampUTC,
			e.Network,
			e.TxID,
			e.Status,
			strconv.FormatUint(uint64(e.BlockHeight), 10),
			e.Direction,
			e.Category,
			e.ItemName,
			e.CounterpartyHandle,
			e.CounterpartyPub,
			strconv.FormatUint(e.GrossSats, 10),
			strconv.FormatUint(e.MinerFeeSats, 10),
			strconv.FormatInt(e.NetSats, 10),
			rateStr,
			fiatStr,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteLedgerJSON encodes entries as indented JSON for programmatic accounting pipelines.
func WriteLedgerJSON(w io.Writer, entries []LedgerEntry) error {
	if entries == nil {
		entries = []LedgerEntry{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(entries)
}
