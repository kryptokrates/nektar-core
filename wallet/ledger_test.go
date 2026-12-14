package wallet

import (
	"bytes"
	"context"
	"encoding/csv"
	"strings"
	"testing"
)

func TestExportLedgerCSVAndJSON(t *testing.T) {
	ctx := context.Background()
	eng, err := Open(Config{InMemoryStore: true, Mainnet: false})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer eng.Close()

	_, err = eng.sqlDB.ExecContext(ctx, `
		INSERT INTO wallet_txs(txid, reference, status, is_outgoing, satoshis, external_spend, fee_sats, description, labels_json, block_height, created_at, updated_at)
		VALUES
		  ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'ref-1', 'completed', 0, 5000, 0, 0, 'faucet deposit', '[]', 100, 1730000000, 1730000000),
		  ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'ref-2', 'completed', 1, -155, 150, 5, 'buy capsule ops', '[]', 101, 1730000060, 1730000060),
		  ('cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'ref-3', 'completed', 1, -12, 0, 12, 'fuel replenishment', '[]', 102, 1730000120, 1730000120)`)
	if err != nil {
		t.Fatalf("seed wallet_txs: %v", err)
	}

	meta := map[string]LedgerTxContext{
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
			Category:           "capsule_buy",
			ItemName:           "market/ops",
			CounterpartyHandle: "alice@nektar.run",
			CounterpartyPub:    "021111111111111111111111111111111111111111111111111111111111111111",
		},
	}
	entries, err := eng.ExportLedger(ctx, meta, LedgerFilter{
		Network:     "testnet",
		FiatRateUSD: 50.0,
	})
	if err != nil {
		t.Fatalf("ExportLedger: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 ledger entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Direction != "in" || entries[0].NetSats != 5000 {
		t.Fatalf("unexpected entry[0]: %+v", entries[0])
	}
	if entries[1].Direction != "out" || entries[1].Category != "capsule_buy" || entries[1].CounterpartyHandle != "alice@nektar.run" || entries[1].NetSats != -155 {
		t.Fatalf("unexpected entry[1]: %+v", entries[1])
	}
	if entries[2].Direction != "self" || entries[2].Category != "fuel" || entries[2].NetSats != -12 {
		t.Fatalf("unexpected entry[2]: %+v", entries[2])
	}

	var csvBuf bytes.Buffer
	if err := WriteLedgerCSV(&csvBuf, entries); err != nil {
		t.Fatalf("WriteLedgerCSV: %v", err)
	}
	recs, err := csv.NewReader(strings.NewReader(csvBuf.String())).ReadAll()
	if err != nil || len(recs) != 4 {
		t.Fatalf("expected header + 3 CSV rows, got %d err=%v", len(recs), err)
	}
	if recs[2][6] != "capsule_buy" || recs[2][8] != "alice@nektar.run" {
		t.Fatalf("unexpected CSV row 2: %v", recs[2])
	}
}
