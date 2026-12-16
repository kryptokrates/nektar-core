package wallet

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPlanSplitChangeOutputsFanOut(t *testing.T) {
	eng := newTestEngine(t, nil, nil, t.TempDir(), nil)
	defer func() { _ = eng.Close() }()
	// Below 2*(546)+10 = 1102 sats -> stay single output.
	outs := eng.planSplitChangeOutputs(1000, 1, 0, 1)
	if len(outs) != 1 || outs[0].Satoshis != 1000 {
		t.Fatalf("expected 1 output of 1000 sats, got %+v", outs)
	}
	// Enough for 2-way split (2*546+10 = 1102) -> 2 outputs summing to exact rest.
	outs2 := eng.planSplitChangeOutputs(1200, 1, 0, 1)
	if len(outs2) != 2 {
		t.Fatalf("expected 2 outputs for 1200 sats, got %d", len(outs2))
	}
	if outs2[0].Satoshis+outs2[1].Satoshis != 1200 {
		t.Fatalf("sum mismatch: %+v", outs2)
	}
	// Enough for 4-way split (4*546+30 = 2214) -> 4 outputs.
	outs4 := eng.planSplitChangeOutputs(2500, 1, 0, 1)
	if len(outs4) != 4 {
		t.Fatalf("expected 4 outputs for 2500 sats, got %d", len(outs4))
	}
	var sum4 uint64
	for _, o := range outs4 {
		if o.Satoshis < 546 {
			t.Fatalf("split output below 546-sat dust floor: %d", o.Satoshis)
		}
		sum4 += o.Satoshis
	}
	if sum4 != 2500 {
		t.Fatalf("4-way sum mismatch: got %d want 2500", sum4)
	}
	// Enough for 8-way split (8*546+70 = 4438) with <4 free coins -> 8 outputs!
	outs8 := eng.planSplitChangeOutputs(5000, 1, 1, 1)
	if len(outs8) != 8 {
		t.Fatalf("expected 8 outputs for 5000 sats, got %d", len(outs8))
	}
	var sum8 uint64
	for _, o := range outs8 {
		if o.Satoshis < 546 {
			t.Fatalf("8-way split output below 546-sat floor: %d", o.Satoshis)
		}
		sum8 += o.Satoshis
	}
	if sum8 != 5000 {
		t.Fatalf("8-way sum mismatch: got %d want 5000", sum8)
	}
	// When already >=4 free coins, caps fan-out at 4.
	outsCap := eng.planSplitChangeOutputs(5000, 1, 4, 1)
	if len(outsCap) != 4 {
		t.Fatalf("expected 4-way cap when freePoolCoins==4, got %d", len(outsCap))
	}
	// Respects higher caller dust floor if dust > 546.
	outsDust := eng.planSplitChangeOutputs(1500, 1000, 0, 1)
	if len(outsDust) != 1 {
		t.Fatalf("expected 1 output when dust=1000 and rest=1500, got %d", len(outsDust))
	}
}

func TestBalanceBreakdownDepthCappedSats(t *testing.T) {
	dir := t.TempDir()
	eng := newTestEngine(t, nil, nil, dir, nil)
	defer func() { _ = eng.Close() }()

	ctx := context.Background()
	// Insert one active spendable output at depth 0 (500 sats) and one depth-capped output at depth >= 5 (252 sats).
	_, err := eng.sqlDB.ExecContext(ctx, `
		INSERT INTO wallet_outputs (txid, vout, satoshis, locking_script, basket, spendable, utxo_status, unproven_depth, created_at)
		VALUES ('aaaa', 0, 500, '76a9140088ac', 'default', 1, 'unproven', 0, 1), ('bbbb', 0, 252, '76a9140088ac', 'default', 1, 'unproven', ?, 1)
	`, DefaultMaxUnprovenDepth)
	if err != nil {
		t.Fatalf("insert wallet_outputs: %v", err)
	}

	bal, err := eng.Balance(ctx)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if bal.SpendableSats != 500 || bal.SpendableCount != 1 {
		t.Fatalf("unexpected spendable: %+v", bal)
	}
	if bal.DepthCappedSats != 252 || bal.DepthCappedCount != 1 {
		t.Fatalf("expected DepthCappedSats=252 DepthCappedCount=1, got %+v", bal)
	}
	if bal.TotalSats != 752 {
		t.Fatalf("expected TotalSats=752, got %d", bal.TotalSats)
	}
}

func TestPruneLegacyBSVTablesCreatesBackupAndPreservesActiveWallet(t *testing.T) {
	dir := t.TempDir()
	eng := newTestEngine(t, nil, nil, dir, nil)
	defer func() { _ = eng.Close() }()

	ctx := context.Background()
	// Seed active wallet row + inter-referencing legacy GORM bsv_* tables with FOREIGN KEYs + one unknown table.
	_, err := eng.sqlDB.ExecContext(ctx, `
		INSERT INTO wallet_outputs (txid, vout, satoshis, locking_script, basket, spendable, utxo_status, unproven_depth, created_at) VALUES ('active1', 0, 1234, '76a9140088ac', 'default', 1, 'mined', 0, 1);
		CREATE TABLE bsv_known_txes (txid TEXT PRIMARY KEY);
		INSERT INTO bsv_known_txes (txid) VALUES ('legacy_tx_1');
		CREATE TABLE bsv_user_utxos (id INTEGER PRIMARY KEY, sats INTEGER, txid TEXT REFERENCES bsv_known_txes(txid));
		INSERT INTO bsv_user_utxos (sats, txid) VALUES (1703, 'legacy_tx_1');
		CREATE TABLE bsv_transactions (id INTEGER PRIMARY KEY, txid TEXT REFERENCES bsv_known_txes(txid));
		INSERT INTO bsv_transactions (txid) VALUES ('legacy_tx_1');
		CREATE TABLE bsv_custom_keep (id INTEGER PRIMARY KEY, note TEXT);
	`)
	if err != nil {
		t.Fatalf("seed legacy tables: %v", err)
	}

	inspectRep, err := eng.InspectLegacyTables(ctx)
	if err != nil {
		t.Fatalf("InspectLegacyTables: %v", err)
	}
	if !inspectRep.ActiveTablesOK {
		t.Fatalf("expected ActiveTablesOK=true: %+v", inspectRep)
	}
	if !slices.Contains(inspectRep.TablesFound, "bsv_known_txes") || !slices.Contains(inspectRep.TablesFound, "bsv_user_utxos") || !slices.Contains(inspectRep.TablesFound, "bsv_transactions") {
		t.Fatalf("expected allowlisted legacy tables in TablesFound, got %+v", inspectRep.TablesFound)
	}
	if slices.Contains(inspectRep.TablesFound, "bsv_custom_keep") {
		t.Fatalf("non-allowlisted table must NEVER be included in TablesFound: %+v", inspectRep.TablesFound)
	}

	pruneRep, err := eng.PruneLegacyBSVTables(ctx)
	if err != nil {
		t.Fatalf("PruneLegacyBSVTables: %v", err)
	}
	if !pruneRep.Pruned || len(pruneRep.TablesDropped) != 3 {
		t.Fatalf("expected 3 dropped tables + pruned=true, got %+v", pruneRep)
	}
	if pruneRep.BackupPath == "" || !strings.Contains(filepath.Base(pruneRep.BackupPath), ".pre-prune-") {
		t.Fatalf("expected timestamped backup path, got %q", pruneRep.BackupPath)
	}
	if _, statErr := os.Stat(pruneRep.BackupPath); statErr != nil {
		t.Fatalf("backup file missing: %v", statErr)
	}

	// Verify active wallet_outputs and non-allowlisted bsv_custom_keep remain 100% intact.
	var activeSats uint64
	if err := eng.readDB.QueryRowContext(ctx, `SELECT satoshis FROM wallet_outputs WHERE txid='active1'`).Scan(&activeSats); err != nil || activeSats != 1234 {
		t.Fatalf("active wallet_outputs damaged: sats=%d err=%v", activeSats, err)
	}
	var customName string
	if err := eng.readDB.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='bsv_custom_keep'`).Scan(&customName); err != nil || customName != "bsv_custom_keep" {
		t.Fatalf("non-allowlisted bsv_custom_keep was unexpectedly dropped: %v", err)
	}
	// Second inspect should report 0 remaining legacy tables.
	afterRep, err := eng.InspectLegacyTables(ctx)
	if err != nil || len(afterRep.TablesFound) != 0 {
		t.Fatalf("expected 0 legacy tables after prune, got %+v err=%v", afterRep, err)
	}
}
