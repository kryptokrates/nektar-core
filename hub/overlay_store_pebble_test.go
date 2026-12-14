//go:build !windows

package hub

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	oestore "github.com/lightwebinc/overlay-engine/pkg/store"
)

func TestOpenOverlayStoreWithEnv_PebbleV2(t *testing.T) {
	dir := t.TempDir()
	pebbleDir := filepath.Join(dir, "overlay", "pebble")
	blobsDir := filepath.Join(dir, "overlay", "blobs")
	env := map[string]string{
		"OVERLAY_STORE_INDEX":    "pebble://" + filepath.ToSlash(pebbleDir),
		"OVERLAY_STORE_CACHE_MB": "16",
	}
	st, err := OpenOverlayStoreWithEnv(context.Background(), filepath.Join(dir, "overlay", "index.sqlite"), blobsDir, func(k string) string {
		return env[k]
	})
	if err != nil {
		t.Fatalf("OpenOverlayStoreWithEnv(pebble): %v", err)
	}
	defer st.Close()

	var txid chainhash.Hash
	txid[0] = 0xab
	if err := st.PutRawBlob(context.Background(), txid, []byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatalf("PutRawBlob: %v", err)
	}
	if err := st.TombstoneTx(context.Background(), txid, []string{"tm_nektar_reg_a"}); err != nil {
		t.Fatalf("TombstoneTx: %v", err)
	}
	if err := st.CheckpointTo(context.Background(), filepath.Join(dir, "ckpt"), false); err != nil {
		t.Fatalf("CheckpointTo: %v", err)
	}
}

func TestOpenOverlayStoreWithEnv_DefaultsToPebbleAndPreservesLegacySQLite(t *testing.T) {
	freshDir := t.TempDir()
	st, err := OpenOverlayStoreWithEnv(context.Background(), filepath.Join(freshDir, "overlay", "index.sqlite"), filepath.Join(freshDir, "overlay", "blobs"), nil)
	if err != nil {
		t.Fatalf("OpenOverlayStoreWithEnv(fresh default): %v", err)
	}
	if got := st.Backend(); got != "pebble" {
		_ = st.Close()
		t.Fatalf("expected fresh Unix overlay store backend = pebble, got %q", got)
	}
	_ = st.Close()
	if matches, _ := filepath.Glob(filepath.Join(freshDir, "overlay", "pebble", "OPTIONS-*")); len(matches) == 0 {
		t.Fatal("expected fresh Unix overlay store to write Pebble v2 OPTIONS-* file")
	}

	legacyDir := t.TempDir()
	sqliteIdx := filepath.Join(legacyDir, "overlay", "index.sqlite")
	stSQL, err := OpenOverlayStoreWithEnv(context.Background(), sqliteIdx, filepath.Join(legacyDir, "overlay", "blobs"), func(k string) string {
		if k == "OVERLAY_STORE_INDEX" {
			return "sqlite://" + filepath.ToSlash(sqliteIdx)
		}
		return ""
	})
	if err != nil {
		t.Fatalf("OpenOverlayStoreWithEnv(seed sqlite): %v", err)
	}
	_ = stSQL.Close()

	stReopen, err := OpenOverlayStoreWithEnv(context.Background(), sqliteIdx, filepath.Join(legacyDir, "overlay", "blobs"), nil)
	if err != nil {
		t.Fatalf("OpenOverlayStoreWithEnv(reopen legacy sqlite): %v", err)
	}
	_ = stReopen.Close()
	if _, pErr := os.Stat(filepath.Join(legacyDir, "overlay", "pebble")); !os.IsNotExist(pErr) {
		t.Fatalf("expected existing sqlite directory to stay on sqlite:// without creating pebble dir, err=%v", pErr)
	}
}

func TestOpenOverlayStoreWithEnv_AutoMigratesLegacySQLiteToPebble(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sqliteIdx := filepath.Join(dir, "overlay", "index.sqlite")
	blobsDir := filepath.Join(dir, "overlay", "blobs")

	stSQL, err := OpenOverlayStoreWithEnv(ctx, sqliteIdx, blobsDir, func(k string) string {
		if k == "OVERLAY_STORE_INDEX" {
			return "sqlite://" + filepath.ToSlash(sqliteIdx)
		}
		return ""
	})
	if err != nil {
		t.Fatalf("seed sqlite store: %v", err)
	}
	if got := stSQL.Backend(); got != "sqlite" {
		t.Fatalf("seed backend = %q, want sqlite", got)
	}

	var tx1, tx2, spendTx chainhash.Hash
	tx1[0] = 0x11
	tx2[0] = 0x22
	spendTx[0] = 0x33
	op1 := transaction.Outpoint{Txid: tx1, Index: 0}
	op2 := transaction.Outpoint{Txid: tx2, Index: 1}
	topic := "tm_nektar_main_a"

	if err := stSQL.Index.SetMeta(ctx, oestore.Meta{Network: "main", Genesis: "0000", Created: "2026-12-07T00:00:00Z"}); err != nil {
		t.Fatalf("SetMeta: %v", err)
	}
	if err := stSQL.Index.SetTip(ctx, 885000); err != nil {
		t.Fatalf("SetTip: %v", err)
	}
	if err := stSQL.PutRawBlob(ctx, tx1, []byte{0xde, 0xad, 0xbe, 0xef}); err != nil {
		t.Fatalf("PutRawBlob: %v", err)
	}
	if err := stSQL.Index.Insert(ctx, []*oestore.Record{
		{Topic: topic, Outpoint: op1, Score: 1001, BlockHeight: 884999, MerkleState: 2},
	}, &oestore.TxMeta{Txid: tx1, Blob: true, BlobBytes: 4}); err != nil {
		t.Fatalf("Insert op1: %v", err)
	}
	if err := stSQL.Index.Insert(ctx, []*oestore.Record{
		{Topic: topic, Outpoint: op2, Score: 1002},
	}, &oestore.TxMeta{Txid: tx2, Blob: false}); err != nil {
		t.Fatalf("Insert op2: %v", err)
	}
	if err := stSQL.Index.MarkSpent(ctx, topic, []transaction.Outpoint{op2}, spendTx); err != nil {
		t.Fatalf("MarkSpent op2: %v", err)
	}
	if err := stSQL.Index.PutApplied(ctx, tx1, topic); err != nil {
		t.Fatalf("PutApplied: %v", err)
	}
	if err := stSQL.Index.SetInteraction(ctx, "https://overlay2.nektar.run", topic, 1234.5); err != nil {
		t.Fatalf("SetInteraction: %v", err)
	}
	if err := stSQL.Close(); err != nil {
		t.Fatalf("Close sqlite: %v", err)
	}

	// Reopen with OVERLAY_AUTO_MIGRATE_PEBBLE=1 -> must losslessly migrate into pebble://!
	stPebble, err := OpenOverlayStoreWithEnv(ctx, sqliteIdx, blobsDir, func(k string) string {
		if k == "OVERLAY_AUTO_MIGRATE_PEBBLE" {
			return "1"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("OpenOverlayStoreWithEnv(auto-migrate pebble): %v", err)
	}
	defer stPebble.Close()

	if got := stPebble.Backend(); got != "pebble" {
		t.Fatalf("migrated backend = %q, want pebble", got)
	}
	if _, bErr := os.Stat(sqliteIdx + ".migrated-bak"); bErr != nil {
		t.Fatalf("expected index.sqlite.migrated-bak archive, got %v", bErr)
	}
	tip, err := stPebble.Index.Tip(ctx)
	if err != nil || tip != 885000 {
		t.Fatalf("migrated tip = %d (err=%v), want 885000", tip, err)
	}
	recs1, err := stPebble.Index.Get(ctx, op1, &topic)
	if err != nil || len(recs1) != 1 || recs1[0].Spent || recs1[0].BlockHeight != 884999 {
		t.Fatalf("migrated op1 mismatch: recs=%+v err=%v", recs1, err)
	}
	recs2, err := stPebble.Index.Get(ctx, op2, &topic)
	if err != nil || len(recs2) != 1 || !recs2[0].Spent || recs2[0].SpendTxid == nil || *recs2[0].SpendTxid != spendTx {
		t.Fatalf("migrated spent op2 mismatch: recs=%+v err=%v", recs2, err)
	}
	hasApp, err := stPebble.Index.HasApplied(ctx, tx1, topic)
	if err != nil || !hasApp {
		t.Fatalf("migrated HasApplied = %v (err=%v), want true", hasApp, err)
	}
	since, err := stPebble.Index.Interaction(ctx, "https://overlay2.nektar.run", topic)
	if err != nil || since != 1234.5 {
		t.Fatalf("migrated Interaction = %v (err=%v), want 1234.5", since, err)
	}
}
