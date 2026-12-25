package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestMigrateLegacyFragmentsAddOriginJSON(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.sqlite")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	// Pre-migration schema missing domain, delta_patch_hash, origin_json, etc.
	_, err = raw.Exec(`
		CREATE TABLE fragments (
			shard TEXT NOT NULL,
			seq INTEGER NOT NULL,
			hdp TEXT NOT NULL,
			leaf TEXT NOT NULL,
			data BLOB,
			ciphertext BLOB,
			keyed_meta BLOB,
			provenance BLOB,
			level INTEGER NOT NULL DEFAULT 0,
			class TEXT NOT NULL DEFAULT '',
			borg_group TEXT NOT NULL DEFAULT '',
			borg_epoch INTEGER NOT NULL DEFAULT 0,
			batch_n INTEGER NOT NULL DEFAULT -1,
			leaf_index INTEGER NOT NULL DEFAULT -1,
			anchor_txid TEXT NOT NULL DEFAULT '',
			supersedes INTEGER NOT NULL DEFAULT 0,
			forgotten INTEGER NOT NULL DEFAULT 0,
			tainted INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			PRIMARY KEY (shard, seq),
			UNIQUE (shard, hdp)
		);
		INSERT INTO fragments (shard, seq, hdp, leaf, data, created_at)
		VALUES ('legacy-space', 1, 'aa', 'bb', X'6869', 1700000000);
		PRAGMA user_version = 24;
	`)
	if err != nil {
		_ = raw.Close()
		t.Fatalf("seed legacy schema: %v", err)
	}
	_ = raw.Close()

	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open migration failed: %v", err)
	}
	defer func() { _ = db.Close() }()

	got, err := db.GetFragment("legacy-space", 1)
	if err != nil {
		t.Fatalf("GetFragment legacy row failed: %v", err)
	}
	if string(got.Data) != "hi" || got.OriginJSON != "" {
		t.Fatalf("unexpected migrated row: data=%q origin=%q", string(got.Data), got.OriginJSON)
	}

	const sampleOrigin = `{"originShard":"alice/s","originSeq":1,"originHdp":"` + "1111111111111111111111111111111111111111111111111111111111111111" + `"}`
	app, _, err := db.AppendFragment(FragmentRecord{
		Shard:      "legacy-space",
		HDP:        "cc",
		Leaf:       "dd",
		Data:       []byte("imported"),
		OriginJSON: sampleOrigin,
		Tainted:    true,
		CreatedAt:  1700000001,
	})
	if err != nil {
		t.Fatalf("AppendFragment with OriginJSON failed: %v", err)
	}
	reloaded, err := db.GetFragment("legacy-space", app.Seq)
	if err != nil {
		t.Fatalf("GetFragment imported row failed: %v", err)
	}
	if reloaded.OriginJSON != sampleOrigin {
		t.Fatalf("OriginJSON round-trip mismatch: got %q want %q", reloaded.OriginJSON, sampleOrigin)
	}
}
