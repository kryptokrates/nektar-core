//go:build !windows

package hub

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectLegacySQLiteOverlayExtrasUsesFileURI(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "index.sqlite")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("open temp sqlite: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE applied_transactions (topic TEXT); INSERT INTO applied_transactions VALUES ('tm_test'); CREATE TABLE host_sync_state (host TEXT, topic TEXT, since REAL); INSERT INTO host_sync_state VALUES ('https://hub.test', 'tm_test', 42.0);`); err != nil {
		_ = db.Close()
		t.Fatalf("seed temp sqlite: %v", err)
	}
	_ = db.Close()

	topics, rows := inspectLegacySQLiteOverlayExtras(dbPath)
	if len(topics) != 1 || topics[0] != "tm_test" {
		t.Fatalf("expected topics=[tm_test], got %v", topics)
	}
	if len(rows) != 1 || rows[0].topic != "tm_test" || rows[0].since != 42.0 {
		t.Fatalf("unexpected sync rows: %+v", rows)
	}
	// Confirm no bogus literal file containing "?mode=ro" was created on disk.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "index.sqlite" && e.Name() != "index.sqlite-wal" && e.Name() != "index.sqlite-shm" {
			t.Fatalf("unexpected file created in dir: %q", e.Name())
		}
	}
}
