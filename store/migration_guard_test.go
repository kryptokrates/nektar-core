package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kryptokrates/nektar-core/sqliteutil"
)

func TestSQLiteDowngradeGuardAndPreUpgradeSnapshot(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "nektar.sqlite")

	// 1. Open fresh DB at current version (`latestStoreUserVersion`).
	db1, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open fresh DB failed: %v", err)
	}
	if err := db1.SetKV("canary", "intact"); err != nil {
		t.Fatalf("SetKV failed: %v", err)
	}
	_ = db1.Close()

	// 2. Simulate an older v11 database -> upgrading to latestStoreUserVersion must create a pre-upgrade snapshot!
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 11`); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	dbUpgraded, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v11 -> v%d upgrade failed: %v", latestStoreUserVersion, err)
	}
	val, ok, err := dbUpgraded.GetKV("canary")
	if err != nil || !ok || val != "intact" {
		t.Fatalf("expected canary=intact after upgrade, got %q (ok=%v, err=%v)", val, ok, err)
	}
	_ = dbUpgraded.Close()

	snapDir := filepath.Join(dir, "pre-upgrade")
	entries, err := os.ReadDir(snapDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected automatic pre-upgrade snapshot in %s, got err=%v len=%d", snapDir, err, len(entries))
	}

	// 3. Simulate a future schema (`latestStoreUserVersion + 1`) -> older binary MUST fail closed!
	rawDB2, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB2.Exec(`PRAGMA user_version = 999`); err != nil {
		t.Fatal(err)
	}
	_ = rawDB2.Close()

	if _, err := Open(dbPath); !errors.Is(err, sqliteutil.ErrDatabaseNewerThanBinary) {
		t.Fatalf("expected ErrDatabaseNewerThanBinary on newer schema, got %v", err)
	}

	// 4. Atomic rollback check: failed step inside RunAtomicMigrationTx leaves user_version and rows untouched.
	rollPath := filepath.Join(dir, "rollback.sqlite")
	rdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(rollPath))
	if err != nil {
		t.Fatal(err)
	}
	defer rdb.Close()
	_, _ = rdb.Exec(`CREATE TABLE items (k TEXT PRIMARY KEY); INSERT INTO items VALUES ('keep'); PRAGMA user_version = 1;`)
	boom := errors.New("injected migration failure")
	err = sqliteutil.RunAtomicMigrationTx(context.Background(), rdb, "rollback.sqlite", 2, func(tx *sql.Tx) error {
		_, _ = tx.Exec(`DELETE FROM items`)
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("expected injected failure, got %v", err)
	}
	var ver int
	_ = rdb.QueryRow(`PRAGMA user_version`).Scan(&ver)
	var count int
	_ = rdb.QueryRow(`SELECT COUNT(*) FROM items WHERE k = 'keep'`).Scan(&count)
	if ver != 1 || count != 1 {
		t.Fatalf("expected atomic rollback (ver=1, count=1), got ver=%d count=%d", ver, count)
	}
}
