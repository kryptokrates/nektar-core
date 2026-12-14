package backup

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
)

func TestConfigureLocalDirPersistsAndCreatesEncryptedBackup(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	db, err := store.Open(filepath.Join(dataDir, "nektar.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()

	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: dataDir})
	if err != nil {
		t.Fatalf("chain.Open: %v", err)
	}
	defer port.Close()

	mgr := NewManager(Config{
		DB:           db,
		Port:         port,
		DataDir:      dataDir,
		StartupDelay: time.Hour,
	})
	defer mgr.Stop()

	if mgr.Status().Configured {
		t.Fatal("expected unconfigured backup manager initially")
	}

	// Empty dir defaults cleanly to <dataDir>/backups and persists to SQLite KV.
	st, err := mgr.ConfigureLocalDir(ctx, "", 12*time.Hour, 7)
	if err != nil {
		t.Fatalf("ConfigureLocalDir: %v", err)
	}
	wantDir := filepath.Join(dataDir, "backups")
	if !st.Configured || st.Target != "local:"+wantDir || st.Keep != 7 || st.IntervalSec != int64((12*time.Hour).Seconds()) {
		t.Fatalf("unexpected configured status: %+v", st)
	}

	saved, ok := LoadPersistedConfig(db)
	if !ok || saved.Dir != wantDir || saved.Keep != 7 || saved.IntervalSec != int64((12*time.Hour).Seconds()) {
		t.Fatalf("unexpected persisted config: ok=%v cfg=%+v", ok, saved)
	}

	res, err := mgr.BackupNow(ctx)
	if err != nil {
		t.Fatalf("BackupNow: %v", err)
	}
	if res.SizeBytes <= 0 || res.SHA256 == "" {
		t.Fatalf("unexpected backup result: %+v", res)
	}
	if got := mgr.Status(); got.TotalBackups != 1 || got.LastError != "" {
		t.Fatalf("unexpected post-backup status: %+v", got)
	}
}
