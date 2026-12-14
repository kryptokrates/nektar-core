package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/hub"
	"github.com/kryptokrates/nektar-core/store"
)

func TestBackupRestoresHubOverlayStoreModulesAndWorkflowKey(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	backupDir := t.TempDir()
	restoreDir := t.TempDir()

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

	// Create a disk-backed Hub so hub_host/overlay/index.sqlite, hub_host/topics.json, and hub_host/state/* exist!
	hNode, err := hub.NewNode(hub.Config{
		Network:       "memory",
		DataDir:       filepath.Join(dataDir, "hub_host"),
		EnableBbox:    true,
		EnableBstore:  true,
		EnableBorg:    true,
		EnableBsecret: true,
	})
	if err != nil {
		if errors.Is(err, hub.ErrHubRequiresUnix) {
			t.Skipf("skipping Unix overlay-engine host backup test on Windows: %v", err)
		}
		t.Fatalf("hub.NewNode: %v", err)
	}
	_ = hNode.Close()

	// Seed spend-guard.json and a monotonic payments.jsonl file under hub_host/state/bsecret.
	sgBytes := []byte(`{"day":"2026-12-05","spentSats":42}`)
	if err := os.WriteFile(filepath.Join(dataDir, "spend-guard.json"), sgBytes, 0o600); err != nil {
		t.Fatalf("write spend-guard.json: %v", err)
	}
	payPath := filepath.Join(dataDir, "hub_host", "state", "bsecret", "payments.jsonl")
	if err := os.MkdirAll(filepath.Dir(payPath), 0o700); err != nil {
		t.Fatalf("mkdir bsecret: %v", err)
	}
	if err := os.WriteFile(payPath, []byte("{\"tx\":\"1\"}\n"), 0o600); err != nil {
		t.Fatalf("write payments.jsonl: %v", err)
	}

	sink, err := NewLocalDirSink(backupDir)
	if err != nil {
		t.Fatalf("NewLocalDirSink: %v", err)
	}
	mgr := NewManager(Config{
		DB:      db,
		Port:    port,
		DataDir: dataDir,
		Sink:    sink,
		Keep:    2,
	})
	res, err := mgr.BackupNow(ctx)
	if err != nil {
		t.Fatalf("BackupNow: %v", err)
	}
	hasOverlayIdx := res.Manifest.Files["hub_host/overlay/index.sqlite"].Size > 0
	for k, f := range res.Manifest.Files {
		if (k == "hub_host/overlay/pebble/CURRENT" || strings.HasPrefix(k, "hub_host/overlay/pebble/OPTIONS-")) && f.Size > 0 {
			hasOverlayIdx = true
			break
		}
	}
	if !hasOverlayIdx {
		t.Fatalf("expected hub_host/overlay index (sqlite or pebble) in manifest, got %+v", res.Manifest.Files)
	}
	if res.Manifest.Files["hub_host/topics.json"].Size == 0 {
		t.Fatalf("expected hub_host/topics.json in manifest, got %+v", res.Manifest.Files)
	}
	if res.Manifest.Files["spend-guard.json"].Size == 0 {
		t.Fatalf("expected spend-guard.json in manifest, got %+v", res.Manifest.Files["spend-guard.json"])
	}

	// Pre-populate a LARGER live payments.jsonl in restoreDir to verify monotonicity protection.
	livePayPath := filepath.Join(restoreDir, "hub_host", "state", "bsecret", "payments.jsonl")
	_ = os.MkdirAll(filepath.Dir(livePayPath), 0o700)
	longerLiveLedger := []byte("{\"tx\":\"1\"}\n{\"tx\":\"2\"}\n")
	_ = os.WriteFile(livePayPath, longerLiveLedger, 0o600)

	if _, err := RestoreArchiveFile(ctx, port.WalletInterface(), res.Location, restoreDir); err != nil {
		t.Fatalf("RestoreArchiveFile: %v", err)
	}

	_, errSQL := os.Stat(filepath.Join(restoreDir, "hub_host", "overlay", "index.sqlite"))
	pebbleOpts, _ := filepath.Glob(filepath.Join(restoreDir, "hub_host", "overlay", "pebble", "OPTIONS-*"))
	if errSQL != nil && len(pebbleOpts) == 0 {
		t.Fatalf("expected restored hub_host/overlay index (sqlite=%v, pebbleOpts=%d)", errSQL, len(pebbleOpts))
	}
	gotSG, err := os.ReadFile(filepath.Join(restoreDir, "spend-guard.json"))
	if err != nil || !bytes.Equal(gotSG, sgBytes) {
		t.Fatalf("spend-guard.json mismatch after restore: err=%v", err)
	}
	gotPay, err := os.ReadFile(livePayPath)
	if err != nil || !bytes.Equal(gotPay, longerLiveLedger) {
		t.Fatalf("expected monotonic payments.jsonl preserved, got %q (err=%v)", string(gotPay), err)
	}
}
