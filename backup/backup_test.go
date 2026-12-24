package backup

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/testchain"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/protocol"
)

func TestEncryptedBackupRoundTripTamperAndRetention(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	backupDir := t.TempDir()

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

	mem, err := memory.New(db, port, nil, nil, memory.Config{})
	if err != nil {
		t.Fatalf("memory.New: %v", err)
	}
	if _, err := mem.Remember(ctx, memory.RememberInput{
		Shard: "ops",
		Text:  "Critical mainnet canary runbook: verify NTP skew < 15s before arming autonomous spend.",
	}); err != nil {
		t.Fatalf("Remember: %v", err)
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

	// Run concurrent writes while snapshotting to prove WAL-safe VACUUM INTO consistency.
	doneWrite := make(chan struct{})
	go func() {
		defer close(doneWrite)
		for i := range 5 {
			_, _ = mem.Remember(ctx, memory.RememberInput{
				Shard: "ops",
				Text:  fmt.Sprintf("Concurrent live note #%d during WAL-safe backup", i),
			})
		}
	}()

	res, err := mgr.BackupNow(ctx)
	<-doneWrite
	if err != nil {
		t.Fatalf("BackupNow: %v", err)
	}
	if res.SizeBytes == 0 || res.Manifest.Files["nektar.sqlite"].Size == 0 || res.Manifest.Files["wallet/wallet.sqlite"].Size == 0 {
		t.Fatalf("expected both nektar.sqlite and wallet/wallet.sqlite in archive manifest, got %+v", res.Manifest)
	}

	archiveBytes, err := os.ReadFile(res.Location)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}

	// 1. Genuine archive passes VerifyArchive (BRC-42 unwrap + AES-GCM + zstd + SHA-256 + SQLite integrity_check).
	man, err := VerifyArchive(ctx, port.WalletInterface(), archiveBytes)
	if err != nil {
		t.Fatalf("VerifyArchive genuine: %v", err)
	}
	if man.SchemaVersion < 10 {
		t.Fatalf("expected schemaVersion >= 10, got %d", man.SchemaVersion)
	}

	// 2. Flipping 1 ciphertext byte MUST fail GCM authentication.
	tampered := append([]byte(nil), archiveBytes...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := VerifyArchive(ctx, port.WalletInterface(), tampered); err == nil {
		t.Fatal("expected VerifyArchive to reject 1-byte tampered ciphertext")
	}

	// 3. Different wallet identity MUST fail BRC-42 DEK unwrap.
	otherPort, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("other chain.Open: %v", err)
	}
	defer otherPort.Close()
	if _, err := VerifyArchive(ctx, otherPort.WalletInterface(), archiveBytes); err == nil {
		t.Fatal("expected VerifyArchive to fail with a different wallet identity")
	}

	// 4. Restore into a fresh directory and verify SQLite fragments + schema version survived intact.
	restoreDir := t.TempDir()
	if _, err := RestoreArchive(ctx, port.WalletInterface(), archiveBytes, restoreDir); err != nil {
		t.Fatalf("RestoreArchive: %v", err)
	}
	restoredDB, err := store.Open(filepath.Join(restoreDir, "nektar.sqlite"))
	if err != nil {
		t.Fatalf("open restored nektar.sqlite: %v", err)
	}
	defer restoredDB.Close()
	totalFrags, _, err := restoredDB.CountFragments()
	if err != nil || totalFrags < 1 {
		t.Fatalf("expected >= 1 restored fragment, got %d err=%v", totalFrags, err)
	}
	expectedVer, _ := db.UserVersion()
	if ver, _ := restoredDB.UserVersion(); ver != expectedVer {
		t.Fatalf("expected restored user_version=%d, got %d", expectedVer, ver)
	}

	// 5. Retention pruning: create 3 more distinct timestamped files and verify Keep=2 retains only 2 newest.
	for i := 1; i <= 3; i++ {
		name := fmt.Sprintf("nektar-memory-test-20261127T12000%dZ.nktbak", i)
		if _, err := sink.Put(ctx, name, archiveBytes); err != nil {
			t.Fatalf("sink.Put %s: %v", name, err)
		}
	}
	deleted, err := sink.Prune(ctx, 2)
	if err != nil || deleted < 2 {
		t.Fatalf("expected >=2 pruned archives, got deleted=%d err=%v", deleted, err)
	}
	left, _ := sink.List(ctx)
	if len(left) != 2 {
		t.Fatalf("expected exactly 2 archives left after Prune(2), got %d", len(left))
	}
}

func TestBstoreChirpSinkPutGetListAndPrune(t *testing.T) {
	chHost, err := bstack.NewChirpHost(context.Background(), t.TempDir(), "", nil)
	if err != nil {
		t.Fatalf("NewChirpHost: %v", err)
	}
	defer chHost.Close()
	bstoreSrv := httptest.NewServer(chHost)
	defer bstoreSrv.Close()

	idxPath := filepath.Join(t.TempDir(), "backups-bstore-index.json")
	sink, err := NewBstoreSink(BstoreSinkConfig{
		HubURL:     bstoreSrv.URL,
		IndexPath:  idxPath,
		HTTPClient: bstoreSrv.Client(),
	}, "memory")
	if err != nil {
		t.Fatalf("NewBstoreSink: %v", err)
	}
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		loc, err := sink.Put(ctx, fmt.Sprintf("nektar-main-20261127T12000%dZ.nktbak", i), []byte(fmt.Sprintf("blob-%d", i)))
		if err != nil {
			t.Fatalf("Bstore Put %d: %v", i, err)
		}
		if !strings.HasPrefix(loc, "chirp://") {
			t.Fatalf("unexpected Bstore CHIRP location %q", loc)
		}
	}
	got, err := sink.Get(ctx, "nektar-main-20261127T120003Z.nktbak")
	if err != nil || string(got) != "blob-3" {
		t.Fatalf("Bstore Get mismatch: got=%q err=%v", string(got), err)
	}
	deleted, err := sink.Prune(ctx, 2)
	if err != nil || deleted != 1 {
		t.Fatalf("expected Bstore Prune(2) to delete 1 oldest archive, got deleted=%d err=%v", deleted, err)
	}
	list, err := sink.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 remaining Bstore backup entries, got %d err=%v", len(list), err)
	}
}

func TestBackupRestoreIncludesChirp(t *testing.T) {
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

	// Seed a CHIRP volumetric blob file under <dataDir>/chirp/ab/cd/testblob.
	chirpRel := filepath.Join("chirp", "ab", "cd", "deadbeef.obj")
	chirpAbs := filepath.Join(dataDir, chirpRel)
	if err := os.MkdirAll(filepath.Dir(chirpAbs), 0o700); err != nil {
		t.Fatal(err)
	}
	wantPayload := []byte("volumetric-chirp-blob-bytes-for-backup-parity")
	if err := os.WriteFile(chirpAbs, wantPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	archiveBytes, manifest, err := CreateEncryptedArchive(ctx, db, port, dataDir)
	if err != nil {
		t.Fatalf("CreateEncryptedArchive: %v", err)
	}
	if _, ok := manifest.Files["chirp/ab/cd/deadbeef.obj"]; !ok {
		t.Fatalf("expected chirp/ab/cd/deadbeef.obj in backup manifest, got %+v", manifest.Files)
	}

	restoreDir := t.TempDir()
	if _, err := RestoreArchive(ctx, port.WalletInterface(), archiveBytes, restoreDir); err != nil {
		t.Fatalf("RestoreArchive: %v", err)
	}
	gotPayload, err := os.ReadFile(filepath.Join(restoreDir, chirpRel))
	if err != nil {
		t.Fatalf("read restored chirp blob: %v", err)
	}
	if string(gotPayload) != string(wantPayload) {
		t.Fatalf("restored chirp blob mismatch: got %q want %q", string(gotPayload), string(wantPayload))
	}
}

func TestPassphraseBackupWrongPassphraseAndCrossNetworkRejected(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	if err := protocol.VerifyOrInitDataDirSentinel(dataDir, "main"); err != nil {
		t.Fatalf("init sentinel: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "wallet-mode"), []byte("embedded\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dataDir, "nektar.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()
	port, err := chain.Open(ctx, chain.Config{Network: "main", DataDir: dataDir, TestTracker: testchain.New(1)})
	if err != nil {
		t.Fatalf("chain.Open: %v", err)
	}
	defer port.Close()

	arcPath := filepath.Join(t.TempDir(), "baremetal-main.nktbak")
	goodPass := "correct-horse-battery-staple-99"
	if _, _, _, err := CreateEncryptedArchiveToFileWithPassphrase(ctx, db, port, dataDir, arcPath, goodPass); err != nil {
		t.Fatalf("CreateEncryptedArchiveToFileWithPassphrase: %v", err)
	}

	// 1. Wrong passphrase MUST fail Argon2id/AES-GCM authentication.
	if _, err := RestoreArchiveFileWithPassphrase(ctx, arcPath, t.TempDir(), "main", "wrong-passphrase"); err == nil {
		t.Fatal("expected RestoreArchiveFileWithPassphrase to reject wrong passphrase")
	}

	// 2. Cross-network target ("testnet" vs "main" archive) MUST fail with ErrCrossNetworkBackup.
	if _, err := RestoreArchiveFileWithPassphrase(ctx, arcPath, t.TempDir(), "testnet", goodPass); !errors.Is(err, protocol.ErrCrossNetworkBackup) {
		t.Fatalf("expected ErrCrossNetworkBackup on testnet target, got %v", err)
	}

	// 3. Correct passphrase + matching network restores cleanly including wallet-mode.
	restoreDir := t.TempDir()
	if _, err := RestoreArchiveFileWithPassphrase(ctx, arcPath, restoreDir, "main", goodPass); err != nil {
		t.Fatalf("RestoreArchiveFileWithPassphrase valid: %v", err)
	}
	gotMode, err := os.ReadFile(filepath.Join(restoreDir, "wallet-mode"))
	if err != nil || strings.TrimSpace(string(gotMode)) != "embedded" {
		t.Fatalf("expected restored wallet-mode=embedded, got %q err=%v", string(gotMode), err)
	}
}
