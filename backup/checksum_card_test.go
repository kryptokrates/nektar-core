package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
)

func TestChecksumCardWriteVerifyTamperBeforeDecryptAndRevisionedPaths(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	outDir := t.TempDir()

	db, err := store.Open(filepath.Join(srcDir, "nektar.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()

	port, err := chain.Open(ctx, chain.Config{
		Network:     "memory",
		DataDir:     srcDir,
		WalletMode:  "embedded",
		TestTracker: chain.NewSharedMemoryChain(),
	})
	if err != nil {
		t.Fatalf("chain.Open: %v", err)
	}
	defer port.Close()

	now := time.Date(2026, 12, 22, 19, 15, 0, 0, time.UTC)
	p1 := NextRevisionedBackupPath(outDir, "main", now)
	if !strings.HasSuffix(p1, "-rev001.nktbak") {
		t.Fatalf("expected -rev001.nktbak suffix, got %s", p1)
	}

	_, _, shaHex, err := CreateEncryptedArchiveToFile(ctx, db, port, srcDir, p1)
	if err != nil {
		t.Fatalf("CreateEncryptedArchiveToFile: %v", err)
	}
	cardBytes, err := os.ReadFile(ChecksumCardPath(p1))
	if err != nil {
		t.Fatalf("expected companion .sha256 checksum card: %v", err)
	}
	if !strings.HasPrefix(string(cardBytes), shaHex+"  "+filepath.Base(p1)) {
		t.Fatalf("unexpected checksum card contents: %q", string(cardBytes))
	}

	// NextRevisionedBackupPath and AvoidOverwriteRevisionPath must never overwrite p1!
	p2 := NextRevisionedBackupPath(outDir, "main", now)
	if !strings.HasSuffix(p2, "-rev002.nktbak") {
		t.Fatalf("expected -rev002.nktbak when rev001 exists, got %s", p2)
	}
	pAvoid := AvoidOverwriteRevisionPath(p1)
	if pAvoid == p1 || !strings.HasSuffix(pAvoid, "-rev002.nktbak") {
		t.Fatalf("expected AvoidOverwriteRevisionPath to advance to rev002, got %s", pAvoid)
	}

	// Healthy verification succeeds with checksum card present.
	if _, err := VerifyArchiveFileForNetwork(ctx, port.WalletInterface(), p1, "memory"); err != nil {
		t.Fatalf("VerifyArchiveFileForNetwork healthy: %v", err)
	}

	// Flip 1 byte at the tail of p1: VerifyArchiveFileForNetwork and RestoreArchiveFileForNetwork must fail
	// immediately with ErrChecksumCardMismatch BEFORE attempting BRC-42 key unwrap!
	raw, err := os.ReadFile(p1)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(p1, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyArchiveFileForNetwork(ctx, port.WalletInterface(), p1, "memory"); !errors.Is(err, ErrChecksumCardMismatch) {
		t.Fatalf("expected ErrChecksumCardMismatch on verify, got %v", err)
	}
	if _, err := RestoreArchiveFileForNetwork(ctx, port.WalletInterface(), p1, t.TempDir(), "memory"); !errors.Is(err, ErrChecksumCardMismatch) {
		t.Fatalf("expected ErrChecksumCardMismatch on restore, got %v", err)
	}
}
