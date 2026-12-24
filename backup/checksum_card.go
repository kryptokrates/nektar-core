package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
)

// ErrChecksumCardMismatch signals that an archive's bytes on disk do not match its companion .sha256 Checksum Card.
var ErrChecksumCardMismatch = errors.New("backup: checksum card mismatch (archive corrupted or truncated on disk)")

var revSuffixRE = regexp.MustCompile(`-rev(\d{3,})\.nktbak$`)

// ChecksumCardPath returns the companion `.sha256` Checksum Card path for an archive file.
func ChecksumCardPath(archivePath string) string {
	clean := strings.TrimSpace(archivePath)
	if clean == "" {
		return ""
	}
	return clean + ".sha256"
}

// WriteChecksumCard writes a standard sha256sum-compatible `<sha256>  <basename>` Checksum Card next to archivePath.
func WriteChecksumCard(archivePath, sha256Hex string) error {
	cardPath := ChecksumCardPath(archivePath)
	sum := strings.ToLower(strings.TrimSpace(sha256Hex))
	if cardPath == "" || len(sum) != 64 {
		return errors.New("backup: valid archive path and 64-hex sha256 required for checksum card")
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return fmt.Errorf("backup: invalid sha256 hex for checksum card: %w", err)
	}
	cleanCard := filepath.Clean(cardPath)
	line := fmt.Sprintf("%s  %s\n", sum, filepath.Base(archivePath))
	if err := os.WriteFile(cleanCard, []byte(line), 0o600); err != nil { //nolint:gosec // operator-chosen local backup checksum card path
		return fmt.Errorf("backup: write checksum card: %w", err)
	}
	_ = sysutil.HardenSecretFileACL(cleanCard)
	return nil
}

// ComputeFileSHA256Hex streams path in O(64 KiB) RAM and returns its lowercase 64-hex SHA-256 digest.
func ComputeFileSHA256Hex(path string) (string, error) {
	f, err := os.Open(filepath.Clean(path)) //nolint:gosec // operator-chosen local backup archive path
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 64<<10)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyChecksumCardIfPresent verifies archivePath against `<archivePath>.sha256` before any key derivation
// or decryption begins. When no companion `.sha256` file exists on disk, it returns (false, "", nil).
func VerifyChecksumCardIfPresent(archivePath string) (bool, string, error) {
	cardPath := ChecksumCardPath(archivePath)
	if cardPath == "" {
		return false, "", nil
	}
	raw, err := os.ReadFile(filepath.Clean(cardPath)) //nolint:gosec // operator-chosen local backup checksum card path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, "", nil
		}
		return false, "", fmt.Errorf("backup: read checksum card: %w", err)
	}
	fields := strings.Fields(strings.TrimSpace(string(raw)))
	if len(fields) == 0 || len(fields[0]) != 64 {
		return false, "", fmt.Errorf("%w: malformed checksum card %s", ErrChecksumCardMismatch, filepath.Base(cardPath))
	}
	expected := strings.ToLower(fields[0])
	actual, err := ComputeFileSHA256Hex(archivePath)
	if err != nil {
		return false, expected, err
	}
	if actual != expected {
		return false, expected, fmt.Errorf("%w: expected %s, got %s", ErrChecksumCardMismatch, expected, actual)
	}
	return true, expected, nil
}

// NextRevisionedBackupPath returns a non-colliding `nektar-<net>-backup-YYYYMMDD-HHMMSS-revNNN.nktbak` path inside dir.
func NextRevisionedBackupPath(dir, network string, now time.Time) string {
	netLabel := protocol.NormalizeNetworkDefault(network)
	stamp := now.UTC().Format("20060102-150405")
	for rev := 1; rev <= 999; rev++ {
		cand := filepath.Join(dir, fmt.Sprintf("nektar-%s-backup-%s-rev%03d.nktbak", netLabel, stamp, rev))
		if _, err := os.Stat(cand); errors.Is(err, os.ErrNotExist) {
			return cand
		}
	}
	return filepath.Join(dir, fmt.Sprintf("nektar-%s-backup-%s-rev999.nktbak", netLabel, stamp))
}

// AvoidOverwriteRevisionPath preserves targetPath if it does not yet exist on disk; if targetPath already exists,
// it increments `-rev001.nktbak`, `-rev002.nktbak`, ... so an existing healthy backup is never overwritten.
func AvoidOverwriteRevisionPath(targetPath string) string {
	clean := strings.TrimSpace(targetPath)
	if clean == "" {
		return ""
	}
	if _, err := os.Stat(clean); errors.Is(err, os.ErrNotExist) {
		return clean
	}
	base := strings.TrimSuffix(clean, ".nktbak")
	if m := revSuffixRE.FindStringIndex(clean); m != nil {
		base = clean[:m[0]]
	}
	for rev := 1; rev <= 999; rev++ {
		cand := fmt.Sprintf("%s-rev%03d.nktbak", base, rev)
		if _, err := os.Stat(cand); errors.Is(err, os.ErrNotExist) {
			return cand
		}
	}
	return fmt.Sprintf("%s-rev999.nktbak", base)
}
