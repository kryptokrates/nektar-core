package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/klauspost/compress/zstd"
	"github.com/kryptokrates/nektar-core/chain"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
	"golang.org/x/crypto/argon2"
	"io"
	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
)

// unpackToDir streams decryption + zstd decompression + tar extraction directly onto disk inside outDir
// in O(1 MiB) constant memory while verifying every manifest SHA-256 checksum.
func unpackToDir(ctx context.Context, wallet sdkwallet.Interface, r io.Reader, outDir, expectedNetwork string) (*Manifest, map[string]string, error) {
	if wallet == nil {
		return nil, nil, errors.New("backup: wallet interface required to decrypt archive")
	}
	hdr, hdrJSON, err := readArchiveEnvelopeHeader(r)
	if err != nil {
		return nil, nil, err
	}
	if err := checkBackupNetworkMatch(hdr.Network, expectedNetwork); err != nil {
		return nil, nil, err
	}
	gcm, nonce, err := unwrapBackupAEAD(ctx, wallet, hdr)
	if err != nil {
		return nil, nil, err
	}
	v2Reader := newChunkedGCMReader(r, gcm, nonce, hdrJSON)
	actualSums, extractedPaths, err := extractTarStreamToDir(v2Reader, v2Reader, outDir)
	if err != nil {
		return nil, nil, err
	}
	manifest, err := loadAndVerifyArchiveManifest(extractedPaths, actualSums)
	if err != nil {
		return nil, nil, err
	}
	if hdr.Network != "" && manifest.Network != "" && !protocol.NetworksCompatible(hdr.Network, manifest.Network) {
		return nil, nil, fmt.Errorf("%w: header network %q mismatches manifest network %q", protocol.ErrCrossNetworkBackup, hdr.Network, manifest.Network)
	}
	if err := checkBackupNetworkMatch(manifest.Network, expectedNetwork); err != nil {
		return nil, nil, err
	}
	return manifest, extractedPaths, nil
}

func checkBackupNetworkMatch(archiveNet, expectedNet string) error {
	want := protocol.NormalizeNetwork(expectedNet)
	got := protocol.NormalizeNetwork(archiveNet)
	if want == "" || want == "memory" || got == "" || got == "memory" {
		return nil
	}
	if want != got {
		return fmt.Errorf("%w: archive network %q cannot be restored/verified on target network %q", protocol.ErrCrossNetworkBackup, got, want)
	}
	return nil
}

func readArchiveEnvelopeHeader(r io.Reader) (*EnvelopeHeader, []byte, error) {
	var magicBuf [8]byte
	if _, err := io.ReadFull(r, magicBuf[:]); err != nil {
		return nil, nil, errors.New("backup: invalid archive magic header")
	}
	if string(magicBuf[:]) != archiveMagic {
		return nil, nil, errors.New("backup: invalid archive magic header")
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, nil, errors.New("backup: malformed envelope header length")
	}
	hdrLen := binary.BigEndian.Uint32(lenBuf[:])
	if hdrLen == 0 || hdrLen > 1<<20 {
		return nil, nil, errors.New("backup: malformed envelope header length")
	}
	hdrJSON := make([]byte, hdrLen)
	if _, err := io.ReadFull(r, hdrJSON); err != nil {
		return nil, nil, errors.New("backup: truncated envelope header")
	}

	var hdr EnvelopeHeader
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		return nil, nil, fmt.Errorf("backup: parse envelope header: %w", err)
	}
	if hdr.Compression != "zstd" || hdr.Version != archiveVersion || hdr.Cipher != cipherChunkedGCM1M {
		return nil, nil, fmt.Errorf("backup: unsupported archive format v%d (%s/%s)", hdr.Version, hdr.Cipher, hdr.Compression)
	}
	return &hdr, hdrJSON, nil
}

func unwrapBackupAEAD(ctx context.Context, wallet sdkwallet.Interface, hdr *EnvelopeHeader) (cipher.AEAD, []byte, error) {
	wrappedDEK, err := base64.StdEncoding.DecodeString(hdr.WrappedDEKB64)
	if err != nil {
		return nil, nil, fmt.Errorf("backup: decode wrapped DEK: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(hdr.NonceB64)
	if err != nil || len(nonce) != 12 {
		return nil, nil, errors.New("backup: invalid AES-GCM nonce")
	}
	unwrapRes, err := wallet.Decrypt(ctx, sdkwallet.DecryptArgs{
		ProtocolID:   backupProtocol,
		KeyID:        backupKeyID,
		Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
		Ciphertext:   wrappedDEK,
	}, chain.Originator)
	if err != nil || unwrapRes == nil || len(unwrapRes.Plaintext) != 32 {
		return nil, nil, fmt.Errorf("backup: wallet BRC-42 unwrap DEK failed (wrong wallet identity?): %w", err)
	}
	dek := append([]byte(nil), unwrapRes.Plaintext...)
	defer clear(dek)

	blk, err := aes.NewCipher(dek)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, err
	}
	return gcm, nonce, nil
}

func extractTarStreamToDir(
	plainStream io.Reader,
	v2Reader *chunkedGCMReader,
	outDir string,
) (map[string]FileChecksum, map[string]string, error) {
	zr, err := zstd.NewReader(plainStream)
	if err != nil {
		return nil, nil, fmt.Errorf("backup: zstd reader: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	actualSums := make(map[string]FileChecksum)
	extractedPaths := make(map[string]string)
	copyBuf := make([]byte, 64<<10)

	const (
		maxArchiveFiles           = 16_384
		maxSingleArchiveFileBytes = 8 << 30  // 8 GiB hard per-file tar decompression cap
		maxTotalArchiveBytes      = 16 << 30 // 16 GiB aggregate tar decompression cap
	)
	if err := sysutil.CheckDiskCircuitBreaker(outDir, 256<<20, 0); err != nil {
		return nil, nil, fmt.Errorf("backup: unpack disk check: %w", err)
	}
	fileCount := 0
	var totalBytes int64
	for {
		th, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("backup: read tar entry: %w", err)
		}
		if th.Typeflag == tar.TypeDir {
			continue
		}
		if th.Typeflag != tar.TypeReg {
			return nil, nil, fmt.Errorf("backup: forbidden tar entry type 0x%02x for %q (symlinks/hardlinks/devices rejected)", th.Typeflag, th.Name)
		}
		fileCount++
		if fileCount > maxArchiveFiles {
			return nil, nil, fmt.Errorf("backup: archive exceeds %d-file safety cap", maxArchiveFiles)
		}
		remCap := min(maxSingleArchiveFileBytes, maxTotalArchiveBytes-totalBytes)
		if remCap < 0 {
			remCap = 0
		}
		cleanName, dst, cs, err := extractTarEntry(io.LimitReader(tr, remCap+1), th.Name, outDir, copyBuf, remCap)
		if err != nil {
			return nil, nil, err
		}
		totalBytes += cs.Size
		if totalBytes > maxTotalArchiveBytes {
			return nil, nil, fmt.Errorf("backup: archive exceeds %d-byte aggregate extraction cap", maxTotalArchiveBytes)
		}
		actualSums[cleanName] = cs
		extractedPaths[cleanName] = dst
	}
	// Drain v2Reader to EOF so final-chunk authentication & trailing-byte rejection always execute!
	if v2Reader != nil {
		if _, err := io.CopyBuffer(io.Discard, v2Reader, copyBuf); err != nil {
			return nil, nil, err
		}
	}
	return actualSums, extractedPaths, nil
}

func extractTarEntry(tr io.Reader, rawName, outDir string, copyBuf []byte, maxBytes int64) (string, string, FileChecksum, error) {
	cleanName := filepath.ToSlash(filepath.Clean(rawName))
	if cleanName == "" || cleanName == "." || strings.HasPrefix(cleanName, "..") || strings.HasPrefix(cleanName, "/") || strings.Contains(cleanName, "../") {
		return "", "", FileChecksum{}, fmt.Errorf("backup: illegal archive entry path %q", rawName)
	}
	dst := filepath.Join(outDir, filepath.FromSlash(cleanName))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", "", FileChecksum{}, err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", "", FileChecksum{}, err
	}
	h := sha256.New()
	n, wErr := io.CopyBuffer(io.MultiWriter(f, h), tr, copyBuf)
	closeErr := f.Close()
	if wErr != nil {
		return "", "", FileChecksum{}, wErr
	}
	if maxBytes > 0 && n > maxBytes {
		return "", "", FileChecksum{}, fmt.Errorf("backup: archive entry %q exceeds %d-byte cap", cleanName, maxBytes)
	}
	if closeErr != nil {
		return "", "", FileChecksum{}, closeErr
	}
	return cleanName, dst, FileChecksum{
		Size:   n,
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func loadAndVerifyArchiveManifest(extractedPaths map[string]string, actualSums map[string]FileChecksum) (*Manifest, error) {
	manifestPath, ok := extractedPaths["manifest.json"]
	if !ok {
		return nil, errors.New("backup: archive missing manifest.json")
	}
	manifestRaw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return nil, fmt.Errorf("backup: parse manifest.json: %w", err)
	}
	for name, expected := range manifest.Files {
		got, exists := actualSums[name]
		if !exists {
			return nil, fmt.Errorf("backup: archive missing expected file %q", name)
		}
		if got.Size != expected.Size {
			return nil, fmt.Errorf("backup: size mismatch for %q (%d != %d)", name, got.Size, expected.Size)
		}
		if got.SHA256 != expected.SHA256 {
			return nil, fmt.Errorf("backup: SHA-256 checksum mismatch for %q", name)
		}
	}
	return &manifest, nil
}

var archivedSQLiteDBNames = []string{
	"nektar.sqlite",
	"wallet/wallet.sqlite",
	"hub_host/overlay/index.sqlite",
	"overlay/index.sqlite",
}

// VerifyArchive stream-decrypts, checks chunked GCM authentication & SHA-256 checksums, and runs SQLite
// PRAGMA integrity_check on every archived database inside a temporary sandbox directory.
func VerifyArchive(ctx context.Context, wallet sdkwallet.Interface, archiveBytes []byte) (*Manifest, error) {
	return VerifyArchiveReaderForNetwork(ctx, wallet, bytes.NewReader(archiveBytes), "")
}

// VerifyArchiveReader verifies an encrypted .nktbak stream in O(1 MiB) RAM.
func VerifyArchiveReader(ctx context.Context, wallet sdkwallet.Interface, r io.Reader) (*Manifest, error) {
	return VerifyArchiveReaderForNetwork(ctx, wallet, r, "")
}

// VerifyArchiveReaderForNetwork verifies an encrypted .nktbak stream and enforces expectedNetwork fail-closed.
func VerifyArchiveReaderForNetwork(ctx context.Context, wallet sdkwallet.Interface, r io.Reader, expectedNetwork string) (*Manifest, error) {
	tmpDir, err := os.MkdirTemp("", "nektar-bak-verify-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	manifest, extracted, err := unpackToDir(ctx, wallet, r, tmpDir, expectedNetwork)
	if err != nil {
		return nil, err
	}
	for _, dbName := range archivedSQLiteDBNames {
		staged, ok := extracted[dbName]
		if !ok {
			continue
		}
		if err := sqliteIntegrityCheck(ctx, staged); err != nil {
			return nil, fmt.Errorf("backup: integrity_check failed for %s: %w", dbName, err)
		}
	}
	return manifest, nil
}

// VerifyArchiveFile stream-verifies an encrypted .nktbak archive file on disk in O(1 MiB) RAM.
func VerifyArchiveFile(ctx context.Context, wallet sdkwallet.Interface, archivePath string) (*Manifest, error) {
	return VerifyArchiveFileForNetwork(ctx, wallet, archivePath, "")
}

// VerifyArchiveFileForNetwork stream-verifies an encrypted .nktbak archive file and enforces expectedNetwork.
func VerifyArchiveFileForNetwork(ctx context.Context, wallet sdkwallet.Interface, archivePath, expectedNetwork string) (*Manifest, error) {
	if _, _, err := VerifyChecksumCardIfPresent(archivePath); err != nil {
		return nil, err
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return VerifyArchiveReaderForNetwork(ctx, wallet, f, expectedNetwork)
}

// RestoreArchiveFile stream-restores an encrypted .nktbak archive file on disk into targetDataDir in O(1 MiB) RAM.
func RestoreArchiveFile(ctx context.Context, wallet sdkwallet.Interface, archivePath, targetDataDir string) (*Manifest, error) {
	return RestoreArchiveFileForNetwork(ctx, wallet, archivePath, targetDataDir, "")
}

// RestoreArchiveFileForNetwork stream-restores an encrypted .nktbak archive file on disk while enforcing expectedNetwork.
func RestoreArchiveFileForNetwork(ctx context.Context, wallet sdkwallet.Interface, archivePath, targetDataDir, expectedNetwork string) (*Manifest, error) {
	if _, _, err := VerifyChecksumCardIfPresent(archivePath); err != nil {
		return nil, err
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return RestoreArchiveReaderForNetwork(ctx, wallet, f, targetDataDir, expectedNetwork)
}

// RestoreArchiveFileWithPassphrase decrypts the embedded Argon2id identity slot onto <targetDataDir>/wallet/identity.json
// (verifying network match first!) and restores the full node state onto a bare-metal machine in one step.
func RestoreArchiveFileWithPassphrase(ctx context.Context, archivePath, targetDataDir, expectedNetwork, passphrase string) (*Manifest, error) {
	if strings.TrimSpace(passphrase) == "" {
		return nil, errors.New("backup: passphrase is required for bare-metal identity restore")
	}
	if _, _, err := VerifyChecksumCardIfPresent(archivePath); err != nil {
		return nil, err
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	hdr, _, hErr := readArchiveEnvelopeHeader(f)
	_ = f.Close()
	if hErr != nil {
		return nil, hErr
	}
	if err := checkBackupNetworkMatch(hdr.Network, expectedNetwork); err != nil {
		return nil, err
	}
	if sentinelNet, hasSentinel, sErr := protocol.ReadDataDirSentinel(targetDataDir); sErr != nil {
		return nil, sErr
	} else if hasSentinel {
		if err := checkBackupNetworkMatch(hdr.Network, sentinelNet); err != nil {
			return nil, err
		}
	}
	if hdr.EncryptedIdentityB64 == "" || hdr.IdentitySaltB64 == "" || hdr.IdentityNonceB64 == "" {
		return nil, errors.New("backup: archive does not contain an encrypted identity slot (create with --include-identity)")
	}
	ct, err := base64.StdEncoding.DecodeString(hdr.EncryptedIdentityB64)
	if err != nil {
		return nil, fmt.Errorf("backup: decode encrypted identity: %w", err)
	}
	salt, err := base64.StdEncoding.DecodeString(hdr.IdentitySaltB64)
	if err != nil || len(salt) != 16 {
		return nil, errors.New("backup: invalid identity salt")
	}
	idNonce, err := base64.StdEncoding.DecodeString(hdr.IdentityNonceB64)
	if err != nil || len(idNonce) != 12 {
		return nil, errors.New("backup: invalid identity nonce")
	}
	kek := argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, 32)
	defer clear(kek)
	blk, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	idGCM, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	aad := []byte("nektar-bak-id-v1|" + protocol.NormalizeNetworkDefault(hdr.Network) + "|" + hdr.IdentityPub)
	plainID, err := idGCM.Open(nil, idNonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("backup: wrong passphrase or tampered identity slot: %w", err)
	}
	defer clear(plainID)
	targetNet := expectedNetwork
	if strings.TrimSpace(targetNet) == "" {
		targetNet = hdr.Network
	}
	normID, err := nwallet.ValidateAndNormalizeIdentityJSON(plainID, protocol.NormalizeNetwork(targetNet) == "main", true)
	if err != nil {
		return nil, err
	}
	defer clear(normID)
	keyDir, err := os.MkdirTemp("", "nektar-restore-key-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(keyDir) }()
	if err := os.MkdirAll(filepath.Join(keyDir, "wallet"), 0o700); err != nil {
		return nil, err
	}
	keyIDPath := filepath.Join(keyDir, "wallet", "identity.json")
	if err := os.WriteFile(keyIDPath, normID, 0o600); err != nil {
		return nil, err
	}
	_ = sysutil.HardenSecretFileACL(keyIDPath)
	port, err := chain.Open(ctx, chain.Config{
		Network:     protocol.NormalizeNetworkDefault(targetNet),
		DataDir:     keyDir,
		WalletMode:  "embedded",
		TestTracker: chain.NewSharedMemoryChain(),
	})
	if err != nil {
		return nil, err
	}
	wIface := port.WalletInterface()
	manifest, rErr := RestoreArchiveFileForNetwork(ctx, wIface, archivePath, targetDataDir, targetNet)
	_ = port.Close()
	if rErr != nil {
		return nil, rErr
	}
	walletDir := filepath.Join(targetDataDir, "wallet")
	if err := os.MkdirAll(walletDir, 0o700); err != nil {
		return nil, err
	}
	idPath := filepath.Join(walletDir, "identity.json")
	if err := os.WriteFile(idPath, normID, 0o600); err != nil {
		return nil, err
	}
	if err := sysutil.HardenSecretFileACL(idPath); err != nil {
		return nil, fmt.Errorf("backup: harden restored identity.json ACL: %w", err)
	}
	return manifest, nil
}

// RestoreArchive verifies an encrypted .nktbak archive end-to-end and atomically restores its SQLite
// databases, spend-guard state, CHIRP/bstore objects, and client-txs into targetDataDir.
func RestoreArchive(ctx context.Context, wallet sdkwallet.Interface, archiveBytes []byte, targetDataDir string) (*Manifest, error) {
	return RestoreArchiveReaderForNetwork(ctx, wallet, bytes.NewReader(archiveBytes), targetDataDir, "")
}

// RestoreArchiveReader stream-restores an encrypted .nktbak archive in O(1 MiB) constant memory.
func RestoreArchiveReader(ctx context.Context, wallet sdkwallet.Interface, r io.Reader, targetDataDir string) (*Manifest, error) {
	return RestoreArchiveReaderForNetwork(ctx, wallet, r, targetDataDir, "")
}

// RestoreArchiveReaderForNetwork stream-restores an encrypted .nktbak archive while enforcing expectedNetwork
// AND any existing <targetDataDir>/NETWORK sentinel before writing a single byte to targetDataDir.
func RestoreArchiveReaderForNetwork(ctx context.Context, wallet sdkwallet.Interface, r io.Reader, targetDataDir, expectedNetwork string) (*Manifest, error) {
	if strings.TrimSpace(targetDataDir) == "" {
		return nil, errors.New("backup: target data directory is required")
	}
	if sentinelNet, hasSentinel, sErr := protocol.ReadDataDirSentinel(targetDataDir); sErr != nil {
		return nil, sErr
	} else if hasSentinel {
		if expectedNetwork == "" {
			expectedNetwork = sentinelNet
		} else if !protocol.NetworksCompatible(expectedNetwork, sentinelNet) {
			return nil, fmt.Errorf("%w: target directory %q is bound to %q, requested %q", protocol.ErrCrossNetworkDataDir, targetDataDir, sentinelNet, expectedNetwork)
		}
	}
	tmpDir, err := os.MkdirTemp("", "nektar-bak-restore-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	manifest, extracted, err := unpackToDir(ctx, wallet, r, tmpDir, expectedNetwork)
	if err != nil {
		return nil, err
	}
	for _, dbName := range archivedSQLiteDBNames {
		staged, ok := extracted[dbName]
		if !ok {
			continue
		}
		if err := sqliteIntegrityCheck(ctx, staged); err != nil {
			return nil, fmt.Errorf("backup: integrity_check failed for %s: %w", dbName, err)
		}
	}

	if err := os.MkdirAll(targetDataDir, 0o700); err != nil {
		return nil, err
	}
	if mNet := protocol.NormalizeNetwork(manifest.Network); mNet == "main" || mNet == "testnet" {
		if err := protocol.VerifyOrInitDataDirSentinel(targetDataDir, mNet); err != nil {
			return nil, err
		}
	}
	allowedTargets := []string{
		"nektar.sqlite",
		"wallet/wallet.sqlite",
		"NETWORK",
		"wallet-mode",
		"wallet-mode.json",
		"headers-pow-cache.bin",
		"topics.json",
		"hub_host/topics.json",
		"hub_host/overlay/index.sqlite",
		"overlay/index.sqlite",
		"spend-guard.json",
	}
	var dynamicTargets []string
	for rel := range extracted {
		if (strings.HasPrefix(rel, "bstore/") ||
			strings.HasPrefix(rel, "chirp/") ||
			strings.HasPrefix(rel, "client-txs/") ||
			strings.HasPrefix(rel, "hub_host/overlay/pebble/") ||
			strings.HasPrefix(rel, "hub_host/overlay/blobs/") ||
			strings.HasPrefix(rel, "hub_host/state/") ||
			strings.HasPrefix(rel, "overlay/pebble/") ||
			strings.HasPrefix(rel, "overlay/blobs/") ||
			strings.HasPrefix(rel, "state/") ||
			strings.HasPrefix(rel, "hub_modules/")) &&
			!strings.Contains(rel, "..") && !strings.HasPrefix(rel, "/") {
			dynamicTargets = append(dynamicTargets, rel)
		}
	}
	sort.Strings(dynamicTargets)
	allowedTargets = append(allowedTargets, dynamicTargets...)

	for _, rel := range allowedTargets {
		staged, ok := extracted[rel]
		if !ok {
			continue
		}
		dst := filepath.Join(targetDataDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		// LightBSV overlay-engine storage.md invariant: never truncate a live monotonic payments.jsonl
		// or unsettleable.jsonl ledger back to an older checkpoint if the target file already contains more bytes.
		if (strings.HasPrefix(rel, "hub_host/state/") || strings.HasPrefix(rel, "state/") || strings.HasPrefix(rel, "hub_modules/")) &&
			(strings.HasSuffix(rel, "/payments.jsonl") || strings.HasSuffix(rel, "/unsettleable.jsonl")) {
			if liveInfo, lErr := os.Stat(dst); lErr == nil && !liveInfo.IsDir() {
				if stagedInfo, sErr := os.Stat(staged); sErr == nil && liveInfo.Size() >= stagedInfo.Size() {
					continue
				}
			}
		}
		if err := atomicCopyFromStaged(staged, dst, 0o600); err != nil {
			return nil, fmt.Errorf("backup: write %s: %w", rel, err)
		}
		_ = sysutil.HardenSecretFileACL(dst)
		if strings.HasSuffix(rel, ".sqlite") {
			_ = os.Remove(dst + "-wal")
			_ = os.Remove(dst + "-shm")
		}
	}
	return manifest, nil
}

func vacuumSQLiteFileInto(ctx context.Context, srcPath, dstPath string) error {
	_ = os.Remove(dstPath)
	db, err := sql.Open("sqlite", srcPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	escaped := strings.ReplaceAll(dstPath, "'", "''")
	_, err = db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped))
	return err
}

func copyFileStream(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	_, cErr := io.CopyBuffer(out, in, buf)
	clErr := out.Close()
	if cErr != nil {
		return cErr
	}
	return clErr
}

func sqliteIntegrityCheck(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer db.Close()
	var res string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&res); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(res), "ok") {
		return fmt.Errorf("quick_check returned %q", res)
	}
	return nil
}

func atomicCopyFromStaged(stagedPath, dst string, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".restore-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	in, oErr := os.Open(stagedPath)
	if oErr != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return oErr
	}
	buf := make([]byte, 64<<10)
	_, wErr := io.CopyBuffer(f, in, buf)
	_ = in.Close()
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(tmp)
		if wErr != nil {
			return wErr
		}
		if sErr != nil {
			return sErr
		}
		return cErr
	}
	_ = os.Chmod(tmp, perm)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
