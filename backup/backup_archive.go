package backup

import (
	"archive/tar"
	"context"
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/klauspost/compress/zstd"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
	"golang.org/x/crypto/argon2"
	"io"
	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type stagedMember struct {
	name string
	path string
	size int64
}

// CreateEncryptedArchive snapshots live SQLite state via VACUUM INTO, streams tar -> zstd -> 1 MiB chunked AES-256-GCM
// into a temporary file on disk, and returns the resulting archive bytes and Manifest.
func CreateEncryptedArchive(ctx context.Context, db *store.DB, port *chain.Port, dataDir string) ([]byte, *Manifest, error) {
	tmpOut, err := os.CreateTemp("", "nektar-bak-mem-*.nktbak")
	if err != nil {
		return nil, nil, err
	}
	tmpPath := tmpOut.Name()
	_ = tmpOut.Close()
	defer os.Remove(tmpPath)

	manifest, _, _, err := CreateEncryptedArchiveToFile(ctx, db, port, dataDir, tmpPath)
	if err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, nil, err
	}
	return raw, manifest, nil
}

// CreateEncryptedArchiveToFile snapshots nektar.sqlite, wallet/wallet.sqlite, workflows.sqlite, hub.sqlite,
// spend-guard.json, chirp/*, and client-txs/* using O(1 MiB) constant memory via streamed tar -> zstd -> chunked AES-256-GCM.
func CreateEncryptedArchiveToFile(
	ctx context.Context,
	db *store.DB,
	port *chain.Port,
	dataDir string,
	dstPath string,
) (*Manifest, int64, string, error) {
	if db == nil || port == nil || port.WalletInterface() == nil {
		return nil, 0, "", errors.New("backup: db, chain port, and wallet interface are required")
	}
	tmpDir, err := os.MkdirTemp(backupStagingParent(dataDir), "nektar-bak-stage-*")
	if err != nil {
		return nil, 0, "", fmt.Errorf("backup: create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	now := time.Now().UTC().Unix()
	schemaVer, _ := db.UserVersion() //nolint:contextcheck // store.DB.UserVersion does not accept context.Context
	manifest := &Manifest{
		Version:       archiveVersion,
		Network:       port.Network(),
		IdentityPub:   port.IdentityPubHex(),
		WalletMode:    port.WalletMode(),
		SchemaVersion: schemaVer,
		CreatedAt:     now,
		Files:         make(map[string]FileChecksum),
	}

	var members []stagedMember
	addStaged := func(arcName, diskPath string) error {
		fi, sErr := os.Stat(diskPath)
		if sErr != nil {
			return sErr
		}
		members = append(members, stagedMember{name: arcName, path: diskPath, size: fi.Size()})
		return nil
	}

	// 1. Atomic WAL-safe snapshot of nektar.sqlite (fast checkpoint-copy with VACUUM INTO fallback).
	nektarSnap := filepath.Join(tmpDir, "nektar.sqlite")
	if err := db.SnapshotFastInto(ctx, nektarSnap); err != nil {
		return nil, 0, "", fmt.Errorf("backup: snapshot nektar.sqlite: %w", err)
	}
	if err := addStaged("nektar.sqlite", nektarSnap); err != nil {
		return nil, 0, "", err
	}

	// 2. Atomic WAL-safe snapshot of embedded wallet/wallet.sqlite (NEVER raw identity.json).
	if eng := port.Engine(); eng != nil {
		walletSnap := filepath.Join(tmpDir, "wallet.sqlite")
		if err := eng.SnapshotTo(ctx, walletSnap); err != nil {
			return nil, 0, "", fmt.Errorf("backup: snapshot wallet.sqlite: %w", err)
		}
		if err := addStaged("wallet/wallet.sqlite", walletSnap); err != nil {
			return nil, 0, "", err
		}
	}

	// 3. Optional NETWORK sentinel, wallet-mode.json, headers-pow-cache.bin, spend-guard.json, bstore/*, chirp/*, hub_host/*, and client-txs/*.
	if err := stageOptionalDataDirFiles(ctx, dataDir, tmpDir, addStaged); err != nil {
		return nil, 0, "", err
	}

	// Stream all staged members once through inline SHA-256 -> tar -> parallel zstd -> chunked AES-256-GCM,
	// emitting manifest.json as the final tar entry so large SQLite snapshots are never read twice.
	outSize, outHash, err := writeEncryptedArchiveFile(ctx, port.WalletInterface(), manifest, members, now, dstPath, dataDir, "")
	if err != nil {
		return nil, 0, "", err
	}
	return manifest, outSize, outHash, nil
}

// CreateEncryptedArchiveToFileWithPassphrase creates a .nktbak archive that additionally seals
// wallet/identity.json in an Argon2id-derived AES-256-GCM slot bound to manifest.Network, enabling
// single-command bare-metal disaster recovery onto a fresh machine without pre-copying identity.json.
func CreateEncryptedArchiveToFileWithPassphrase(
	ctx context.Context,
	db *store.DB,
	port *chain.Port,
	dataDir string,
	dstPath string,
	passphrase string,
) (*Manifest, int64, string, error) {
	if strings.TrimSpace(passphrase) == "" {
		return CreateEncryptedArchiveToFile(ctx, db, port, dataDir, dstPath)
	}
	if db == nil || port == nil || port.WalletInterface() == nil {
		return nil, 0, "", errors.New("backup: db, chain port, and wallet interface are required")
	}
	tmpDir, err := os.MkdirTemp(backupStagingParent(dataDir), "nektar-bak-stage-*")
	if err != nil {
		return nil, 0, "", fmt.Errorf("backup: create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	now := time.Now().UTC().Unix()
	schemaVer, _ := db.UserVersion() //nolint:contextcheck // store.DB.UserVersion does not accept context.Context
	manifest := &Manifest{
		Version:       archiveVersion,
		Network:       port.Network(),
		IdentityPub:   port.IdentityPubHex(),
		WalletMode:    port.WalletMode(),
		SchemaVersion: schemaVer,
		CreatedAt:     now,
		Files:         make(map[string]FileChecksum),
	}
	var members []stagedMember
	addStaged := func(arcName, diskPath string) error {
		fi, sErr := os.Stat(diskPath)
		if sErr != nil {
			return sErr
		}
		members = append(members, stagedMember{name: arcName, path: diskPath, size: fi.Size()})
		return nil
	}
	nektarSnap := filepath.Join(tmpDir, "nektar.sqlite")
	if err := db.SnapshotFastInto(ctx, nektarSnap); err != nil {
		return nil, 0, "", fmt.Errorf("backup: snapshot nektar.sqlite: %w", err)
	}
	if err := addStaged("nektar.sqlite", nektarSnap); err != nil {
		return nil, 0, "", err
	}
	if eng := port.Engine(); eng != nil {
		walletSnap := filepath.Join(tmpDir, "wallet.sqlite")
		if err := eng.SnapshotTo(ctx, walletSnap); err != nil {
			return nil, 0, "", fmt.Errorf("backup: snapshot wallet.sqlite: %w", err)
		}
		if err := addStaged("wallet/wallet.sqlite", walletSnap); err != nil {
			return nil, 0, "", err
		}
	}
	if err := stageOptionalDataDirFiles(ctx, dataDir, tmpDir, addStaged); err != nil {
		return nil, 0, "", err
	}
	outSize, outHash, err := writeEncryptedArchiveFile(ctx, port.WalletInterface(), manifest, members, now, dstPath, dataDir, passphrase)
	if err != nil {
		return nil, 0, "", err
	}
	return manifest, outSize, outHash, nil
}

func stageOptionalDataDirFiles(
	ctx context.Context,
	dataDir, tmpDir string,
	addStaged func(arcName, diskPath string) error,
) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	if err := stageAuxSQLiteDBs(ctx, dataDir, tmpDir, addStaged); err != nil {
		return err
	}
	if err := stageSpendGuardFile(dataDir, tmpDir, addStaged); err != nil {
		return err
	}
	return stageSubdirFiles(ctx, dataDir, tmpDir, []string{
		"bstore",
		"chirp",
		"client-txs",
		"hub_host/overlay/pebble",
		"hub_host/overlay/blobs",
		"hub_host/state",
		"overlay/pebble",
		"overlay/blobs",
		"state",
		"hub_modules",
	}, addStaged)
}

func stageAuxSQLiteDBs(ctx context.Context, dataDir, tmpDir string, addStaged func(arcName, diskPath string) error) error {
	for _, auxDB := range []string{"hub_host/overlay/index.sqlite", "overlay/index.sqlite"} {
		srcDB := filepath.Join(dataDir, filepath.FromSlash(auxDB))
		fi, sErr := os.Stat(srcDB)
		if sErr != nil || fi.IsDir() || fi.Size() == 0 {
			continue
		}
		snapPath := filepath.Join(tmpDir, filepath.FromSlash(auxDB))
		if mErr := os.MkdirAll(filepath.Dir(snapPath), 0o700); mErr != nil {
			return mErr
		}
		if vErr := vacuumSQLiteFileInto(ctx, srcDB, snapPath); vErr != nil {
			return fmt.Errorf("backup: snapshot %s: %w", auxDB, vErr)
		}
		if err := addStaged(auxDB, snapPath); err != nil {
			return err
		}
	}
	return nil
}

func stageSpendGuardFile(dataDir, tmpDir string, addStaged func(arcName, diskPath string) error) error {
	for _, name := range []string{"NETWORK", "wallet-mode", "wallet-mode.json", "headers-pow-cache.bin", "spend-guard.json", "topics.json", "hub_host/topics.json"} {
		srcPath := filepath.Join(dataDir, filepath.FromSlash(name))
		if fi, sErr := os.Stat(srcPath); sErr == nil && !fi.IsDir() && fi.Size() > 0 {
			dstCopy := filepath.Join(tmpDir, filepath.FromSlash(name))
			if mErr := os.MkdirAll(filepath.Dir(dstCopy), 0o700); mErr != nil {
				return mErr
			}
			if copyFileStream(srcPath, dstCopy) == nil {
				if err := addStaged(name, dstCopy); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func stageSubdirFiles(ctx context.Context, dataDir, tmpDir string, prefixes []string, addStaged func(arcName, diskPath string) error) error {
	for _, dirPrefix := range prefixes {
		subRoot := filepath.Join(dataDir, dirPrefix)
		info, statErr := os.Stat(subRoot)
		if statErr != nil || !info.IsDir() {
			continue
		}
		relPaths, wErr := collectSubdirRelPaths(dataDir, subRoot, dirPrefix)
		if wErr != nil {
			return fmt.Errorf("backup: walk %s dir: %w", dirPrefix, wErr)
		}
		for _, relSlash := range relPaths {
			if strings.HasSuffix(relSlash, "-wal") || strings.HasSuffix(relSlash, "-shm") || strings.HasSuffix(relSlash, "-journal") || filepath.Base(relSlash) == "LOCK" {
				continue
			}
			srcFile := filepath.Join(dataDir, filepath.FromSlash(relSlash))
			if strings.HasSuffix(relSlash, ".sqlite") {
				dstCopy := filepath.Join(tmpDir, filepath.FromSlash(relSlash))
				if mErr := os.MkdirAll(filepath.Dir(dstCopy), 0o700); mErr != nil {
					return mErr
				}
				if vErr := vacuumSQLiteFileInto(ctx, srcFile, dstCopy); vErr != nil {
					return fmt.Errorf("backup: snapshot %s: %w", relSlash, vErr)
				}
				if err := addStaged(relSlash, dstCopy); err != nil {
					return err
				}
				continue
			}
			// Immutable content-addressed blobs (bstore, chirp, overlay/blobs) stream directly
			// from dataDir without duplicating gigabytes onto staging disk or /tmp tmpfs.
			if dirPrefix == "bstore" || dirPrefix == "chirp" || dirPrefix == "overlay/blobs" || dirPrefix == "hub_host/overlay/blobs" {
				if err := addStaged(relSlash, srcFile); err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					return err
				}
				continue
			}
			dstCopy := filepath.Join(tmpDir, filepath.FromSlash(relSlash))
			if mErr := os.MkdirAll(filepath.Dir(dstCopy), 0o700); mErr != nil {
				return mErr
			}
			if cErr := copyFileStream(srcFile, dstCopy); cErr != nil {
				if errors.Is(cErr, os.ErrNotExist) {
					continue
				}
				return fmt.Errorf("backup: stage %s: %w", relSlash, cErr)
			}
			if err := addStaged(relSlash, dstCopy); err != nil {
				return err
			}
		}
	}
	return nil
}

func collectSubdirRelPaths(dataDir, subRoot, dirPrefix string) ([]string, error) {
	var relPaths []string
	err := filepath.WalkDir(subRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, rErr := filepath.Rel(dataDir, p)
		if rErr != nil {
			return rErr
		}
		relSlash := filepath.ToSlash(rel)
		if !strings.HasPrefix(relSlash, dirPrefix+"/") || strings.Contains(relSlash, "..") {
			return nil
		}
		base := filepath.Base(p)
		if strings.HasSuffix(base, ".lock") || strings.HasSuffix(base, ".tmp") {
			return nil
		}
		relPaths = append(relPaths, relSlash)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(relPaths)
	return relPaths, nil
}

func writeEncryptedArchiveFile(
	ctx context.Context,
	wallet sdkwallet.Interface,
	manifest *Manifest,
	members []stagedMember,
	now int64,
	dstPath string,
	dataDir string,
	passphrase string,
) (int64, string, error) {
	// Envelope encryption: random 32-byte AES-256-GCM DEK wrapped with BRC-42 wallet.Encrypt (self).
	dek := make([]byte, 32)
	if _, err := crand.Read(dek); err != nil {
		return 0, "", fmt.Errorf("backup: generate DEK: %w", err)
	}
	defer clear(dek)

	baseNonce := make([]byte, 12)
	if _, err := crand.Read(baseNonce); err != nil {
		return 0, "", fmt.Errorf("backup: generate nonce: %w", err)
	}

	wrapRes, err := wallet.Encrypt(ctx, sdkwallet.EncryptArgs{
		ProtocolID:   backupProtocol,
		KeyID:        backupKeyID,
		Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
		Plaintext:    dek,
	}, chain.Originator)
	if err != nil || wrapRes == nil || len(wrapRes.Ciphertext) == 0 {
		return 0, "", fmt.Errorf("backup: wallet BRC-42 wrap DEK: %w", err)
	}

	envHdr := EnvelopeHeader{
		Version:       archiveVersion,
		Network:       manifest.Network,
		IdentityPub:   manifest.IdentityPub,
		WalletMode:    manifest.WalletMode,
		SchemaVersion: manifest.SchemaVersion,
		CreatedAt:     manifest.CreatedAt,
		KDF:           "brc42-self-v1",
		Cipher:        cipherChunkedGCM1M,
		Compression:   "zstd",
		WrappedDEKB64: base64.StdEncoding.EncodeToString(wrapRes.Ciphertext),
		NonceB64:      base64.StdEncoding.EncodeToString(baseNonce),
	}
	if strings.TrimSpace(passphrase) != "" {
		if strings.TrimSpace(dataDir) == "" {
			return 0, "", errors.New("backup: dataDir is required when sealing identity with passphrase")
		}
		idPath := filepath.Join(dataDir, "wallet", "identity.json")
		rawID, rErr := os.ReadFile(idPath)
		if rErr != nil {
			return 0, "", fmt.Errorf("backup: read %s for bare-metal passphrase slot: %w", idPath, rErr)
		}
		defer clear(rawID)
		normID, vErr := nwallet.ValidateAndNormalizeIdentityJSON(rawID, core.NormalizeNetwork(manifest.Network) == "main", false)
		if vErr != nil {
			return 0, "", vErr
		}
		defer clear(normID)
		salt := make([]byte, 16)
		idNonce := make([]byte, 12)
		if _, err := crand.Read(salt); err != nil {
			return 0, "", err
		}
		if _, err := crand.Read(idNonce); err != nil {
			return 0, "", err
		}
		kek := argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, 32)
		defer clear(kek)
		idBlk, cErr := aes.NewCipher(kek)
		if cErr != nil {
			return 0, "", cErr
		}
		idGCM, gErr := cipher.NewGCM(idBlk)
		if gErr != nil {
			return 0, "", gErr
		}
		aad := []byte("nektar-bak-id-v1|" + core.NormalizeNetworkDefault(manifest.Network) + "|" + manifest.IdentityPub)
		ctID := idGCM.Seal(nil, idNonce, normID, aad)
		envHdr.EncryptedIdentityB64 = base64.StdEncoding.EncodeToString(ctID)
		envHdr.IdentitySaltB64 = base64.StdEncoding.EncodeToString(salt)
		envHdr.IdentityNonceB64 = base64.StdEncoding.EncodeToString(idNonce)
	}
	hdrJSON, err := json.Marshal(envHdr)
	if err != nil {
		return 0, "", err
	}

	blk, err := aes.NewCipher(dek)
	if err != nil {
		return 0, "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return 0, "", err
	}

	outFile, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, "", err
	}
	outHasher := sha256.New()
	var outSize int64
	outWriter := io.MultiWriter(outFile, outHasher, &byteCounter{n: &outSize})

	if err := writeArchivePreamble(outWriter, hdrJSON); err != nil {
		_ = outFile.Close()
		return 0, "", err
	}
	if err := streamTarMembersEncrypted(outWriter, gcm, baseNonce, hdrJSON, manifest, members, now); err != nil {
		_ = outFile.Close()
		return 0, "", err
	}
	if err := outFile.Sync(); err != nil {
		_ = outFile.Close()
		return 0, "", err
	}
	if err := outFile.Close(); err != nil {
		return 0, "", err
	}
	return outSize, hex.EncodeToString(outHasher.Sum(nil)), nil
}

func writeArchivePreamble(outWriter io.Writer, hdrJSON []byte) error {
	if _, err := outWriter.Write([]byte(archiveMagic)); err != nil {
		return err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(hdrJSON)))
	if _, err := outWriter.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := outWriter.Write(hdrJSON)
	return err
}

func streamTarMembersEncrypted(
	outWriter io.Writer,
	gcm cipher.AEAD,
	baseNonce, hdrJSON []byte,
	manifest *Manifest,
	members []stagedMember,
	now int64,
) error {
	encWriter := newChunkedGCMWriter(outWriter, gcm, baseNonce, hdrJSON)
	zw, err := zstd.NewWriter(
		encWriter,
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithEncoderConcurrency(runtime.NumCPU()),
	)
	if err != nil {
		return fmt.Errorf("backup: zstd writer: %w", err)
	}
	tw := tar.NewWriter(zw)
	copyBuf := make([]byte, 256<<10)
	for _, m := range members {
		cs, err := writeTarMemberAndHash(tw, m, now, copyBuf)
		if err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return err
		}
		manifest.Files[m.name] = cs
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return err
	}
	if err := writeTarBytes(tw, "manifest.json", manifestBytes, now); err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return err
	}
	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return encWriter.Close()
}

func writeTarMemberAndHash(tw *tar.Writer, m stagedMember, now int64, copyBuf []byte) (FileChecksum, error) {
	hdr := &tar.Header{
		Name:    m.name,
		Mode:    0o600,
		Size:    m.size,
		ModTime: time.Unix(now, 0).UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return FileChecksum{}, err
	}
	f, err := os.Open(m.path)
	if err != nil {
		return FileChecksum{}, err
	}
	defer f.Close()
	h := sha256.New()
	written, err := io.CopyBuffer(io.MultiWriter(tw, h), io.LimitReader(f, m.size), copyBuf)
	if err != nil {
		return FileChecksum{}, err
	}
	if written != m.size {
		return FileChecksum{}, fmt.Errorf("backup: short read staging %s (%d/%d bytes)", m.name, written, m.size)
	}
	return FileChecksum{
		Size:   written,
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func writeTarBytes(tw *tar.Writer, name string, data []byte, now int64) error {
	hdr := &tar.Header{
		Name:    name,
		Mode:    0o600,
		Size:    int64(len(data)),
		ModTime: time.Unix(now, 0).UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

type byteCounter struct {
	n *int64
}

func (c *byteCounter) Write(p []byte) (int, error) {
	*c.n += int64(len(p))
	return len(p), nil
}

func deriveChunkNonce(baseNonce []byte, chunkIdx uint64) [12]byte {
	var n [12]byte
	copy(n[:], baseNonce)
	tail := binary.BigEndian.Uint64(n[4:12]) ^ chunkIdx
	binary.BigEndian.PutUint64(n[4:12], tail)
	return n
}

func buildChunkAAD(hdrJSON []byte, chunkIdx uint64, final bool) []byte {
	aad := make([]byte, len(hdrJSON)+9)
	copy(aad, hdrJSON)
	binary.BigEndian.PutUint64(aad[len(hdrJSON):len(hdrJSON)+8], chunkIdx)
	if final {
		aad[len(hdrJSON)+8] = 1
	}
	return aad
}

type chunkedGCMWriter struct {
	dst       io.Writer
	gcm       cipher.AEAD
	baseNonce []byte
	hdrJSON   []byte
	buf       []byte
	chunkIdx  uint64
	closed    bool
}

func newChunkedGCMWriter(dst io.Writer, gcm cipher.AEAD, baseNonce, hdrJSON []byte) *chunkedGCMWriter {
	return &chunkedGCMWriter{
		dst:       dst,
		gcm:       gcm,
		baseNonce: append([]byte(nil), baseNonce...),
		hdrJSON:   hdrJSON,
		buf:       make([]byte, 0, aeadChunkSize),
	}
}

func (w *chunkedGCMWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("backup: write to closed chunked AEAD writer")
	}
	total := len(p)
	for len(p) > 0 {
		space := aeadChunkSize - len(w.buf)
		if len(p) < space {
			w.buf = append(w.buf, p...)
			break
		}
		// Keep at least 1 byte or emit non-final full frame when more bytes follow; if exact fit, wait until next Write or Close so Close marks final=true!
		if len(p) == space {
			w.buf = append(w.buf, p...)
			break
		}
		w.buf = append(w.buf, p[:space]...)
		p = p[space:]
		if err := w.flushChunk(false); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (w *chunkedGCMWriter) flushChunk(final bool) error {
	nonce := deriveChunkNonce(w.baseNonce, w.chunkIdx)
	aad := buildChunkAAD(w.hdrJSON, w.chunkIdx, final)
	ct := w.gcm.Seal(nil, nonce[:], w.buf, aad)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
	if _, err := w.dst.Write(lenBuf[:]); err != nil {
		return err
	}
	if _, err := w.dst.Write(ct); err != nil {
		return err
	}
	w.buf = w.buf[:0]
	w.chunkIdx++
	return nil
}

func (w *chunkedGCMWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return w.flushChunk(true)
}

type chunkedGCMReader struct {
	src       io.Reader
	gcm       cipher.AEAD
	baseNonce []byte
	hdrJSON   []byte
	plainBuf  []byte
	chunkIdx  uint64
	sawFinal  bool
}

func newChunkedGCMReader(src io.Reader, gcm cipher.AEAD, baseNonce, hdrJSON []byte) *chunkedGCMReader {
	return &chunkedGCMReader{
		src:       src,
		gcm:       gcm,
		baseNonce: append([]byte(nil), baseNonce...),
		hdrJSON:   hdrJSON,
	}
}

func (r *chunkedGCMReader) Read(p []byte) (int, error) {
	for len(r.plainBuf) == 0 {
		if r.sawFinal {
			return 0, io.EOF
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(r.src, lenBuf[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, errors.New("backup: truncated archive (missing final AEAD chunk)")
			}
			return 0, err
		}
		frameLen := binary.BigEndian.Uint32(lenBuf[:])
		if frameLen < uint32(r.gcm.Overhead()) || frameLen > uint32(aeadChunkSize+r.gcm.Overhead()+64) {
			return 0, fmt.Errorf("backup: invalid AEAD frame length %d", frameLen)
		}
		ct := make([]byte, frameLen)
		if _, err := io.ReadFull(r.src, ct); err != nil {
			return 0, fmt.Errorf("backup: truncated AEAD frame: %w", err)
		}
		nonce := deriveChunkNonce(r.baseNonce, r.chunkIdx)
		// Try non-final AAD first, or final AAD if this is the final chunk.
		pt, err := r.gcm.Open(nil, nonce[:], ct, buildChunkAAD(r.hdrJSON, r.chunkIdx, false))
		if err != nil {
			ptFinal, fErr := r.gcm.Open(nil, nonce[:], ct, buildChunkAAD(r.hdrJSON, r.chunkIdx, true))
			if fErr != nil {
				return 0, fmt.Errorf("backup: AES-256-GCM authentication failed on chunk %d (tampered or wrong key): %w", r.chunkIdx, fErr)
			}
			var extra [1]byte
			if nExtra, _ := r.src.Read(extra[:]); nExtra > 0 {
				return 0, errors.New("backup: unexpected trailing data after final AEAD chunk")
			}
			pt = ptFinal
			r.sawFinal = true
		}
		r.chunkIdx++
		r.plainBuf = pt
	}
	n := copy(p, r.plainBuf)
	r.plainBuf = r.plainBuf[n:]
	return n, nil
}
