package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

const (
	archiveMagic          = "NKTBAK02"
	archiveVersion        = 2
	aeadChunkSize         = 1 << 20 // 1 MiB constant-RAM streaming AEAD frame size (ARCH-F10)
	cipherChunkedGCM1M    = "aes-256-gcm-chunked-1m"
	DefaultBackupInterval = 6 * time.Hour
	DefaultBackupKeep     = 14
	backupStatusKVKey     = "backup_last_status_v1"
	backupConfigKVKey     = "backup_config_v1"
)

// PersistedConfig stores operator-configured local encrypted backup settings in SQLite KV
// so backups enabled via the Settings UI survive daemon restarts without requiring env vars.
type PersistedConfig struct {
	Dir         string `json:"dir,omitempty"`
	IntervalSec int64  `json:"intervalSec,omitempty"`
	Keep        int    `json:"keep,omitempty"`
}

// LoadPersistedConfig loads saved backup settings from SQLite KV.
func LoadPersistedConfig(db *store.DB) (PersistedConfig, bool) {
	if db == nil {
		return PersistedConfig{}, false
	}
	var cfg PersistedConfig
	ok, err := db.GetJSON(backupConfigKVKey, &cfg)
	if err != nil || !ok || strings.TrimSpace(cfg.Dir) == "" {
		return PersistedConfig{}, false
	}
	return cfg, true
}

// SavePersistedConfig persists operator-configured backup settings into SQLite KV.
func SavePersistedConfig(db *store.DB, cfg PersistedConfig) error {
	if db == nil {
		return nil
	}
	return db.SetJSON(backupConfigKVKey, cfg)
}

var (
	backupProtocol = sdkwallet.Protocol{
		SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
		Protocol:      "nektar backup",
	}
	backupKeyID = "state-v1"
)

// EnvelopeHeader is the authenticated plaintext header (AAD) of every .nktbak encrypted archive.
type EnvelopeHeader struct {
	Version              int    `json:"version"`
	Network              string `json:"network"`
	IdentityPub          string `json:"identityPub"`
	WalletMode           string `json:"walletMode"`
	SchemaVersion        int    `json:"schemaVersion"`
	CreatedAt            int64  `json:"createdAt"`
	KDF                  string `json:"kdf"`
	Cipher               string `json:"cipher"`
	Compression          string `json:"compression"`
	WrappedDEKB64        string `json:"wrappedDekB64"`
	NonceB64             string `json:"nonceB64"`
	EncryptedIdentityB64 string `json:"encryptedIdentityB64,omitempty"`
	IdentitySaltB64      string `json:"identitySaltB64,omitempty"`
	IdentityNonceB64     string `json:"identityNonceB64,omitempty"`
}

// FileChecksum records expected byte length and SHA-256 digest of an archived state file.
type FileChecksum struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is stored inside the encrypted tar archive and cross-checked during Verify and Restore.
type Manifest struct {
	Version       int                     `json:"version"`
	Network       string                  `json:"network"`
	IdentityPub   string                  `json:"identityPub"`
	WalletMode    string                  `json:"walletMode"`
	SchemaVersion int                     `json:"schemaVersion"`
	CreatedAt     int64                   `json:"createdAt"`
	Files         map[string]FileChecksum `json:"files"`
}

// Result describes one completed encrypted backup snapshot.
type Result struct {
	ArchiveName string   `json:"archiveName"`
	Location    string   `json:"location"`
	SizeBytes   int64    `json:"sizeBytes"`
	SHA256      string   `json:"sha256"`
	CreatedAt   int64    `json:"createdAt"`
	Pruned      int      `json:"pruned"`
	Manifest    Manifest `json:"manifest"`
}

// Status captures operational telemetry for nektar doctor, /state, /v1/metrics, and nektar backup status.
type Status struct {
	Configured         bool   `json:"configured"`
	Target             string `json:"target,omitempty"`
	IntervalSec        int64  `json:"intervalSec,omitempty"`
	Keep               int    `json:"keep,omitempty"`
	LastBackupAt       int64  `json:"lastBackupAt,omitempty"`
	LastArchive        string `json:"lastArchive,omitempty"`
	LastLocation       string `json:"lastLocation,omitempty"`
	LastSizeBytes      int64  `json:"lastSizeBytes,omitempty"`
	LastSHA256         string `json:"lastSha256,omitempty"`
	LastError          string `json:"lastError,omitempty"`
	TotalBackups       int64  `json:"totalBackups"`
	WalletMode         string `json:"walletMode,omitempty"`
	IdentityBackupHint string `json:"identityBackupHint,omitempty"`
}

// Config configures the encrypted automated state backup Manager.
type Config struct {
	DB           *store.DB
	Port         *chain.Port
	DataDir      string
	Sink         Sink
	Interval     time.Duration
	StartupDelay time.Duration
	Keep         int
	OnComplete   func(Status)
}

// Manager runs WAL-safe SQLite snapshots compressed with zstd and envelope-encrypted with BRC-42/AES-256-GCM.
type Manager struct {
	cfg Config

	mu     sync.Mutex
	status Status

	startMu     sync.Mutex
	started     bool
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	urgentMu    sync.Mutex
	urgentTimer *time.Timer
}

// ParseIntervalEnv reads NEKTAR_BACKUP_INTERVAL (Go duration e.g. "6h" or integer seconds).
func ParseIntervalEnv(raw string) time.Duration {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultBackupInterval
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d
	}
	if sec, err := strconv.ParseInt(s, 10, 64); err == nil && sec > 0 {
		return time.Duration(sec) * time.Second
	}
	return DefaultBackupInterval
}

// ParseKeepEnv reads NEKTAR_BACKUP_KEEP (default 14).
func ParseKeepEnv(raw string) int {
	if v, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && v > 0 {
		return v
	}
	return DefaultBackupKeep
}

// NewManager creates an encrypted state backup Manager.
func NewManager(cfg Config) *Manager {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultBackupInterval
	}
	if cfg.Keep <= 0 {
		cfg.Keep = DefaultBackupKeep
	}
	if cfg.StartupDelay == 0 {
		cfg.StartupDelay = 2 * time.Minute
	}
	walletMode := ""
	if cfg.Port != nil {
		walletMode = cfg.Port.WalletMode()
	}
	st := Status{
		Configured:  cfg.Sink != nil,
		IntervalSec: int64(cfg.Interval.Seconds()),
		Keep:        cfg.Keep,
		WalletMode:  walletMode,
	}
	if cfg.Sink != nil {
		st.Target = cfg.Sink.Name()
	}
	if walletMode == "embedded" {
		st.IdentityBackupHint = "Keep a separate offline backup of wallet/identity.json — archives are BRC-42 encrypted to your wallet root identity and intentionally exclude raw private keys."
	}
	if cfg.DB != nil {
		var saved Status
		if ok, err := cfg.DB.GetJSON(backupStatusKVKey, &saved); err == nil && ok {
			st.LastBackupAt = saved.LastBackupAt
			st.LastArchive = saved.LastArchive
			st.LastLocation = saved.LastLocation
			st.LastSizeBytes = saved.LastSizeBytes
			st.LastSHA256 = saved.LastSHA256
			st.TotalBackups = saved.TotalBackups
		}
	}
	return &Manager{cfg: cfg, status: st}
}

// Start launches the scheduled background backup loop when a Sink is configured.
func (m *Manager) Start(ctx context.Context) {
	if m == nil {
		return
	}
	m.mu.Lock()
	hasSink := m.cfg.Sink != nil
	delay := max(m.cfg.StartupDelay, 0)
	interval := m.cfg.Interval
	m.mu.Unlock()
	if !hasSink {
		return
	}
	if interval <= 0 {
		interval = DefaultBackupInterval
	}
	m.startMu.Lock()
	if m.started {
		m.startMu.Unlock()
		return
	}
	m.started = true
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.startMu.Unlock()

	m.wg.Go(func() {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-runCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		_, _ = m.BackupNow(runCtx)

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_, _ = m.BackupNow(runCtx)
			}
		}
	})
}

// ConfigureLocalDir sets (or updates) a local encrypted backup directory at runtime,
// persists it into SQLite KV so it survives restarts without env vars, and starts scheduled backups.
func (m *Manager) ConfigureLocalDir(ctx context.Context, dir string, interval time.Duration, keep int) (Status, error) {
	if m == nil {
		return Status{}, errors.New("backup: manager unavailable")
	}
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		if strings.TrimSpace(m.cfg.DataDir) == "" {
			return Status{}, errors.New("backup: backup directory is required")
		}
		cleanDir = filepath.Join(m.cfg.DataDir, "backups")
	}
	sink, err := NewLocalDirSink(cleanDir)
	if err != nil {
		return Status{}, err
	}
	m.mu.Lock()
	m.cfg.Sink = sink
	if interval > 0 {
		m.cfg.Interval = interval
	}
	if keep > 0 {
		m.cfg.Keep = keep
	}
	effInterval := m.cfg.Interval
	if effInterval <= 0 {
		effInterval = DefaultBackupInterval
	}
	effKeep := m.cfg.Keep
	if effKeep <= 0 {
		effKeep = DefaultBackupKeep
	}
	m.status.Configured = true
	m.status.Target = sink.Name()
	m.status.IntervalSec = int64(effInterval.Seconds())
	m.status.Keep = effKeep
	m.status.LastError = ""
	stCopy := m.status
	db := m.cfg.DB
	m.mu.Unlock()

	if db != nil {
		if pErr := SavePersistedConfig(db, PersistedConfig{
			Dir:         sink.Dir,
			IntervalSec: int64(effInterval.Seconds()),
			Keep:        effKeep,
		}); pErr != nil {
			return stCopy, fmt.Errorf("backup: persist config: %w", pErr)
		}
	}
	if ctx != nil {
		m.Start(ctx)
	}
	return stCopy, nil
}

// DefaultOnlyMeBackupDebounce is the coalesced delay after a Level >= 80 ("Only Me") vault commit
// before running an automated WAL-safe NKTBAK02 backup when a Sink is configured.
const DefaultOnlyMeBackupDebounce = 60 * time.Second

// NotifyUrgentCommit schedules a debounced encrypted backup snapshot after high-value commits
// (such as Level >= 80 "Only Me" vault fragments siphoned off disk) when a backup Sink is configured.
func (m *Manager) NotifyUrgentCommit(ctx context.Context, debounce time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	hasSink := m.cfg.Sink != nil
	m.mu.Unlock()
	if !hasSink {
		return
	}
	if debounce <= 0 {
		debounce = DefaultOnlyMeBackupDebounce
	}
	m.urgentMu.Lock()
	if m.urgentTimer != nil {
		m.urgentTimer.Stop()
	}
	m.urgentTimer = time.AfterFunc(debounce, func() {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		_, _ = m.BackupNow(ctx)
	})
	m.urgentMu.Unlock()
}

// Stop cancels the scheduled backup loop and waits for any active snapshot to finish cleanly.
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	m.urgentMu.Lock()
	if m.urgentTimer != nil {
		m.urgentTimer.Stop()
		m.urgentTimer = nil
	}
	m.urgentMu.Unlock()
	m.startMu.Lock()
	cancel := m.cancel
	m.started = false
	m.cancel = nil
	m.startMu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
}

// Status returns the current backup telemetry snapshot.
func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// BackupNow takes an atomic WAL-safe snapshot, streams tar -> zstd -> chunked AES-256-GCM in O(1 MiB) RAM,
// writes to the configured Sink, and enforces retention pruning.
func (m *Manager) BackupNow(ctx context.Context) (*Result, error) {
	if m == nil {
		return nil, errors.New("backup: no backup sink configured (set NEKTAR_BACKUP_DIR or enable in Settings)")
	}
	m.mu.Lock()
	sink := m.cfg.Sink
	keep := m.cfg.Keep
	m.mu.Unlock()
	if sink == nil {
		return nil, errors.New("backup: no backup sink configured (set NEKTAR_BACKUP_DIR or enable in Settings)")
	}
	res, err := m.BackupToSink(ctx, sink, keep)
	m.mu.Lock()
	if err != nil {
		m.status.LastError = err.Error()
	} else {
		m.status.LastError = ""
		m.status.LastBackupAt = res.CreatedAt
		m.status.LastArchive = res.ArchiveName
		m.status.LastLocation = res.Location
		m.status.LastSizeBytes = res.SizeBytes
		m.status.LastSHA256 = res.SHA256
		m.status.TotalBackups++
	}
	stCopy := m.status
	m.mu.Unlock()
	if m.cfg.DB != nil && err == nil {
		if sErr := m.cfg.DB.SetJSON(backupStatusKVKey, stCopy); sErr != nil { //nolint:contextcheck // store.DB.SetJSON does not accept context.Context
			err = fmt.Errorf("backup: persist status: %w", sErr)
		}
	}
	if m.cfg.OnComplete != nil {
		m.cfg.OnComplete(stCopy)
	}
	return res, err
}

func backupStagingParent(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	dir := filepath.Join(dataDir, ".backup-tmp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	return dir
}

// BackupToSink creates a streamed encrypted snapshot and uploads it to sink (using O(1) disk move/copy for LocalDirSink).
func (m *Manager) BackupToSink(ctx context.Context, sink Sink, keep int) (*Result, error) {
	if m == nil || m.cfg.DB == nil || m.cfg.Port == nil {
		return nil, errors.New("backup: DB and chain Port are required")
	}
	if sink == nil {
		return nil, errors.New("backup: sink is required")
	}
	stageParent := backupStagingParent(m.cfg.DataDir)
	checkDir := stageParent
	if checkDir == "" {
		checkDir = os.TempDir()
	}
	if err := core.CheckDiskCircuitBreaker(checkDir, 256<<20, 0); err != nil {
		return nil, fmt.Errorf("backup: temp disk check: %w", err)
	}
	if localSink, ok := sink.(*LocalDirSink); ok && localSink.Dir != "" {
		if err := core.CheckDiskCircuitBreaker(localSink.Dir, 256<<20, 0); err != nil {
			return nil, fmt.Errorf("backup: target disk check: %w", err)
		}
	}
	tmpOut, err := os.CreateTemp(stageParent, "nektar-bak-out-*.nktbak")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpOut.Name()
	_ = tmpOut.Close()
	defer os.Remove(tmpPath)

	manifest, sizeBytes, shaHex, err := CreateEncryptedArchiveToFile(ctx, m.cfg.DB, m.cfg.Port, m.cfg.DataDir, tmpPath)
	if err != nil {
		return nil, err
	}
	ts := time.Unix(manifest.CreatedAt, 0).UTC().Format("20060102T150405Z")
	idShort := manifest.IdentityPub
	if len(idShort) > 10 {
		idShort = idShort[:10]
	}
	name := fmt.Sprintf("nektar-%s-%s-%s.nktbak", manifest.Network, idShort, ts)

	var loc string
	switch typed := sink.(type) {
	case *LocalDirSink:
		loc, err = typed.PutFile(ctx, name, tmpPath)
	case *BstoreSink:
		loc, err = typed.PutFile(ctx, name, tmpPath)
	default:
		raw, rErr := os.ReadFile(tmpPath)
		if rErr != nil {
			return nil, rErr
		}
		loc, err = sink.Put(ctx, name, raw)
	}
	if err != nil {
		return nil, err
	}
	pruned := 0
	if keep > 0 {
		pruned, _ = sink.Prune(ctx, keep)
	}
	return &Result{
		ArchiveName: name,
		Location:    loc,
		SizeBytes:   sizeBytes,
		SHA256:      shaHex,
		CreatedAt:   manifest.CreatedAt,
		Pruned:      pruned,
		Manifest:    *manifest,
	}, nil
}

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
	for _, name := range []string{"NETWORK", "wallet-mode.json", "headers-pow-cache.bin", "spend-guard.json", "topics.json", "hub_host/topics.json"} {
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
	if hdr.Network != "" && manifest.Network != "" && !core.NetworksCompatible(hdr.Network, manifest.Network) {
		return nil, nil, fmt.Errorf("%w: header network %q mismatches manifest network %q", core.ErrCrossNetworkBackup, hdr.Network, manifest.Network)
	}
	if err := checkBackupNetworkMatch(manifest.Network, expectedNetwork); err != nil {
		return nil, nil, err
	}
	return manifest, extractedPaths, nil
}

func checkBackupNetworkMatch(archiveNet, expectedNet string) error {
	want := core.NormalizeNetwork(expectedNet)
	got := core.NormalizeNetwork(archiveNet)
	if want == "" || want == "memory" || got == "" || got == "memory" {
		return nil
	}
	if want != got {
		return fmt.Errorf("%w: archive network %q cannot be restored/verified on target network %q", core.ErrCrossNetworkBackup, got, want)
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
		maxSingleArchiveFileBytes = 8 << 30 // 8 GiB hard per-file tar decompression cap
	)
	fileCount := 0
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
		cleanName, dst, cs, err := extractTarEntry(io.LimitReader(tr, maxSingleArchiveFileBytes+1), th.Name, outDir, copyBuf, maxSingleArchiveFileBytes)
		if err != nil {
			return nil, nil, err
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
	if sentinelNet, hasSentinel, sErr := core.ReadDataDirSentinel(targetDataDir); sErr != nil {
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
	aad := []byte("nektar-bak-id-v1|" + core.NormalizeNetworkDefault(hdr.Network) + "|" + hdr.IdentityPub)
	plainID, err := idGCM.Open(nil, idNonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("backup: wrong passphrase or tampered identity slot: %w", err)
	}
	defer clear(plainID)
	targetNet := expectedNetwork
	if strings.TrimSpace(targetNet) == "" {
		targetNet = hdr.Network
	}
	normID, err := nwallet.ValidateAndNormalizeIdentityJSON(plainID, core.NormalizeNetwork(targetNet) == "main", true)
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
	if err := os.WriteFile(filepath.Join(keyDir, "wallet", "identity.json"), normID, 0o600); err != nil {
		return nil, err
	}
	port, err := chain.Open(ctx, chain.Config{
		Network:     core.NormalizeNetworkDefault(targetNet),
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
	if err := os.WriteFile(filepath.Join(walletDir, "identity.json"), normID, 0o600); err != nil {
		return nil, err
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
	if sentinelNet, hasSentinel, sErr := core.ReadDataDirSentinel(targetDataDir); sErr != nil {
		return nil, sErr
	} else if hasSentinel {
		if expectedNetwork == "" {
			expectedNetwork = sentinelNet
		} else if !core.NetworksCompatible(expectedNetwork, sentinelNet) {
			return nil, fmt.Errorf("%w: target directory %q is bound to %q, requested %q", core.ErrCrossNetworkDataDir, targetDataDir, sentinelNet, expectedNetwork)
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
	if mNet := core.NormalizeNetwork(manifest.Network); mNet == "main" || mNet == "testnet" {
		if err := core.VerifyOrInitDataDirSentinel(targetDataDir, mNet); err != nil {
			return nil, err
		}
	}
	allowedTargets := []string{
		"nektar.sqlite",
		"wallet/wallet.sqlite",
		"NETWORK",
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
