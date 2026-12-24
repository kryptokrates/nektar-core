package backup

import (
	"context"
	"errors"
	"fmt"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-core/sysutil"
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

	runMu  sync.Mutex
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

// DefaultOnlyMeBackupDebounce is the coalesced delay after a Locked Vault (wire >= 80) commit
// before running an automated WAL-safe NKTBAK02 backup when a Sink is configured.
const DefaultOnlyMeBackupDebounce = 60 * time.Second

// NotifyUrgentCommit schedules a debounced encrypted backup snapshot after high-value commits
// (such as Locked Vault fragments siphoned off disk) when a backup Sink is configured.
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
	m.runMu.Lock()
	defer m.runMu.Unlock()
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
	if err := sysutil.CheckDiskCircuitBreaker(checkDir, 256<<20, 0); err != nil {
		return nil, fmt.Errorf("backup: temp disk check: %w", err)
	}
	if localSink, ok := sink.(*LocalDirSink); ok && localSink.Dir != "" {
		if err := sysutil.CheckDiskCircuitBreaker(localSink.Dir, 256<<20, 0); err != nil {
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
