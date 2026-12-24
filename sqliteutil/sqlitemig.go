package sqliteutil

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/sysutil"
)

var (
	// ErrDatabaseNewerThanBinary is returned when opening a SQLite or overlay index database
	// whose schema version exceeds the maximum version supported by the running binary.
	ErrDatabaseNewerThanBinary = errors.New("core: database schema version is newer than this binary")

	// ErrUpgradeRequired is returned when a peer, hub manifest, wire frame, or MemoryPacket
	// requires a newer Nektar protocol or format version.
	ErrUpgradeRequired = errors.New("core: protocol or format version requires upgrading nektar")
)

const maxRetainedPreUpgradeSnapshots = 3

func isInMemorySQLitePath(dbPath string) bool {
	p := strings.TrimSpace(dbPath)
	return p == "" || p == ":memory:" || strings.HasPrefix(p, "file::memory:") || strings.Contains(p, "mode=memory")
}

// GuardAndSnapshotSQLite enforces Nektar's fail-closed SQLite lifecycle invariants BEFORE any DDL executes:
//  1. Reads PRAGMA user_version (failing immediately on I/O or corruption errors).
//  2. Fails closed with ErrDatabaseNewerThanBinary if user_version > latestVersion (preventing older binaries from corrupting newer DBs).
//  3. Automatically creates a WAL-safe `VACUUM INTO` snapshot in `<dbDir>/pre-upgrade/<name>.v<ver>.<ts>.sqlite` (0600 ACL) whenever upgrading an existing DB (`0 < ver < latestVersion`).
func GuardAndSnapshotSQLite(ctx context.Context, sqlDB *sql.DB, dbPath, component string, latestVersion int) (int, string, error) {
	if sqlDB == nil {
		return 0, "", fmt.Errorf("core: nil sql.DB for %s", component)
	}
	var ver int
	if err := sqlDB.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		return 0, "", fmt.Errorf("%s: read PRAGMA user_version: %w", component, err)
	}
	if ver < 0 {
		return 0, "", fmt.Errorf("%s: invalid negative PRAGMA user_version=%d", component, ver)
	}
	if ver > latestVersion {
		snapHint := ""
		if !isInMemorySQLitePath(dbPath) {
			snapDir := filepath.Join(filepath.Dir(dbPath), "pre-upgrade")
			snapHint = fmt.Sprintf(" (pre-upgrade snapshots directory: %s)", snapDir)
		}
		return ver, "", fmt.Errorf(
			"%w: %s at %q is at schema v%d, but this binary supports at most v%d — upgrade nektar (`nektar upgrade`) or restore snapshot%s",
			ErrDatabaseNewerThanBinary, component, dbPath, ver, latestVersion, snapHint,
		)
	}
	if ver == latestVersion || ver == 0 || isInMemorySQLitePath(dbPath) {
		return ver, "", nil
	}

	snapPath, err := createPreUpgradeSnapshot(ctx, sqlDB, dbPath, component, ver)
	if err != nil {
		return ver, "", err
	}
	return ver, snapPath, nil
}

func createPreUpgradeSnapshot(ctx context.Context, sqlDB *sql.DB, dbPath, component string, fromVer int) (string, error) {
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return "", fmt.Errorf("%s: resolve db path: %w", component, err)
	}
	var minNeeded uint64 = 16 << 20
	if fi, stErr := os.Stat(absPath); stErr == nil && fi.Size() > 0 {
		sz := uint64(fi.Size()) * 2 // #nosec G115 -- guarded fi.Size() > 0
		if sz > minNeeded {
			minNeeded = sz
		}
	}
	snapDir := filepath.Join(filepath.Dir(absPath), "pre-upgrade")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		return "", fmt.Errorf("%s: create pre-upgrade dir: %w", component, err)
	}
	if err := sysutil.CheckDiskCircuitBreaker(snapDir, minNeeded, 0); err != nil {
		return "", fmt.Errorf("%s: pre-upgrade snapshot aborted: %w", component, err)
	}
	base := filepath.Base(absPath)
	snapName := fmt.Sprintf("%s.v%d.%d.sqlite", base, fromVer, time.Now().UTC().UnixNano())
	snapPath := filepath.Join(snapDir, snapName)
	escaped := strings.ReplaceAll(filepath.ToSlash(snapPath), "'", "''")
	if _, err := sqlDB.ExecContext(ctx, fmt.Sprintf(`VACUUM INTO '%s'`, escaped)); err != nil {
		_ = os.Remove(snapPath)
		return "", fmt.Errorf("%s: pre-upgrade VACUUM INTO snapshot failed: %w", component, err)
	}
	_ = sysutil.HardenSecretFileACL(snapPath)
	pruneOldPreUpgradeSnapshots(snapDir, base+".v")
	return snapPath, nil
}

func pruneOldPreUpgradeSnapshots(snapDir, prefix string) {
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return
	}
	var matches []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(e.Name(), prefix) && strings.HasSuffix(e.Name(), ".sqlite") {
			matches = append(matches, filepath.Join(snapDir, e.Name()))
		}
	}
	if len(matches) <= maxRetainedPreUpgradeSnapshots {
		return
	}
	sort.Strings(matches)
	for _, old := range matches[:len(matches)-maxRetainedPreUpgradeSnapshots] {
		_ = os.Remove(old)
	}
}

// RunAtomicMigrationTx executes fn inside a single SQLite transaction and sets PRAGMA user_version = targetVersion
// atomically prior to commit. On any error, the entire DDL/DML batch and user_version roll back cleanly.
func RunAtomicMigrationTx(ctx context.Context, sqlDB *sql.DB, component string, targetVersion int, fn func(tx *sql.Tx) error) error {
	tx, err := sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%s: begin migration tx: %w", component, err)
	}
	defer func() { _ = tx.Rollback() }()
	if fn != nil {
		if err := fn(tx); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, targetVersion)); err != nil {
		return fmt.Errorf("%s: set user_version=%d: %w", component, targetVersion, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%s: commit migration v%d: %w", component, targetVersion, err)
	}
	return nil
}

type schemaEpochMarker struct {
	Component string `json:"component"`
	Epoch     int    `json:"epoch"`
	UpdatedAt int64  `json:"updatedAt"`
}

func checkSchemaEpochFile(metaPath, indexFilePath, component string, latestEpoch int) (bool, error) {
	raw, err := os.ReadFile(metaPath)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(raw) == 0) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var cur schemaEpochMarker
	if jErr := json.Unmarshal(raw, &cur); jErr != nil {
		return false, fmt.Errorf("%s: corrupt schema marker %s: %w", component, metaPath, jErr)
	}
	if cur.Epoch > latestEpoch {
		return false, fmt.Errorf(
			"%w: %s at %q is at epoch v%d, max supported by this binary is v%d — upgrade nektar",
			ErrDatabaseNewerThanBinary, component, metaPath, cur.Epoch, latestEpoch,
		)
	}
	if cur.Epoch == latestEpoch {
		return true, nil
	}
	if cur.Epoch > 0 && indexFilePath != "" {
		if err := copyFileForPreUpgrade(indexFilePath, component, cur.Epoch); err != nil {
			return false, err
		}
	}
	return false, nil
}

// GuardAndSnapshotDirEpoch guards non-SQLite or engine-managed stores (e.g. hub_host/overlay/index.sqlite)
// against binary downgrades and copies indexFilePath (if present) into pre-upgrade/ before epoch upgrades.
func GuardAndSnapshotDirEpoch(metaPath, indexFilePath, component string, latestEpoch int) error {
	if strings.TrimSpace(metaPath) == "" {
		return nil
	}
	if upToDate, err := checkSchemaEpochFile(metaPath, indexFilePath, component, latestEpoch); err != nil {
		return err
	} else if upToDate {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o700); err != nil {
		return err
	}
	body, _ := json.MarshalIndent(schemaEpochMarker{
		Component: component,
		Epoch:     latestEpoch,
		UpdatedAt: time.Now().UTC().Unix(),
	}, "", "  ")
	tmp := metaPath + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = sysutil.HardenSecretFileACL(tmp)
	return os.Rename(tmp, metaPath)
}

func copyFileForPreUpgrade(srcPath, component string, fromEpoch int) error {
	fi, err := os.Stat(srcPath)
	if err != nil || fi.IsDir() {
		return nil
	}
	snapDir := filepath.Join(filepath.Dir(srcPath), "pre-upgrade")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		return err
	}
	fileSize := uint64(max(fi.Size(), int64(0))) // #nosec G115 -- clamped non-negative file size
	if err := sysutil.CheckDiskCircuitBreaker(snapDir, fileSize*2+16<<20, 0); err != nil {
		return fmt.Errorf("%s: pre-upgrade snapshot aborted: %w", component, err)
	}
	base := filepath.Base(srcPath)
	dst := filepath.Join(snapDir, fmt.Sprintf("%s.v%d.%d.sqlite", base, fromEpoch, time.Now().UTC().UnixNano()))
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	_ = sysutil.HardenSecretFileACL(dst)
	pruneOldPreUpgradeSnapshots(snapDir, base+".v")
	return nil
}
