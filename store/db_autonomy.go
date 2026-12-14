package store

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Path returns the configured SQLite file path (or ":memory:").
func (d *DB) Path() string { return d.path }

// UserVersion returns SQLite's current PRAGMA user_version schema number.
func (d *DB) UserVersion() (int, error) {
	rdb, release := d.rdb()
	defer release()
	var ver int
	err := rdb.QueryRowContext(context.Background(), `PRAGMA user_version`).Scan(&ver)
	return ver, err
}

// VacuumInto writes an atomic, WAL-safe point-in-time SQLite snapshot to dstPath without blocking live writes.
func (d *DB) VacuumInto(ctx context.Context, dstPath string) error {
	if strings.TrimSpace(dstPath) == "" {
		return errors.New("store: vacuum destination path required")
	}
	clean := filepath.Clean(dstPath)
	if d.path != "" && d.path != ":memory:" {
		vacDSN := "file:" + filepath.ToSlash(d.path) + "?_pragma=busy_timeout(10000)&_pragma=temp_store(MEMORY)"
		if vdb, err := sql.Open("sqlite", vacDSN); err == nil {
			defer vdb.Close()
			vdb.SetMaxOpenConns(1)
			_, execErr := vdb.ExecContext(ctx, `VACUUM INTO ?`, clean)
			return execErr
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(ctx, `VACUUM INTO ?`, clean)
	return err
}

// SnapshotFastInto writes a WAL-consistent point-in-time SQLite snapshot to dstPath.
func (d *DB) SnapshotFastInto(ctx context.Context, dstPath string) error {
	if strings.TrimSpace(dstPath) == "" {
		return errors.New("store: snapshot destination path required")
	}
	clean := filepath.Clean(dstPath)
	if d.path == "" || d.path == ":memory:" {
		return d.VacuumInto(ctx, clean)
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	var busy, logFrames, checkpointed int
	cpErr := d.sql.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed)
	if cpErr == nil && busy == 0 && (logFrames == 0 || logFrames == checkpointed) {
		if err := copySQLiteFileFast(d.path, clean); err == nil {
			return nil
		}
		_ = os.Remove(clean)
	}
	_, err := d.sql.ExecContext(ctx, `VACUUM INTO ?`, clean)
	return err
}

func copySQLiteFileFast(srcPath, dstPath string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	buf := make([]byte, 256<<10)
	_, cErr := io.CopyBuffer(out, in, buf)
	clErr := out.Close()
	if cErr != nil {
		return cErr
	}
	return clErr
}
