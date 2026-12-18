package store

import (
	"context"
	"database/sql"
	"fmt"
)

// MigrationFunc runs an additional schema migration inside a serialized transaction on OpenWithMigrations.
type MigrationFunc func(tx *sql.Tx) error

// OpenWithMigrations opens the SQLite WAL store via Open and executes each extra migration atomically
// before returning. Downstream hosts (such as nektar-memory's FTS5/access index) use this to share
// the exact same SQLite WAL pool without duplicating database connection management.
func OpenWithMigrations(path string, migrations ...MigrationFunc) (*DB, error) {
	db, err := Open(path)
	if err != nil {
		return nil, err
	}
	if len(migrations) > 0 {
		if err := db.ApplyMigrations(migrations...); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return db, nil
}

// ApplyMigrations executes extra caller-supplied schema migrations inside a serialized transaction.
func (d *DB) ApplyMigrations(migrations ...MigrationFunc) error {
	if err := d.CheckOpen(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return fmt.Errorf("store: begin extra migrations: %w", err)
	}
	for i, fn := range migrations {
		if fn == nil {
			continue
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: extra migration %d: %w", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit extra migrations: %w", err)
	}
	return nil
}

// ReadConn returns the lock-free WAL reader pool (or locked writer handle for :memory:) plus an unlock func.
func (d *DB) ReadConn() (*sql.DB, func()) {
	return d.rdb()
}

// WriteTx runs fn inside a serialized write transaction on the WAL writer connection.
func (d *DB) WriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error { //nolint:contextcheck // defensive fallback when caller passes nil context
	if err := d.CheckOpen(); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}
