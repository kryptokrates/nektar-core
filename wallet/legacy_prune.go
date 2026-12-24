package wallet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// legacyGORMBSVTables is the strict static allowlist of pre-LightBSV GORM wallet tables that
// became orphaned once wallet.sqlite migrated to pure-Go wallet_outputs / wallet_txs.
// Only tables in this explicit allowlist may ever be inspected or dropped by PruneLegacyBSVTables.
var legacyGORMBSVTables = map[string]bool{
	"bsv_settings":                 true,
	"bsv_users":                    true,
	"bsv_output_baskets":           true,
	"bsv_certificates":             true,
	"bsv_certificate_fields":       true,
	"bsv_transactions":             true,
	"bsv_outputs":                  true,
	"bsv_user_utxos":               true,
	"bsv_transaction_labels":       true,
	"bsv_output_tags":              true,
	"bsv_known_txes":               true,
	"bsv_labels":                   true,
	"bsv_numeric_id_lookups":       true,
	"bsv_sync_states":              true,
	"bsv_key_values":               true,
	"bsv_tags":                     true,
	"bsv_commissions":              true,
	"bsv_tx_notes":                 true,
	"bsv_chaintracks_live_headers": true,
	"bsv_chaintracks_bulk_files":   true,
}

// LegacyTablesReport summarizes orphaned legacy GORM bsv_* tables in wallet.sqlite.
type LegacyTablesReport struct {
	TablesFound     []string `json:"tablesFound,omitempty"`
	TablesDropped   []string `json:"tablesDropped,omitempty"`
	ActiveTablesOK  bool     `json:"activeTablesOk"`
	BackupPath      string   `json:"backupPath,omitempty"`
	SizeBeforeBytes int64    `json:"sizeBeforeBytes,omitempty"`
	SizeAfterBytes  int64    `json:"sizeAfterBytes,omitempty"`
	BytesReclaimed  int64    `json:"bytesReclaimed,omitempty"`
	Pruned          bool     `json:"pruned"`
}

func (e *Engine) walletSQLitePath() string {
	if e == nil || strings.TrimSpace(e.cfg.Dir) == "" {
		return ""
	}
	return filepath.Join(e.cfg.Dir, "wallet.sqlite")
}

// InspectLegacyTables detects orphaned pre-LightBSV GORM bsv_* tables without modifying disk state.
func (e *Engine) InspectLegacyTables(ctx context.Context) (LegacyTablesReport, error) {
	var rep LegacyTablesReport
	if e == nil || e.readDB == nil {
		return rep, errors.New("wallet: database not initialized")
	}
	rows, err := e.readDB.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return rep, fmt.Errorf("wallet: inspect tables: %w", err)
	}
	defer rows.Close()
	var hasOutputs, hasTxs bool
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return rep, err
		}
		switch name {
		case "wallet_outputs":
			hasOutputs = true
		case "wallet_txs":
			hasTxs = true
		default:
			if legacyGORMBSVTables[name] {
				rep.TablesFound = append(rep.TablesFound, name)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return rep, err
	}
	sort.Strings(rep.TablesFound)
	rep.ActiveTablesOK = hasOutputs && hasTxs
	if p := e.walletSQLitePath(); p != "" {
		if st, sErr := os.Stat(p); sErr == nil {
			rep.SizeBeforeBytes = st.Size()
		}
	}
	return rep, nil
}

// PruneLegacyBSVTables safely backs up wallet.sqlite, drops ONLY allowlisted orphaned GORM bsv_*
// tables once active LightBSV wallet_outputs/wallet_txs tables are verified present, and runs VACUUM.
func (e *Engine) PruneLegacyBSVTables(ctx context.Context) (LegacyTablesReport, error) {
	rep, err := e.InspectLegacyTables(ctx)
	if err != nil {
		return rep, err
	}
	if len(rep.TablesFound) == 0 {
		rep.SizeAfterBytes = rep.SizeBeforeBytes
		return rep, nil
	}
	if !rep.ActiveTablesOK {
		return rep, errors.New("wallet: refusing to prune legacy tables because active wallet_outputs/wallet_txs schema is missing")
	}
	if e.sqlDB == nil {
		return rep, errors.New("wallet: writable database unavailable")
	}

	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	// Checkpoint WAL and write a timestamped pre-prune backup before dropping anything.
	_, _ = e.sqlDB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	if dbPath := e.walletSQLitePath(); dbPath != "" {
		if st, sErr := os.Stat(dbPath); sErr == nil {
			rep.SizeBeforeBytes = st.Size()
			bakPath := fmt.Sprintf("%s.pre-prune-%d.bak", dbPath, time.Now().UTC().Unix())
			if cErr := copyFileExact(dbPath, bakPath); cErr != nil {
				return rep, fmt.Errorf("wallet: pre-prune backup failed (aborted safely): %w", cErr)
			}
			rep.BackupPath = bakPath
		}
	}

	// Use a dedicated SQLite connection so PRAGMA foreign_keys = OFF applies ONLY while dropping
	// inter-referencing legacy GORM bsv_* tables and is cleanly restored before VACUUM.
	conn, err := e.sqlDB.Conn(ctx)
	if err != nil {
		return rep, fmt.Errorf("wallet: acquire prune connection: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`)
		_ = conn.Close()
	}()
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return rep, fmt.Errorf("wallet: disable foreign_keys for legacy drop: %w", err)
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return rep, fmt.Errorf("wallet: begin prune tx: %w", err)
	}
	for _, tbl := range rep.TablesFound {
		if !legacyGORMBSVTables[tbl] {
			_ = tx.Rollback()
			return rep, fmt.Errorf("wallet: table %q is not in legacy prune allowlist", tbl)
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS "`+tbl+`"`); err != nil {
			_ = tx.Rollback()
			return rep, fmt.Errorf("wallet: drop legacy table %q: %w", tbl, err)
		}
		rep.TablesDropped = append(rep.TablesDropped, tbl)
	}
	if err := tx.Commit(); err != nil {
		return rep, fmt.Errorf("wallet: commit legacy prune: %w", err)
	}
	_, _ = conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
	_, _ = conn.ExecContext(ctx, `VACUUM`)
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)

	if dbPath := e.walletSQLitePath(); dbPath != "" {
		if st, sErr := os.Stat(dbPath); sErr == nil {
			rep.SizeAfterBytes = st.Size()
			if rep.SizeBeforeBytes > rep.SizeAfterBytes {
				rep.BytesReclaimed = rep.SizeBeforeBytes - rep.SizeAfterBytes
			}
		}
	}
	rep.Pruned = true
	return rep, nil
}

func copyFileExact(src, dst string) error {
	in, err := os.Open(src)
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
	return out.Close()
}
