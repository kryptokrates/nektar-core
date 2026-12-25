package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/sqliteutil"
	"github.com/kryptokrates/nektar-core/sysutil"
)

// FragmentRecord is one persisted append-only row in a memory repo / shard.
type FragmentRecord struct {
	Shard          string   `json:"shard"`
	Seq            int64    `json:"seq"`
	HDP            string   `json:"hdp"`
	Leaf           string   `json:"leaf"`
	PrevLeaf       string   `json:"prevLeaf,omitempty"`
	ChainHash      string   `json:"chainHash,omitempty"`
	Data           []byte   `json:"data,omitempty"`
	Ciphertext     []byte   `json:"ciphertext,omitempty"`
	KeyedMeta      []byte   `json:"keyedMeta,omitempty"` // BRC-369 Borg or CLKA sealed envelope metadata
	Provenance     []byte   `json:"provenance"`
	Level          int      `json:"level"`
	Class          string   `json:"class"`
	Domain         string   `json:"domain,omitempty"`
	BorgGroup      string   `json:"borgGroup,omitempty"`
	BorgEpoch      int64    `json:"borgEpoch,omitempty"`
	LatticeEpoch   uint64   `json:"latticeEpoch,omitempty"`
	Public         bool     `json:"public,omitempty"`
	BatchN         int64    `json:"batchN"`
	LeafIndex      int      `json:"leafIndex"`
	AnchorTxID     string   `json:"anchorTxid,omitempty"`
	Supersedes     int64    `json:"supersedes,omitempty"`
	Forgotten      bool     `json:"forgotten,omitempty"`
	Tainted        bool     `json:"tainted,omitempty"`
	CreatedAt      int64    `json:"createdAt"`
	Path           string   `json:"path,omitempty"`
	MediaType      string   `json:"mediaType,omitempty"`
	ChirpURL       string   `json:"chirpUrl,omitempty"`
	ContentSHA256  string   `json:"contentSha256,omitempty"`
	MPERoot        string   `json:"mpeRoot,omitempty"`
	CommitHash     string   `json:"commitHash,omitempty"`
	TransitionHash string   `json:"transitionHash,omitempty"`
	BlobHash       string   `json:"blobHash,omitempty"`
	Distilled      bool     `json:"distilled,omitempty"`
	OntologyID     string   `json:"ontologyId,omitempty"`
	TriplesJSON    []byte   `json:"triplesJson,omitempty"`
	RecordClass    string   `json:"recordClass,omitempty"`    // "fragment" (default; legacy "note") | "trace" (0x02)
	SessionID      string   `json:"sessionId,omitempty"`      // agent session identifier for ClassTrace / session-linked ClassNote
	TraceID        string   `json:"traceId,omitempty"`        // RFC 9562 UUIDv7 for ClassTrace
	PrevTraceHash  string   `json:"prevTraceHash,omitempty"`  // 64-hex predecessor TransitionHash within (Shard, SessionID)
	DerivedFromIDs []string `json:"derivedFromIds,omitempty"` // upstream "<space>#<seq>" or Trace UUIDv7 IDs
	DeltaPatchHash string   `json:"deltaPatchHash,omitempty"` // 64-hex delta patch commitment bound into ComputeLeaf
	OriginJSON     string   `json:"originJson,omitempty"`     // canonical immutable MemoryPacket origin + per-fragment hops/parents (SHA-256 bound in ComputeLeaf when non-empty)
}

// BatchAnchor tracks one closed & anchored batch for a shard.
type BatchAnchor struct {
	Shard         string `json:"shard"`
	ShardID       string `json:"shardId"`
	N             int64  `json:"n"`
	Size          int    `json:"size"`
	RootHex       string `json:"R"`
	ChainedHex    string `json:"Rp"`
	StateHash     string `json:"stateHash,omitempty"`
	MmrRoot       string `json:"mmrRoot,omitempty"`
	BatchMetaJSON []byte `json:"batchMetaJson,omitempty"`
	TxID          string `json:"txid"`
	Beef          []byte `json:"beef,omitempty"`
	Settled       bool   `json:"settled"`
	BlockHeight   int64  `json:"blockHeight"`
	CreatedAt     int64  `json:"createdAt"`
}

// PendingAnchor tracks an in-flight shard anchor batch persisted BEFORE broadcast
// so a crash between broadcast and RecordBatchAnchor is recoverable on restart.
type PendingAnchor struct {
	Shard         string  `json:"shard"`
	N             int64   `json:"n"`
	Kind          string  `json:"kind,omitempty"` // "append" (default) | "rotate"
	Seqs          []int64 `json:"seqs"`
	RootHex       string  `json:"R"`
	ChainedHex    string  `json:"Rp"`
	StateHash     string  `json:"stateHash,omitempty"`
	MmrRoot       string  `json:"mmrRoot,omitempty"`
	BatchMetaJSON []byte  `json:"batchMetaJson,omitempty"`
	TxID          string  `json:"txid,omitempty"`
	Beef          []byte  `json:"beef,omitempty"`
	CreatedAt     int64   `json:"createdAt"`
}

// ReceiptRecord indexes one committed nektarr1.* receipt by hash.
type ReceiptRecord struct {
	ReceiptHash string `json:"receiptHash"`
	ShardSeq    int64  `json:"shardSeq"`
	BodyJSON    []byte `json:"bodyJson"`
	AnchorTxID  string `json:"anchorTxid,omitempty"`
	CreatedAt   int64  `json:"createdAt"`
}

// CitationEdge links a source (shard, seq) to a committed receipt hash for AGT-006 correction loops.
type CitationEdge struct {
	Shard       string `json:"shard"`
	Seq         int64  `json:"seq"`
	ReceiptHash string `json:"receiptHash"`
}

// DB wraps pure-Go SQLite (modernc.org/sqlite, zero CGO) for all Nektar v0.1 local state.
type DB struct {
	mu          sync.Mutex
	sql         *sql.DB
	readSQL     *sql.DB
	path        string
	policyEpoch atomic.Uint64
	busyErrors  atomic.Uint64
	closed      atomic.Bool
}

// BusyErrorCount returns the number of SQLITE_BUSY / lock-timeout errors that escaped busy_timeout.
func (d *DB) BusyErrorCount() uint64 {
	if d == nil {
		return 0
	}
	return d.busyErrors.Load()
}

// PolicyEpoch returns a monotonically increasing epoch bumped whenever operator_policies
// mutates in SQLite (enabling 0-SQLite-read Policy.Refresh fast paths).
func (d *DB) PolicyEpoch() uint64 {
	if d == nil {
		return 0
	}
	return d.policyEpoch.Load()
}

// BumpPolicyEpoch increments the policy epoch counter.
func (d *DB) BumpPolicyEpoch() {
	if d != nil {
		d.policyEpoch.Add(1)
	}
}

// CheckOpen fails closed if the underlying SQLite handle has been closed.
func (d *DB) CheckOpen() error {
	if d == nil || d.sql == nil || d.closed.Load() {
		return errors.New("store: database is closed")
	}
	return nil
}

// FilePath returns the SQLite database file path (or ":memory:" for in-memory databases).
func (d *DB) FilePath() string {
	if d == nil {
		return ""
	}
	return d.path
}

// Open initializes (or opens in-memory if path == ":memory:") the Nektar SQLite store
// with a single serialized WAL writer connection plus a 4-connection read-only WAL reader pool.
func Open(path string) (*DB, error) {
	if path == "" {
		path = ":memory:"
	}
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("store: mkdir: %w", err)
		}
	}
	lowMem := strings.TrimSpace(os.Getenv("NEKTAR_LOW_MEM")) == "1"
	writerCacheKB := -16000
	readerCacheKB := -4000
	mmapBytes := 67108864
	if lowMem {
		writerCacheKB = -8000
		readerCacheKB = -2000
		mmapBytes = 0
	}
	dsn := ":memory:?_txlock=immediate&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-8000)"
	if path != ":memory:" {
		dsn = fmt.Sprintf(
			"file:%s?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_pragma=cache_size(%d)&_pragma=temp_store(MEMORY)&_pragma=mmap_size(%d)&_pragma=wal_autocheckpoint(4000)&_pragma=journal_size_limit(67108864)",
			filepath.ToSlash(path),
			writerCacheKB,
			mmapBytes,
		)
	}
	d := &DB{path: path}
	db := openTrackedSQLite(dsn, &d.busyErrors)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	_, _ = db.ExecContext(context.Background(), `PRAGMA busy_timeout = 5000`)
	d.sql = db
	if err := d.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := d.ensureLeafFormatMarker(); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Purge retired legacy tables on upgraded SQLite DBs.
	_, _ = db.ExecContext(context.Background(), `DROP TABLE IF EXISTS credit_tab_deductions; DROP TABLE IF EXISTS credit_tab_spends; DROP TABLE IF EXISTS credit_tabs; DROP TABLE IF EXISTS zk_proofs; DROP TABLE IF EXISTS zk_nullifiers; DROP TABLE IF EXISTS zk_credentials; DROP TABLE IF EXISTS fragment_nmu_meta; DROP TABLE IF EXISTS reputation_attestations; DROP TABLE IF EXISTS reputation_6d; DROP TABLE IF EXISTS recall_misses; DROP TABLE IF EXISTS watched_repos; DROP TABLE IF EXISTS code_symbol_pins;`)
	if path != ":memory:" {
		_ = sysutil.HardenSecretFileACL(path)
		_ = sysutil.HardenSecretFileACL(path + "-wal")
		_ = sysutil.HardenSecretFileACL(path + "-shm")
		roDSN := fmt.Sprintf(
			"file:%s?mode=ro&_pragma=query_only(ON)&_pragma=busy_timeout(5000)&_pragma=temp_store(MEMORY)&_pragma=cache_size(%d)&_pragma=mmap_size(%d)",
			filepath.ToSlash(path),
			readerCacheKB,
			mmapBytes,
		)
		rdb := openTrackedSQLite(roDSN, &d.busyErrors)
		rdb.SetMaxOpenConns(4)
		rdb.SetMaxIdleConns(2)
		rdb.SetConnMaxIdleTime(2 * time.Minute)
		if rdb.PingContext(context.Background()) == nil {
			d.readSQL = rdb
		} else {
			_ = rdb.Close()
		}
	}
	return d, nil
}

// WALSizeBytes returns the current on-disk size of nektar.sqlite-wal (0 for :memory: or absent WAL).
func (d *DB) WALSizeBytes() int64 {
	if d == nil || d.path == "" || d.path == ":memory:" {
		return 0
	}
	fi, err := os.Stat(d.path + "-wal")
	if err != nil {
		return 0
	}
	return fi.Size()
}

// CheckpointWAL runs a non-blocking PASSIVE WAL checkpoint and escalates to RESTART only
// if nektar.sqlite-wal exceeds 64 MiB (preventing unbounded WAL growth on small VPS disks).
func (d *DB) CheckpointWAL(ctx context.Context) (int64, error) { //nolint:contextcheck // accepts nil ctx for best-effort WAL checkpoint
	if d == nil || d.path == "" || d.path == ":memory:" || d.closed.Load() {
		return 0, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed.Load() {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := d.sql.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`)
	walBytes := d.WALSizeBytes()
	if err == nil && walBytes > 64<<20 {
		_, err = d.sql.ExecContext(ctx, `PRAGMA wal_checkpoint(RESTART)`)
		walBytes = d.WALSizeBytes()
	}
	return walBytes, err
}

func (d *DB) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed.Swap(true) {
		return nil
	}
	if d.readSQL != nil && d.readSQL != d.sql {
		_ = d.readSQL.Close()
	}
	if d.path != ":memory:" && d.sql != nil {
		_, _ = d.sql.ExecContext(context.Background(), `PRAGMA wal_checkpoint(TRUNCATE)`)
	}
	if d.sql == nil {
		return nil
	}
	return d.sql.Close()
}

// rdb returns a lock-free WAL reader pool handle on disk DBs, or falls back to d.sql under d.mu for :memory:.
func (d *DB) rdb() (*sql.DB, func()) {
	if d.readSQL != nil {
		return d.readSQL, func() {}
	}
	d.mu.Lock()
	return d.sql, d.mu.Unlock
}

// Conn returns the underlying *sql.DB handle (for diagnostics and tamper-detection tests).
func (d *DB) Conn() *sql.DB { return d.sql }

const coreDBSchema = `
CREATE TABLE IF NOT EXISTS fragments (
	shard          TEXT NOT NULL,
	seq            INTEGER NOT NULL,
	hdp            TEXT NOT NULL,
	leaf           TEXT NOT NULL,
	prev_leaf      TEXT NOT NULL DEFAULT '',
	chain_hash     TEXT NOT NULL DEFAULT '',
	data           BLOB,
	ciphertext     BLOB,
	keyed_meta     BLOB,
	provenance     BLOB NOT NULL,
	level          INTEGER NOT NULL DEFAULT 0,
	class          TEXT NOT NULL DEFAULT 'general',
	domain         TEXT NOT NULL DEFAULT '',
	borg_group     TEXT NOT NULL DEFAULT '',
	borg_epoch     INTEGER NOT NULL DEFAULT 0,
	batch_n        INTEGER NOT NULL DEFAULT -1,
	leaf_index     INTEGER NOT NULL DEFAULT -1,
	anchor_txid    TEXT NOT NULL DEFAULT '',
	supersedes     INTEGER NOT NULL DEFAULT 0,
	forgotten      INTEGER NOT NULL DEFAULT 0,
	tainted        INTEGER NOT NULL DEFAULT 0,
	path           TEXT NOT NULL DEFAULT '',
	media_type     TEXT NOT NULL DEFAULT '',
	chirp_url      TEXT NOT NULL DEFAULT '',
	content_sha256 TEXT NOT NULL DEFAULT '',
	mpe_root       TEXT NOT NULL DEFAULT '',
	commit_hash    TEXT NOT NULL DEFAULT '',
	blob_hash      TEXT NOT NULL DEFAULT '',
	distilled        INTEGER NOT NULL DEFAULT 0,
	ontology_id      TEXT NOT NULL DEFAULT '',
	triples_json     BLOB,
	record_class     TEXT NOT NULL DEFAULT 'fragment',
	session_id       TEXT NOT NULL DEFAULT '',
	trace_id         TEXT NOT NULL DEFAULT '',
	prev_trace_hash  TEXT NOT NULL DEFAULT '',
	derived_from_json BLOB,
	delta_patch_hash  TEXT NOT NULL DEFAULT '',
	origin_json       TEXT NOT NULL DEFAULT '',
	created_at       INTEGER NOT NULL,
	PRIMARY KEY (shard, seq),
	UNIQUE (shard, hdp)
);
CREATE INDEX IF NOT EXISTS idx_fragments_batch ON fragments(shard, batch_n);
CREATE INDEX IF NOT EXISTS idx_fragments_supersedes ON fragments(shard, supersedes);

CREATE TABLE IF NOT EXISTS anchors (
	shard        TEXT NOT NULL,
	shard_id     TEXT NOT NULL,
	n            INTEGER NOT NULL,
	size         INTEGER NOT NULL,
	root_hex     TEXT NOT NULL,
	chained_hex  TEXT NOT NULL,
	txid         TEXT NOT NULL,
	beef         BLOB,
	settled      INTEGER NOT NULL DEFAULT 0,
	block_height INTEGER NOT NULL DEFAULT 0,
	created_at   INTEGER NOT NULL,
	PRIMARY KEY (shard, n)
);

CREATE TABLE IF NOT EXISTS pending_anchors (
	shard       TEXT NOT NULL,
	n           INTEGER NOT NULL,
	kind        TEXT NOT NULL DEFAULT 'append',
	seqs_json   BLOB NOT NULL,
	root_hex    TEXT NOT NULL,
	chained_hex TEXT NOT NULL,
	txid        TEXT NOT NULL DEFAULT '',
	beef        BLOB,
	created_at  INTEGER NOT NULL,
	PRIMARY KEY (shard, n)
);

CREATE TABLE IF NOT EXISTS receipts (
	receipt_hash TEXT PRIMARY KEY,
	shard_seq    INTEGER NOT NULL,
	body_json    BLOB NOT NULL,
	anchor_txid  TEXT NOT NULL DEFAULT '',
	created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS citations (
	shard        TEXT NOT NULL,
	seq          INTEGER NOT NULL,
	receipt_hash TEXT NOT NULL,
	PRIMARY KEY (shard, seq, receipt_hash)
);

CREATE TABLE IF NOT EXISTS kv (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);
`

const latestStoreUserVersion = 25

func (d *DB) migrate() error {
	ctx := context.Background()
	userVer, _, err := sqliteutil.GuardAndSnapshotSQLite(ctx, d.sql, d.path, "nektar.sqlite", latestStoreUserVersion)
	if err != nil {
		return err
	}
	if userVer == latestStoreUserVersion {
		return nil
	}
	return sqliteutil.RunAtomicMigrationTx(ctx, d.sql, "nektar.sqlite", latestStoreUserVersion, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, coreDBSchema); err != nil {
			return err
		}
		if err := ensureCoreColumnsTx(tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_fragments_blob_hash ON fragments(blob_hash)`); err != nil {
			return fmt.Errorf("store: ensure idx_fragments_blob_hash: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS fragments_fts`); err != nil {
			return fmt.Errorf("store: drop retired fragments_fts: %w", err)
		}
		if err := migrateEpistemicTx(tx); err != nil {
			return err
		}
		if err := migrateMemRepoTx(tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			CREATE INDEX IF NOT EXISTS idx_fragments_anchor_height ON fragments(shard, anchor_block_height DESC, seq DESC);
			CREATE INDEX IF NOT EXISTS idx_mem_commits_anchor_height ON mem_commits(repo, branch, anchor_block_height DESC, seq DESC);
			UPDATE fragments SET anchor_block_height = COALESCE((
				SELECT a.block_height FROM anchors a WHERE a.shard = fragments.shard AND a.n = fragments.batch_n
			), 0) WHERE batch_n >= 0 AND anchor_block_height = 0;
			UPDATE mem_commits SET anchor_block_height = COALESCE((
				SELECT a.block_height FROM anchors a WHERE a.shard = mem_commits.repo AND a.n = mem_commits.anchor_n
			), 0) WHERE anchor_n >= 0 AND anchor_block_height = 0;
		`); err != nil {
			return fmt.Errorf("store: backfill v24 consensus height index: %w", err)
		}
		if err := migrateBatchMetaTx(tx); err != nil {
			return err
		}
		if err := migrateAORGTx(tx); err != nil {
			return err
		}
		if err := migrateMarketTx(tx, userVer); err != nil {
			return err
		}
		if err := migrateTracesTx(tx); err != nil {
			return err
		}
		if err := migratePaymentsV23Tx(tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			DROP TABLE IF EXISTS economics_events;
			DROP TABLE IF EXISTS subscriptions;
			DROP TABLE IF EXISTS subscription_events;
		`); err != nil {
			return fmt.Errorf("store: drop retired tables: %w", err)
		}
		return migrateEscalationsTx(tx)
	})
}

// ensureCoreColumnsTx idempotently backfills every evolved column on the core tables
// (fragments, anchors, pending_anchors, receipts) inside the outer atomic migration transaction.
func ensureCoreColumnsTx(tx *sql.Tx) error {
	cols := []struct{ table, col, def string }{
		{"fragments", "prev_leaf", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "chain_hash", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "borg_group", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "borg_epoch", "INTEGER NOT NULL DEFAULT 0"},
		{"fragments", "batch_n", "INTEGER NOT NULL DEFAULT -1"},
		{"fragments", "leaf_index", "INTEGER NOT NULL DEFAULT -1"},
		{"fragments", "anchor_txid", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "supersedes", "INTEGER NOT NULL DEFAULT 0"},
		{"fragments", "forgotten", "INTEGER NOT NULL DEFAULT 0"},
		{"fragments", "tainted", "INTEGER NOT NULL DEFAULT 0"},
		{"fragments", "path", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "media_type", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "chirp_url", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "content_sha256", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "mpe_root", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "commit_hash", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "blob_hash", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "record_class", "TEXT NOT NULL DEFAULT 'fragment'"},
		{"fragments", "session_id", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "trace_id", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "prev_trace_hash", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "derived_from_json", "BLOB"},
		{"fragments", "anchor_block_height", "INTEGER NOT NULL DEFAULT 0"},
		{"fragments", "anchor_mtp", "INTEGER NOT NULL DEFAULT 0"},
		{"fragments", "delta_patch_hash", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "origin_json", "TEXT NOT NULL DEFAULT ''"},
		{"anchors", "beef", "BLOB"},
		{"anchors", "settled", "INTEGER NOT NULL DEFAULT 0"},
		{"anchors", "block_height", "INTEGER NOT NULL DEFAULT 0"},
		{"pending_anchors", "kind", "TEXT NOT NULL DEFAULT 'append'"},
		{"pending_anchors", "txid", "TEXT NOT NULL DEFAULT ''"},
		{"pending_anchors", "beef", "BLOB"},
		{"receipts", "anchor_txid", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, c := range cols {
		if err := ensureColumnTx(tx, c.table, c.col, c.def); err != nil {
			return fmt.Errorf("store: ensure %s.%s: %w", c.table, c.col, err)
		}
	}
	return nil
}

// ensureColumnTx inspects PRAGMA table_info(table) inside tx and adds column only if absent,
// failing closed on any real SQLite error instead of swallowing ALTER TABLE failures.
func ensureColumnTx(tx *sql.Tx, table, column, colDef string) error {
	rows, err := tx.QueryContext(context.Background(), `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	found := false
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		if strings.EqualFold(name, column) {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if found {
		return nil
	}
	_, err = tx.ExecContext(context.Background(), `ALTER TABLE `+table+` ADD COLUMN `+column+` `+colDef)
	return err
}

// SetJSON stores arbitrary JSON state under key.
func (d *DB) SetJSON(key string, v any) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = d.sql.ExecContext(context.Background(), `INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)`, key, b)
	return err
}

// GetJSON loads JSON state stored under key.
func (d *DB) GetJSON(key string, out any) (bool, error) {
	rdb, release := d.rdb()
	defer release()
	var raw []byte
	err := rdb.QueryRowContext(context.Background(), `SELECT value FROM kv WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(raw, out)
}

// SetKV stores a raw UTF-8/hex string value under key in the kv table.
func (d *DB) SetKV(key, val string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(context.Background(), `INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)`, key, []byte(val))
	return err
}

// GetKV loads a raw string value stored under key in the kv table.
func (d *DB) GetKV(key string) (string, bool, error) {
	rdb, release := d.rdb()
	defer release()
	var raw []byte
	err := rdb.QueryRowContext(context.Background(), `SELECT value FROM kv WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return string(raw), true, nil
}

// DeleteKV removes a key from the kv table.
func (d *DB) DeleteKV(key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(context.Background(), `DELETE FROM kv WHERE key = ?`, key)
	return err
}

// LeafFormatFingerprintKVKey stores the ComputeLeaf preimage layout fingerprint recorded on an empty DB.
const LeafFormatFingerprintKVKey = "leaf_format_fingerprint"

func (d *DB) ensureLeafFormatMarker() error {
	ctx := context.Background()
	var existing string
	err := d.sql.QueryRowContext(ctx, `SELECT CAST(value AS TEXT) FROM kv WHERE key = ? LIMIT 1`, LeafFormatFingerprintKVKey).Scan(&existing)
	if err == nil && existing != "" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: read leaf format marker: %w", err)
	}
	var fragCount int
	if err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM fragments`).Scan(&fragCount); err != nil {
		return fmt.Errorf("store: count fragments for leaf marker: %w", err)
	}
	if fragCount > 0 {
		// Pre-existing populated DB without a matching marker: never stamp the new fingerprint falsely.
		return nil
	}
	return d.SetKV(LeafFormatFingerprintKVKey, core.LeafFormatFingerprint())
}

// HasKV reports whether key exists in the kv table.
func (d *DB) HasKV(key string) (bool, error) {
	rdb, release := d.rdb()
	defer release()
	var one int
	err := rdb.QueryRowContext(context.Background(), `SELECT 1 FROM kv WHERE key = ? LIMIT 1`, key).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

type scanner interface{ Scan(dest ...any) error }

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
