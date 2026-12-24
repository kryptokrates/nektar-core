package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

// TracePayloadRow stores a Zstd-compressed (and by default CLKA-encrypted) side-payload
// for one ClassTrace transition in (Shard, Seq). Pruning old rows via CompactTracePayloads
// frees disk space without altering CanonicalTransition hashes or Space Merkle roots.
type TracePayloadRow struct {
	Shard       string `json:"shard"`
	Seq         int64  `json:"seq"`
	PayloadZstd []byte `json:"payloadZstd,omitempty"` // populated only when unencrypted/public
	KeyedMeta   []byte `json:"keyedMeta,omitempty"`   // CLKA SealedEnvelope wrapping Zstd bytes
	RawBytes    int64  `json:"rawBytes"`
	PayloadSHA  string `json:"payloadSha"`
	CreatedUnix int64  `json:"createdUnix"`
}

// TraceBuildFunc constructs the signed ClassTrace FragmentRecord and optional compressed side-payload
// once AppendTraceTransitionAtomic has read (prevTraceHash, nextSessionSeq) under BEGIN IMMEDIATE.
type TraceBuildFunc func(prevTraceHash string, nextSessionSeq uint64) (FragmentRecord, *TracePayloadRow, error)

// Fixed 256-stripe mutex table avoids unbounded heap growth from ephemeral agent sessionIDs.
var traceSessionLockStripes [256]sync.Mutex

func acquireTraceSessionMutex(dbPath, shard, sessionID string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(dbPath))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(shard))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(sessionID))
	mu := &traceSessionLockStripes[h.Sum32()%uint32(len(traceSessionLockStripes))]
	mu.Lock()
	return mu.Unlock
}

func migrateTracesTx(tx *sql.Tx) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS trace_payloads (
	shard        TEXT NOT NULL,
	seq          INTEGER NOT NULL,
	payload_zstd BLOB,
	keyed_meta   BLOB,
	raw_bytes    INTEGER NOT NULL DEFAULT 0,
	payload_sha  TEXT NOT NULL DEFAULT '',
	created_unix INTEGER NOT NULL,
	PRIMARY KEY (shard, seq)
);
CREATE INDEX IF NOT EXISTS idx_trace_payloads_created ON trace_payloads(created_unix, shard, seq);

CREATE TABLE IF NOT EXISTS trace_edges (
	shard           TEXT NOT NULL,
	seq             INTEGER NOT NULL,
	trace_id        TEXT NOT NULL DEFAULT '',
	parent_shard    TEXT NOT NULL DEFAULT '',
	parent_seq      INTEGER NOT NULL DEFAULT 0,
	parent_trace_id TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (shard, seq, parent_shard, parent_seq, parent_trace_id)
);
CREATE INDEX IF NOT EXISTS idx_trace_edges_child ON trace_edges(shard, seq);
CREATE INDEX IF NOT EXISTS idx_trace_edges_parent_seq ON trace_edges(parent_shard, parent_seq);
CREATE INDEX IF NOT EXISTS idx_trace_edges_parent_id ON trace_edges(parent_trace_id);

CREATE INDEX IF NOT EXISTS idx_fragments_space_class ON fragments(shard, record_class, seq);
CREATE INDEX IF NOT EXISTS idx_fragments_session_tip ON fragments(shard, session_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_fragments_trace_id ON fragments(trace_id);
`
	if _, err := tx.ExecContext(context.Background(), ddl); err != nil {
		return fmt.Errorf("store: migrate traces schema: %w", err)
	}
	return nil
}

type sqlExecQuerier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func parseDerivedFromRef(defaultShard, raw string) (parentShard string, parentSeq int64, parentTraceID string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, "", false
	}
	if err := protocol.ValidateUUIDv7(strings.ToLower(s)); err == nil {
		return "", 0, strings.ToLower(s), true
	}
	if idx := strings.LastIndexByte(s, '#'); idx >= 0 {
		sh := strings.TrimSpace(s[:idx])
		if sh == "" {
			sh = defaultShard
		}
		n, err := strconv.ParseInt(strings.TrimSpace(s[idx+1:]), 10, 64)
		if err != nil || n <= 0 {
			return "", 0, "", false
		}
		return sh, n, "", true
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return defaultShard, n, "", true
	}
	return "", 0, "", false
}

func indexTraceEdgesExec(eq sqlExecQuerier, rec FragmentRecord) error {
	if len(rec.DerivedFromIDs) == 0 {
		return nil
	}
	ctx := context.Background()
	for _, ref := range rec.DerivedFromIDs {
		pShard, pSeq, pTraceID, ok := parseDerivedFromRef(rec.Shard, ref)
		if !ok {
			continue
		}
		if pTraceID != "" && pSeq == 0 {
			_ = eq.QueryRowContext(ctx, `SELECT shard, seq FROM fragments WHERE trace_id = ? LIMIT 1`, pTraceID).Scan(&pShard, &pSeq)
		}
		if _, err := eq.ExecContext(ctx, `
			INSERT OR IGNORE INTO trace_edges (shard, seq, trace_id, parent_shard, parent_seq, parent_trace_id)
			VALUES (?, ?, ?, ?, ?, ?)`,
			rec.Shard, rec.Seq, rec.TraceID, pShard, pSeq, pTraceID,
		); err != nil {
			return fmt.Errorf("store: index trace edge %s#%d -> %q: %w", rec.Shard, rec.Seq, ref, err)
		}
	}
	return nil
}

// AppendTraceTransitionAtomic serializes parallel PostToolUse / lifecycle hook bursts for (shard, sessionID)
// using BOTH an in-process per-(shard, sessionID) mutex AND an explicit SQLite `BEGIN IMMEDIATE` writer
// transaction so two concurrent goroutines or CLI processes can never read the same session tip and fork PrevTraceHash.
func (d *DB) AppendTraceTransitionAtomic(
	ctx context.Context,
	shard string,
	sessionID string,
	buildFn TraceBuildFunc,
) (FragmentRecord, bool, error) {
	if err := d.CheckOpen(); err != nil {
		return FragmentRecord{}, false, err
	}
	shard = strings.TrimSpace(shard)
	sessionID = strings.TrimSpace(sessionID)
	if shard == "" || sessionID == "" {
		return FragmentRecord{}, false, errors.New("store: trace shard and sessionID are required")
	}
	if buildFn == nil {
		return FragmentRecord{}, false, errors.New("store: nil TraceBuildFunc")
	}

	unlockSession := acquireTraceSessionMutex(d.path, shard, sessionID)
	defer unlockSession()

	for range 8 {
		rdb, release := d.rdb()
		prevTraceHash, prevTraceCount, rErr := readSessionTraceTipExec(ctx, rdb, shard, sessionID)
		release()
		if rErr != nil {
			return FragmentRecord{}, false, rErr
		}
		rec, payloadRow, bErr := buildFn(prevTraceHash, prevTraceCount+1)
		if bErr != nil {
			return FragmentRecord{}, false, bErr
		}
		rec.Shard = shard
		rec.RecordClass = core.RecordClassTrace
		rec.SessionID = sessionID
		rec.PrevTraceHash = prevTraceHash

		stored, dedup, retryTip, cErr := d.commitBuiltTraceImmediate(ctx, traceCommitSpec{
			shard:         shard,
			sessionID:     sessionID,
			wantPrevHash:  prevTraceHash,
			wantPrevCount: prevTraceCount,
			rec:           rec,
			payloadRow:    payloadRow,
		})
		if cErr != nil {
			return FragmentRecord{}, false, cErr
		}
		if !retryTip {
			return stored, dedup, nil
		}
	}
	return FragmentRecord{}, false, errors.New("store: trace tip contention limit exceeded")
}

type traceCommitSpec struct {
	shard         string
	sessionID     string
	wantPrevHash  string
	wantPrevCount uint64
	rec           FragmentRecord
	payloadRow    *TracePayloadRow
}

func readSessionTraceTipExec(ctx context.Context, eq sqlExecQuerier, shard, sessionID string) (string, uint64, error) {
	prevTraceHash := strings.Repeat("0", 64)
	var prevTraceCount uint64
	var tipTransHash string
	tipErr := eq.QueryRowContext(ctx, `
		SELECT COALESCE(transition_hash, '')
		FROM fragments
		WHERE shard = ? AND session_id = ? AND record_class = 'trace'
		ORDER BY seq DESC LIMIT 1`,
		shard, sessionID,
	).Scan(&tipTransHash)
	if tipErr == nil {
		cleanTip := strings.ToLower(strings.TrimSpace(tipTransHash))
		if len(cleanTip) != 64 {
			return "", 0, fmt.Errorf("store: corrupted session trace tip transition_hash for %s/%s (len=%d)", shard, sessionID, len(cleanTip))
		}
		prevTraceHash = cleanTip
		if cErr := eq.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM fragments
			WHERE shard = ? AND session_id = ? AND record_class = 'trace'`,
			shard, sessionID,
		).Scan(&prevTraceCount); cErr != nil {
			return "", 0, fmt.Errorf("store: count session traces: %w", cErr)
		}
	} else if !errors.Is(tipErr, sql.ErrNoRows) {
		return "", 0, fmt.Errorf("store: read session trace tip: %w", tipErr)
	}
	return prevTraceHash, prevTraceCount, nil
}

func (d *DB) commitBuiltTraceImmediate(
	ctx context.Context,
	spec traceCommitSpec,
) (stored FragmentRecord, dedup bool, retryTip bool, err error) {
	rec := spec.rec
	payloadRow := spec.payloadRow
	d.mu.Lock()
	defer d.mu.Unlock()

	conn, err := d.sql.Conn(ctx)
	if err != nil {
		return FragmentRecord{}, false, false, fmt.Errorf("store: acquire writer conn: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return FragmentRecord{}, false, false, fmt.Errorf("store: begin immediate trace tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	curPrevHash, curPrevCount, err := readSessionTraceTipExec(ctx, conn, spec.shard, spec.sessionID)
	if err != nil {
		return FragmentRecord{}, false, false, err
	}
	if curPrevHash != spec.wantPrevHash || curPrevCount != spec.wantPrevCount {
		return FragmentRecord{}, false, true, nil
	}

	existing, dErr := scanFragment(conn.QueryRowContext(ctx, `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND hdp = ?`, rec.Shard, rec.HDP))
	if dErr == nil {
		return existing, true, false, nil
	}
	if !errors.Is(dErr, sql.ErrNoRows) {
		return FragmentRecord{}, false, false, dErr
	}

	var nextSeq int64
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM fragments WHERE shard = ?`, rec.Shard).Scan(&nextSeq); err != nil {
		return FragmentRecord{}, false, false, err
	}
	rec.Seq = nextSeq
	var prevLeaf, prevChain string
	if nextSeq > 1 {
		if err := conn.QueryRowContext(ctx, `SELECT leaf, COALESCE(chain_hash, '') FROM fragments WHERE shard = ? AND seq = ?`, rec.Shard, nextSeq-1).Scan(&prevLeaf, &prevChain); err != nil {
			return FragmentRecord{}, false, false, fmt.Errorf("store: read predecessor %s#%d: %w", rec.Shard, nextSeq-1, err)
		}
	}
	rec.PrevLeaf = prevLeaf
	rec.ChainHash = ComputeFragmentChainHash(prevChain, rec.Leaf)
	if rec.BatchN == 0 && rec.AnchorTxID == "" {
		rec.BatchN = -1
		rec.LeafIndex = -1
	}
	if rec.Class == "" {
		rec.Class = "trace"
	}
	if rec.CreatedAt <= 0 {
		rec.CreatedAt = time.Now().Unix()
	}
	var derivedJSON []byte
	if len(rec.DerivedFromIDs) > 0 {
		derivedJSON, _ = json.Marshal(rec.DerivedFromIDs)
	}
	if _, err := conn.ExecContext(ctx, `
		INSERT INTO fragments (
			shard, seq, hdp, leaf, prev_leaf, chain_hash, data, ciphertext, keyed_meta, provenance,
			level, class, borg_group, borg_epoch, lattice_epoch, public_flag, batch_n, leaf_index,
			anchor_txid, supersedes, forgotten, tainted, created_at,
			path, media_type, chirp_url, content_sha256, mpe_root, commit_hash, transition_hash, blob_hash,
			distilled, ontology_id, triples_json,
			record_class, session_id, trace_id, prev_trace_hash, derived_from_json, delta_patch_hash, origin_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Shard, rec.Seq, rec.HDP, rec.Leaf, rec.PrevLeaf, rec.ChainHash, rec.Data, rec.Ciphertext, rec.KeyedMeta, rec.Provenance,
		rec.Level, rec.Class, rec.BorgGroup, rec.BorgEpoch, rec.LatticeEpoch, boolToInt(rec.Public), rec.BatchN, rec.LeafIndex,
		rec.AnchorTxID, rec.Supersedes, boolToInt(rec.Forgotten), boolToInt(rec.Tainted), rec.CreatedAt,
		rec.Path, rec.MediaType, rec.ChirpURL, rec.ContentSHA256, rec.MPERoot, rec.CommitHash, rec.TransitionHash, rec.BlobHash,
		boolToInt(rec.Distilled), rec.OntologyID, rec.TriplesJSON,
		rec.RecordClass, rec.SessionID, rec.TraceID, rec.PrevTraceHash, derivedJSON, rec.DeltaPatchHash, rec.OriginJSON,
	); err != nil {
		return FragmentRecord{}, false, false, err
	}
	if err := indexTraceEdgesExec(conn, rec); err != nil {
		return FragmentRecord{}, false, false, err
	}
	if payloadRow != nil {
		created := payloadRow.CreatedUnix
		if created <= 0 {
			created = rec.CreatedAt
		}
		if _, err := conn.ExecContext(ctx, `
			INSERT OR REPLACE INTO trace_payloads (shard, seq, payload_zstd, keyed_meta, raw_bytes, payload_sha, created_unix)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			rec.Shard, rec.Seq, payloadRow.PayloadZstd, payloadRow.KeyedMeta, payloadRow.RawBytes, payloadRow.PayloadSHA, created,
		); err != nil {
			return FragmentRecord{}, false, false, fmt.Errorf("store: insert trace_payloads: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return FragmentRecord{}, false, false, fmt.Errorf("store: commit immediate trace tx: %w", err)
	}
	committed = true
	return rec, false, false, nil
}

// GetTracePayload loads the compressed/encrypted side-payload for (shard, seq), if still retained.
func (d *DB) GetTracePayload(shard string, seq int64) (TracePayloadRow, bool, error) {
	rdb, release := d.rdb()
	defer release()
	var row TracePayloadRow
	err := rdb.QueryRowContext(context.Background(), `
		SELECT shard, seq, payload_zstd, keyed_meta, raw_bytes, payload_sha, created_unix
		FROM trace_payloads WHERE shard = ? AND seq = ?`,
		shard, seq,
	).Scan(&row.Shard, &row.Seq, &row.PayloadZstd, &row.KeyedMeta, &row.RawBytes, &row.PayloadSHA, &row.CreatedUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return TracePayloadRow{}, false, nil
	}
	if err != nil {
		return TracePayloadRow{}, false, err
	}
	return row, true, nil
}

// ListSessionTraces returns ClassTrace records for (shard, sessionID) in chronological seq ASC order.
func (d *DB) ListSessionTraces(shard, sessionID string, limit int) ([]FragmentRecord, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	rdb, release := d.rdb()
	defer release()
	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(shard) != "" {
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT `+fragmentSelectCols+`
			FROM fragments
			WHERE shard = ? AND session_id = ? AND record_class = 'trace' AND forgotten = 0
			ORDER BY seq ASC LIMIT ?`,
			shard, sessionID, limit,
		)
	} else {
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT `+fragmentSelectCols+`
			FROM fragments
			WHERE session_id = ? AND record_class = 'trace' AND forgotten = 0
			ORDER BY created_at ASC, seq ASC LIMIT ?`,
			sessionID, limit,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, sErr := scanFragment(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListSpaceTraces returns recent ClassTrace records in shard (or across all user Spaces if shard == ""), newest first.
func (d *DB) ListSpaceTraces(shard string, limit int) ([]FragmentRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rdb, release := d.rdb()
	defer release()
	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(shard) != "" {
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT `+fragmentSelectCols+`
			FROM fragments
			WHERE shard = ? AND record_class = 'trace' AND forgotten = 0
			ORDER BY seq DESC LIMIT ?`,
			shard, limit,
		)
	} else {
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT `+fragmentSelectCols+`
			FROM fragments
			WHERE record_class = 'trace' AND forgotten = 0
			  AND substr(shard, 1, 2) != '__'
			ORDER BY created_at DESC, seq DESC LIMIT ?`,
			limit,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, sErr := scanFragment(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetTraceByUUID looks up a ClassTrace fragment by its RFC 9562 UUIDv7 trace_id.
func (d *DB) GetTraceByUUID(traceID string) (FragmentRecord, bool, error) {
	rdb, release := d.rdb()
	defer release()
	r, err := scanFragment(rdb.QueryRowContext(context.Background(), `
		SELECT `+fragmentSelectCols+`
		FROM fragments WHERE trace_id = ? AND record_class = 'trace' LIMIT 1`,
		strings.ToLower(strings.TrimSpace(traceID)),
	))
	if errors.Is(err, sql.ErrNoRows) {
		return FragmentRecord{}, false, nil
	}
	if err != nil {
		return FragmentRecord{}, false, err
	}
	return r, true, nil
}

// GetNoteLineage walks trace_edges recursively via SQLite `WITH RECURSIVE` (cycle-safe, bounded to maxDepth)
// from (shard, seq) back through every upstream ClassTrace transition and parent Note, returning the
// ClassTrace steps ordered chronologically (created_at ASC, seq ASC).
func (d *DB) GetNoteLineage(shard string, seq int64, maxDepth int) ([]FragmentRecord, error) {
	if maxDepth <= 0 || maxDepth > 64 {
		maxDepth = 32
	}
	rdb, release := d.rdb()
	defer release()

	rows, err := rdb.QueryContext(context.Background(), `
		WITH RECURSIVE lineage(t_shard, t_seq, depth) AS (
			SELECT
				CASE WHEN e.parent_shard != '' THEN e.parent_shard ELSE COALESCE(pf.shard, '') END,
				CASE WHEN e.parent_seq > 0 THEN e.parent_seq ELSE COALESCE(pf.seq, 0) END,
				1
			FROM trace_edges e
			LEFT JOIN fragments pf ON e.parent_trace_id != '' AND pf.trace_id = e.parent_trace_id
			WHERE e.shard = ? AND e.seq = ?
			UNION
			SELECT
				CASE WHEN e.parent_shard != '' THEN e.parent_shard ELSE COALESCE(pf.shard, '') END,
				CASE WHEN e.parent_seq > 0 THEN e.parent_seq ELSE COALESCE(pf.seq, 0) END,
				l.depth + 1
			FROM lineage l
			JOIN trace_edges e ON e.shard = l.t_shard AND e.seq = l.t_seq
			LEFT JOIN fragments pf ON e.parent_trace_id != '' AND pf.trace_id = e.parent_trace_id
			WHERE l.depth < ? AND l.t_shard != '' AND l.t_seq > 0
		)
		SELECT `+fragmentSelectCols+`
		FROM fragments
		WHERE (shard, seq) IN (SELECT DISTINCT t_shard, t_seq FROM lineage WHERE t_shard != '' AND t_seq > 0)
		  AND record_class = 'trace' AND forgotten = 0
		ORDER BY created_at ASC, seq ASC`,
		shard, seq, maxDepth,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, sErr := scanFragment(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CompactTracePayloads prunes trace_payloads rows older than olderThanUnix (when > 0) and trims oldest
// side-payload blobs until total stored trace_payloads bytes <= maxBytes (when >= 0; pass -1 to disable byte cap).
// Never modifies `fragments`, preserving CanonicalTransition hash chains and Space Merkle proofs forever.
func (d *DB) CompactTracePayloads(olderThanUnix int64, maxBytes int64) (deletedRows int, freedBytes int64, err error) {
	if err := d.CheckOpen(); err != nil {
		return 0, 0, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	ctx := context.Background()

	measureTotal := func(q rowQuerier) (int64, error) {
		var total int64
		sErr := q.QueryRowContext(ctx, `
			SELECT COALESCE(SUM(LENGTH(COALESCE(payload_zstd, x'')) + LENGTH(COALESCE(keyed_meta, x''))), 0)
			FROM trace_payloads`,
		).Scan(&total)
		return total, sErr
	}

	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	beforeBytes, err := measureTotal(tx)
	if err != nil {
		return 0, 0, err
	}
	if olderThanUnix > 0 {
		res, dErr := tx.ExecContext(ctx, `DELETE FROM trace_payloads WHERE created_unix < ?`, olderThanUnix)
		if dErr != nil {
			return 0, 0, dErr
		}
		n, _ := res.RowsAffected()
		deletedRows += int(n)
	}
	if maxBytes >= 0 {
		curBytes, mErr := measureTotal(tx)
		if mErr != nil {
			return 0, 0, mErr
		}
		for curBytes > maxBytes {
			res, dErr := tx.ExecContext(ctx, `
				DELETE FROM trace_payloads
				WHERE (shard, seq) IN (
					SELECT shard, seq FROM trace_payloads
					ORDER BY created_unix ASC, seq ASC LIMIT 64
				)`)
			if dErr != nil {
				return 0, 0, dErr
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				break
			}
			deletedRows += int(n)
			curBytes, mErr = measureTotal(tx)
			if mErr != nil {
				return 0, 0, mErr
			}
		}
	}
	afterBytes, err := measureTotal(tx)
	if err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	if beforeBytes > afterBytes {
		freedBytes = beforeBytes - afterBytes
	}
	return deletedRows, freedBytes, nil
}
