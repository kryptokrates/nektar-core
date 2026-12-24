package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// LatticeDomainEdge persists one ontological dominance edge (Parent >= Child) without upward package imports.
type LatticeDomainEdge struct {
	Parent string `json:"parent"`
	Child  string `json:"child"`
}

// LatticeShardState persists per-shard CLKA epoch & domain DAG topology (zero raw keys stored).
type LatticeShardState struct {
	Shard              string              `json:"shard"`
	Epoch              uint64              `json:"epoch"`
	CounterpartyPubHex string              `json:"counterpartyPubHex,omitempty"`
	DomainEdges        []LatticeDomainEdge `json:"domainEdges,omitempty"`
}

// TransitionRow stores one canonical CBOR Merkle Automaton state transition (q_i, sigma, q_j, t, h_i).
type TransitionRow struct {
	Shard        string `json:"shard"`
	Seq          int64  `json:"seq"`
	Hash         string `json:"hash"`
	PrevQ        string `json:"prevQ"`
	NextQ        string `json:"nextQ"`
	CommitHash   string `json:"commitHash,omitempty"`
	TreeHash     string `json:"treeHash,omitempty"`
	PolicyHash   string `json:"policyHash,omitempty"`
	OntologyHash string `json:"ontologyHash,omitempty"`
	BodyCBOR     []byte `json:"bodyCbor,omitempty"`
	CreatedAt    int64  `json:"createdAt"`
}

func migrateEpistemicTx(tx *sql.Tx) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS transitions (
	shard         TEXT NOT NULL,
	seq           INTEGER NOT NULL,
	hash          TEXT NOT NULL,
	prev_q        TEXT NOT NULL,
	next_q        TEXT NOT NULL,
	commit_hash   TEXT NOT NULL DEFAULT '',
	tree_hash     TEXT NOT NULL DEFAULT '',
	policy_hash   TEXT NOT NULL DEFAULT '',
	ontology_hash TEXT NOT NULL DEFAULT '',
	body_cbor     BLOB NOT NULL,
	created_at    INTEGER NOT NULL,
	PRIMARY KEY (shard, seq)
);
CREATE INDEX IF NOT EXISTS idx_transitions_hash ON transitions(hash);

CREATE TABLE IF NOT EXISTS lattice_states (
	shard                TEXT PRIMARY KEY,
	epoch                INTEGER NOT NULL DEFAULT 1,
	counterparty_pub_hex TEXT NOT NULL DEFAULT '',
	edges_json           BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS adjudication_transitions (
	shard               TEXT NOT NULL,
	seq                 INTEGER NOT NULL,
	id                  TEXT NOT NULL,
	post_state_root     TEXT NOT NULL,
	revocation_smt_root TEXT NOT NULL DEFAULT '',
	anchor_batch_n      INTEGER NOT NULL DEFAULT -1,
	anchor_txid         TEXT NOT NULL DEFAULT '',
	body_json           BLOB NOT NULL,
	created_at          INTEGER NOT NULL,
	PRIMARY KEY (shard, seq)
);
CREATE INDEX IF NOT EXISTS idx_adj_transitions_unanchored ON adjudication_transitions(shard, anchor_batch_n);
`
	if _, err := tx.ExecContext(context.Background(), ddl); err != nil {
		return fmt.Errorf("store: migrate epistemic tables: %w", err)
	}
	cols := []struct{ table, col, def string }{
		{"fragments", "lattice_epoch", "INTEGER NOT NULL DEFAULT 0"},
		{"fragments", "public_flag", "INTEGER NOT NULL DEFAULT 0"},
		{"fragments", "transition_hash", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "domain", "TEXT NOT NULL DEFAULT ''"},
		{"anchors", "state_hash", "TEXT NOT NULL DEFAULT ''"},
		{"anchors", "mmr_root", "TEXT NOT NULL DEFAULT ''"},
		{"pending_anchors", "state_hash", "TEXT NOT NULL DEFAULT ''"},
		{"pending_anchors", "mmr_root", "TEXT NOT NULL DEFAULT ''"},
		{"lattice_states", "counterparty_pub_hex", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, c := range cols {
		if err := ensureColumnTx(tx, c.table, c.col, c.def); err != nil {
			return fmt.Errorf("store: ensure %s.%s: %w", c.table, c.col, err)
		}
	}
	return nil
}

// GetFragmentByHDP looks up a fragment by (shard, hdp) inside an active RepoTx.
func (rt *RepoTx) GetFragmentByHDP(shard, hdp string) (FragmentRecord, error) {
	r, err := scanFragment(rt.tx.QueryRowContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND hdp = ?`, shard, hdp))
	if err != nil {
		return r, err
	}
	hydrateFragment(rt.tx, &r)
	return r, nil
}

// NextFragmentSeq returns the next sequential fragment number for shard inside an active RepoTx.
func (rt *RepoTx) NextFragmentSeq(shard string) (int64, error) {
	var nextSeq int64
	err := rt.tx.QueryRowContext(context.Background(), `SELECT COALESCE(MAX(seq), 0) + 1 FROM fragments WHERE shard = ?`, shard).Scan(&nextSeq)
	return nextSeq, err
}

// NextTransitionSeq returns the next monotonic transition sequence number for shard inside an active RepoTx.
func (rt *RepoTx) NextTransitionSeq(shard string) (int64, error) {
	var nextSeq int64
	err := rt.tx.QueryRowContext(context.Background(), `SELECT COALESCE(MAX(seq), 0) + 1 FROM transitions WHERE shard = ?`, shard).Scan(&nextSeq)
	return nextSeq, err
}

// LatestStateQ returns the latest automaton state hash (hex) for shard inside an active RepoTx, or "" at genesis.
func (rt *RepoTx) LatestStateQ(shard string) (string, error) {
	q, _, err := rt.LatestTransitionState(shard)
	return q, err
}

// LatestTransitionState returns the latest (next_q, body_cbor) for shard inside an active RepoTx, or ("", nil) at genesis.
func (rt *RepoTx) LatestTransitionState(shard string) (string, []byte, error) {
	var q string
	var body []byte
	err := rt.tx.QueryRowContext(context.Background(), `SELECT next_q, body_cbor FROM transitions WHERE shard = ? ORDER BY seq DESC LIMIT 1`, shard).Scan(&q, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}
	return q, body, err
}

// SaveTransition inserts an immutable automaton transition row inside an active RepoTx.
func (rt *RepoTx) SaveTransition(r TransitionRow) error {
	_, err := rt.tx.ExecContext(context.Background(), `
		INSERT INTO transitions (shard, seq, hash, prev_q, next_q, commit_hash, tree_hash, policy_hash, ontology_hash, body_cbor, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Shard, r.Seq, r.Hash, r.PrevQ, r.NextQ, r.CommitHash, r.TreeHash, r.PolicyHash, r.OntologyHash, r.BodyCBOR, r.CreatedAt,
	)
	return err
}

// SaveTransitionIgnore inserts an immutable automaton transition row idempotently (ignoring duplicate (shard, seq)).
func (rt *RepoTx) SaveTransitionIgnore(r TransitionRow) error {
	_, err := rt.tx.ExecContext(context.Background(), `
		INSERT OR IGNORE INTO transitions (shard, seq, hash, prev_q, next_q, commit_hash, tree_hash, policy_hash, ontology_hash, body_cbor, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Shard, r.Seq, r.Hash, r.PrevQ, r.NextQ, r.CommitHash, r.TreeHash, r.PolicyHash, r.OntologyHash, r.BodyCBOR, r.CreatedAt,
	)
	return err
}

// GetLatestTransition returns the latest TransitionRow for shard (or sql.ErrNoRows if none).
func (d *DB) GetLatestTransition(shard string) (TransitionRow, error) {
	rdb, release := d.rdb()
	defer release()
	var r TransitionRow
	err := rdb.QueryRowContext(context.Background(), `
		SELECT shard, seq, hash, prev_q, next_q, commit_hash, tree_hash, policy_hash, ontology_hash, body_cbor, created_at
		FROM transitions WHERE shard = ? ORDER BY seq DESC LIMIT 1`, shard).
		Scan(&r.Shard, &r.Seq, &r.Hash, &r.PrevQ, &r.NextQ, &r.CommitHash, &r.TreeHash, &r.PolicyHash, &r.OntologyHash, &r.BodyCBOR, &r.CreatedAt)
	return r, err
}

// RebuildShardFragmentEdges deterministically rebuilds aorg_edges and trace_edges for shard
// strictly from the immutable fragments table.
func (d *DB) RebuildShardFragmentEdges(shard string) error {
	frags, err := d.ListFragments(shard)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(context.Background(), `DELETE FROM aorg_edges WHERE from_shard = ?`, shard); err != nil {
		return err
	}
	if _, err := tx.ExecContext(context.Background(), `DELETE FROM trace_edges WHERE shard = ?`, shard); err != nil {
		return err
	}
	for _, rec := range frags {
		if err := indexFragmentAORGEdgesTx(tx, rec); err != nil {
			return err
		}
		if err := indexTraceEdgesExec(tx, rec); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListTransitions returns transition records for shard in ascending seq order.
func (d *DB) ListTransitions(shard string, limit int) ([]TransitionRow, error) {
	rdb, release := d.rdb()
	defer release()
	if limit <= 0 {
		limit = 500
	}
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT shard, seq, hash, prev_q, next_q, commit_hash, tree_hash, policy_hash, ontology_hash, body_cbor, created_at
		FROM transitions WHERE shard = ? ORDER BY seq ASC LIMIT ?`, shard, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TransitionRow
	for rows.Next() {
		var r TransitionRow
		if err := rows.Scan(&r.Shard, &r.Seq, &r.Hash, &r.PrevQ, &r.NextQ, &r.CommitHash, &r.TreeHash, &r.PolicyHash, &r.OntologyHash, &r.BodyCBOR, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAllTransitions returns every transition record for shard in ascending seq order.
func (d *DB) ListAllTransitions(shard string) ([]TransitionRow, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT shard, seq, hash, prev_q, next_q, commit_hash, tree_hash, policy_hash, ontology_hash, body_cbor, created_at
		FROM transitions WHERE shard = ? ORDER BY seq ASC`, shard)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TransitionRow
	for rows.Next() {
		var r TransitionRow
		if err := rows.Scan(&r.Shard, &r.Seq, &r.Hash, &r.PrevQ, &r.NextQ, &r.CommitHash, &r.TreeHash, &r.PolicyHash, &r.OntologyHash, &r.BodyCBOR, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetFragmentByHDP looks up a fragment by (shard, hdp).
func (d *DB) GetFragmentByHDP(shard, hdp string) (FragmentRecord, error) {
	rdb, release := d.rdb()
	defer release()
	r, err := scanFragment(rdb.QueryRowContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND hdp = ?`, shard, hdp))
	if err != nil {
		return r, err
	}
	hydrateFragment(rdb, &r)
	return r, nil
}

// GetFragmentByLeaf looks up a fragment by (shard, leaf).
func (d *DB) GetFragmentByLeaf(shard, leaf string) (FragmentRecord, error) {
	rdb, release := d.rdb()
	defer release()
	r, err := scanFragment(rdb.QueryRowContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND leaf = ?`, shard, leaf))
	if err != nil {
		return r, err
	}
	hydrateFragment(rdb, &r)
	return r, nil
}

// LoadLatticeStates loads all persisted per-shard CLKA epoch and domain hierarchy states.
func (d *DB) LoadLatticeStates() ([]LatticeShardState, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT shard, epoch, COALESCE(counterparty_pub_hex, ''), edges_json FROM lattice_states ORDER BY shard ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LatticeShardState
	for rows.Next() {
		var st LatticeShardState
		var edgesRaw []byte
		if err := rows.Scan(&st.Shard, &st.Epoch, &st.CounterpartyPubHex, &edgesRaw); err != nil {
			return nil, err
		}
		if len(edgesRaw) > 0 {
			_ = json.Unmarshal(edgesRaw, &st.DomainEdges)
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// SaveLatticeState persists a shard's CLKA epoch, counterparty pubkey, and domain DAG edges (zero raw keys stored!).
func (d *DB) SaveLatticeState(st LatticeShardState) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	raw, err := json.Marshal(st.DomainEdges)
	if err != nil {
		return err
	}
	_, err = d.sql.ExecContext(context.Background(), `INSERT OR REPLACE INTO lattice_states (shard, epoch, counterparty_pub_hex, edges_json) VALUES (?, ?, ?, ?)`, st.Shard, st.Epoch, st.CounterpartyPubHex, raw)
	return err
}

// AdjudicationTransitionRow represents one persisted v2 AdjudicationTransition row in SQLite.
type AdjudicationTransitionRow struct {
	Shard             string
	Seq               uint64
	ID                string
	PostStateRoot     string
	RevocationSMTRoot string
	AnchorBatchN      int64
	AnchorTxID        string
	BodyJSON          []byte
	CreatedAt         int64
}

// AppendAdjudicationTransition atomically computes (nextSeq, prevPostStateRoot) under the DB write lock
// and inserts the finalized transition row into `adjudication_transitions`.
func (d *DB) AppendAdjudicationTransition(
	shard string,
	build func(nextSeq uint64, prevPostStateRoot string) (AdjudicationTransitionRow, error),
) (AdjudicationTransitionRow, error) {
	return d.AppendAdjudicationTransitionWithKV(shard, build, nil)
}

// AppendAdjudicationTransitionWithKV atomically commits a transition row and optional derived KV
// cache entry (e.g. issuer transparency head) in the same SQLite transaction (zero crash window).
func (d *DB) AppendAdjudicationTransitionWithKV(
	shard string,
	build func(nextSeq uint64, prevPostStateRoot string) (AdjudicationTransitionRow, error),
	kvAfter func() (key, val string),
) (AdjudicationTransitionRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return AdjudicationTransitionRow{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevSeq int64
	var prevPost string
	qErr := tx.QueryRowContext(context.Background(),
		`SELECT seq, post_state_root FROM adjudication_transitions WHERE shard = ? ORDER BY seq DESC LIMIT 1`,
		shard,
	).Scan(&prevSeq, &prevPost)
	if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
		return AdjudicationTransitionRow{}, qErr
	}
	nextSeq := uint64(prevSeq + 1) // #nosec G115 -- strictly positive monotonic seq
	row, err := build(nextSeq, prevPost)
	if err != nil {
		return AdjudicationTransitionRow{}, err
	}
	if _, err := tx.ExecContext(context.Background(), `
		INSERT INTO adjudication_transitions (shard, seq, id, post_state_root, revocation_smt_root, anchor_batch_n, anchor_txid, body_json, created_at)
		VALUES (?, ?, ?, ?, ?, -1, '', ?, ?)`,
		shard, int64(row.Seq), row.ID, row.PostStateRoot, row.RevocationSMTRoot, row.BodyJSON, row.CreatedAt, // #nosec G115 -- bounded seq
	); err != nil {
		return AdjudicationTransitionRow{}, err
	}
	if kvAfter != nil {
		if k, v := kvAfter(); k != "" {
			if _, err := tx.ExecContext(context.Background(),
				`INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)`, k, v,
			); err != nil {
				return AdjudicationTransitionRow{}, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return AdjudicationTransitionRow{}, err
	}
	return row, nil
}

// ListAdjudicationTransitionRows returns all persisted adjudication_transitions rows for shard in ascending seq order.
func (d *DB) ListAdjudicationTransitionRows(shard string) ([]AdjudicationTransitionRow, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT shard, seq, id, post_state_root, revocation_smt_root, anchor_batch_n, anchor_txid, body_json, created_at
		FROM adjudication_transitions WHERE shard = ? ORDER BY seq ASC`, shard)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdjudicationTransitionRow
	for rows.Next() {
		var r AdjudicationTransitionRow
		var seq64 int64
		if err := rows.Scan(&r.Shard, &seq64, &r.ID, &r.PostStateRoot, &r.RevocationSMTRoot, &r.AnchorBatchN, &r.AnchorTxID, &r.BodyJSON, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Seq = uint64(max(seq64, 0))
		out = append(out, r)
	}
	return out, rows.Err()
}

// LatestAdjudicationPostStateRoot returns the latest PostStateRoot (and seq) in adjudication_transitions for shard.
func (d *DB) LatestAdjudicationPostStateRoot(shard string) (postRoot string, seq uint64, err error) {
	rdb, release := d.rdb()
	defer release()
	var seq64 int64
	qErr := rdb.QueryRowContext(context.Background(), `
		SELECT seq, post_state_root FROM adjudication_transitions WHERE shard = ? ORDER BY seq DESC LIMIT 1`, shard).
		Scan(&seq64, &postRoot)
	if errors.Is(qErr, sql.ErrNoRows) {
		return "", 0, nil
	}
	if qErr != nil {
		return "", 0, qErr
	}
	return postRoot, uint64(max(seq64, 0)), nil
}

// LatestUnanchoredAdjudicationTransition returns the latest unanchored adjudication_transitions row for shard.
func (d *DB) LatestUnanchoredAdjudicationTransition(shard string) (AdjudicationTransitionRow, bool, error) {
	rdb, release := d.rdb()
	defer release()
	var r AdjudicationTransitionRow
	var seq64 int64
	err := rdb.QueryRowContext(context.Background(), `
		SELECT shard, seq, id, post_state_root, revocation_smt_root, anchor_batch_n, anchor_txid, body_json, created_at
		FROM adjudication_transitions WHERE shard = ? AND anchor_batch_n < 0 ORDER BY seq DESC LIMIT 1`, shard).
		Scan(&r.Shard, &seq64, &r.ID, &r.PostStateRoot, &r.RevocationSMTRoot, &r.AnchorBatchN, &r.AnchorTxID, &r.BodyJSON, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AdjudicationTransitionRow{}, false, nil
	}
	if err != nil {
		return AdjudicationTransitionRow{}, false, err
	}
	r.Seq = uint64(max(seq64, 0))
	return r, true, nil
}

// MarkAdjudicationTransitionsAnchored stamps (batchN, txid) onto all unanchored adjudication_transitions up to maxSeq.
func (d *DB) MarkAdjudicationTransitionsAnchored(shard string, maxSeq uint64, batchN int64, txid string) error {
	if maxSeq == 0 || batchN < 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(context.Background(), `
		UPDATE adjudication_transitions
		SET anchor_batch_n = ?, anchor_txid = ?
		WHERE shard = ? AND seq <= ? AND anchor_batch_n < 0`,
		batchN, txid, shard, int64(maxSeq), // #nosec G115 -- bounded monotonic seq
	)
	return err
}
