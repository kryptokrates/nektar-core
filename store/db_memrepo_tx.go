package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrBranchConflict is returned when a branch head moved concurrently (CAS mismatch)
// or when CreateMemBranchStrict targets a branch that already exists.
var ErrBranchConflict = errors.New("store: branch head conflict")

// RepoTx exposes atomic read/write helpers inside a single DB.RunRepoTx SQLite transaction.
type RepoTx struct {
	tx *sql.Tx
}

// RunRepoTx executes fn inside a single SQLite transaction while holding d.mu.
// Callers MUST use the provided RepoTx methods (never call back into DB methods inside fn).
func (d *DB) RunRepoTx(fn func(tx *RepoTx) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(&RepoTx{tx: tx}); err != nil {
		return err
	}
	return tx.Commit()
}

func (rt *RepoTx) AppendFragment(rec FragmentRecord) (FragmentRecord, bool, error) {
	return appendFragmentTx(rt.tx, rec)
}

func (rt *RepoTx) UpdateFragmentCommitHash(shard string, seq int64, commitHash string) error {
	_, err := rt.tx.ExecContext(context.Background(), `UPDATE fragments SET commit_hash = ? WHERE shard = ? AND seq = ?`, commitHash, shard, seq)
	return err
}

func (rt *RepoTx) PutMemObject(hash, kind string, body []byte, createdAt int64) error {
	_, err := rt.tx.ExecContext(context.Background(), `INSERT OR IGNORE INTO mem_objects (hash, kind, body_json, created_at) VALUES (?, ?, ?, ?)`, hash, kind, body, createdAt)
	return err
}

// ReplaceMemObjectBody replaces a blob's stored payload with its hash-preserving BlobStub during Forget().
func (rt *RepoTx) ReplaceMemObjectBody(hash string, body []byte) error {
	_, err := rt.tx.ExecContext(context.Background(), `UPDATE mem_objects SET body_json = ? WHERE hash = ? AND kind = 'blob'`, body, hash)
	return err
}

// MarkBlobRedacted records a content-addressed blob hash as cryptographically erased inside rtx.
func (rt *RepoTx) MarkBlobRedacted(blobHash, reason, tombstoneCommit string, redactedAt int64) error {
	if blobHash == "" {
		return nil
	}
	_, err := rt.tx.ExecContext(context.Background(), `
		INSERT OR REPLACE INTO redacted_blobs (blob_hash, reason, tombstone_commit, redacted_at)
		VALUES (?, ?, ?, ?)`, blobHash, reason, tombstoneCommit, redactedAt)
	return err
}

// ForgetFragmentRow shreds local plaintext/keyed_meta/FTS5/graph/NMU metadata for (shard, seq)
// WITHOUT mutating any committed mem_commits row or breaking ComputeLeaf on anchored encrypted records (§11).
func (rt *RepoTx) ForgetFragmentRow(shard string, seq int64) error {
	var preservedCT []byte
	var batchN int64
	var latEpoch uint64
	var borgGrp, blobHash string
	var curCT, curKM []byte
	if err := rt.tx.QueryRowContext(context.Background(),
		`SELECT batch_n, COALESCE(lattice_epoch, 0), COALESCE(borg_group, ''), ciphertext, keyed_meta, COALESCE(blob_hash, '')
		 FROM fragments WHERE shard = ? AND seq = ?`, shard, seq,
	).Scan(&batchN, &latEpoch, &borgGrp, &curCT, &curKM, &blobHash); err == nil {
		if batchN >= 0 && (latEpoch > 0 || borgGrp != "") {
			switch {
			case len(curCT) > 0:
				preservedCT = curCT
			case len(curKM) > 0:
				preservedCT = extractCiphertextFromKeyedMeta(curKM)
			case blobHash != "":
				var rawBlob []byte
				if bErr := rt.tx.QueryRowContext(context.Background(),
					`SELECT body_json FROM mem_objects WHERE hash = ? AND kind = 'blob'`, blobHash,
				).Scan(&rawBlob); bErr == nil {
					if bp, ok := decodeBlobPayloadLite(rawBlob); ok && len(bp.KeyedMeta) > 0 {
						preservedCT = extractCiphertextFromKeyedMeta(bp.KeyedMeta)
					}
				}
			}
		}
	}
	if _, err := rt.tx.ExecContext(context.Background(),
		`UPDATE fragments SET data = NULL, ciphertext = ?, keyed_meta = NULL, triples_json = NULL, chirp_url = '', forgotten = 1 WHERE shard = ? AND seq = ?`,
		preservedCT, shard, seq,
	); err != nil {
		return err
	}
	if _, err := rt.tx.ExecContext(context.Background(), `DELETE FROM fragment_claims WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
		return fmt.Errorf("store: shred fragment_claims: %w", err)
	}
	if _, err := rt.tx.ExecContext(context.Background(), `DELETE FROM fragments_fts WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
		return fmt.Errorf("store: shred fragments_fts: %w", err)
	}
	return nil
}

func (rt *RepoTx) GetMemObject(hash string) (string, []byte, error) {
	var kind string
	var body []byte
	err := rt.tx.QueryRowContext(context.Background(), `SELECT kind, body_json FROM mem_objects WHERE hash = ?`, hash).Scan(&kind, &body)
	return kind, body, err
}

func (rt *RepoTx) SaveMemCommit(r MemCommitRow) error {
	if r.AnchorN == 0 && r.AnchorTxID == "" {
		r.AnchorN = -1
	}
	if len(r.ParentsJSON) == 0 {
		r.ParentsJSON = []byte("[]")
	}
	_, err := rt.tx.ExecContext(context.Background(), `
		INSERT OR IGNORE INTO mem_commits (
			commit_hash, repo, branch, origin_repo, origin_branch, origin_seq, seq, commit_kind, tree_hash, mpe_root, parents_json,
			author_pub, model_id, policy_commit, ontology_commit, message, timestamp, signature,
			anchor_txid, anchor_n, fragment_leaf, git_meta_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.CommitHash, r.Repo, r.Branch, r.OriginRepo, r.OriginBranch, r.OriginSeq, r.Seq, r.CommitKind, r.TreeHash, r.MPERoot, r.ParentsJSON,
		r.AuthorPub, r.ModelID, r.PolicyCommit, r.OntologyCommit, r.Message, r.Timestamp, r.Signature,
		r.AnchorTxID, r.AnchorN, r.FragmentLeaf, r.GitMetaJSON,
	)
	return err
}

func (rt *RepoTx) GetMemCommit(commitHash string) (MemCommitRow, error) {
	return scanMemCommit(rt.tx.QueryRowContext(context.Background(), `SELECT `+memCommitSelectCols+` FROM mem_commits WHERE commit_hash = ?`, commitHash))
}

func (rt *RepoTx) GetMemBranch(repo, branch string) (MemBranchRow, error) {
	var r MemBranchRow
	err := rt.tx.QueryRowContext(context.Background(), `
		SELECT repo, branch, head_commit, genesis_pub, genesis_shard_id, updated_at
		FROM mem_branches WHERE repo = ? AND branch = ?`, repo, branch).
		Scan(&r.Repo, &r.Branch, &r.HeadCommit, &r.GenesisPub, &r.GenesisShardID, &r.UpdatedAt)
	return r, err
}

func (rt *RepoTx) UpsertMemBranch(r MemBranchRow) error {
	var exPub, exID, exHead string
	err := rt.tx.QueryRowContext(context.Background(), `SELECT head_commit, genesis_pub, genesis_shard_id FROM mem_branches WHERE repo = ? AND branch = ?`, r.Repo, r.Branch).
		Scan(&exHead, &exPub, &exID)
	if err == nil {
		if r.HeadCommit == "" {
			r.HeadCommit = exHead
		}
		if r.GenesisPub == "" {
			r.GenesisPub = exPub
		}
		if r.GenesisShardID == "" {
			r.GenesisShardID = exID
		}
		_, err = rt.tx.ExecContext(context.Background(), `
			UPDATE mem_branches SET head_commit = ?, genesis_pub = ?, genesis_shard_id = ?, updated_at = ?
			WHERE repo = ? AND branch = ?`,
			r.HeadCommit, r.GenesisPub, r.GenesisShardID, r.UpdatedAt, r.Repo, r.Branch,
		)
		return err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = rt.tx.ExecContext(context.Background(), `
		INSERT INTO mem_branches (repo, branch, head_commit, genesis_pub, genesis_shard_id, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		r.Repo, r.Branch, r.HeadCommit, r.GenesisPub, r.GenesisShardID, r.UpdatedAt,
	)
	return err
}

// CompareAndSwapMemBranch atomically advances (repo, branch) only if its current head equals expectedHead.
func (rt *RepoTx) CompareAndSwapMemBranch(r MemBranchRow, expectedHead string) error {
	var exPub, exID, exHead string
	err := rt.tx.QueryRowContext(context.Background(), `SELECT head_commit, genesis_pub, genesis_shard_id FROM mem_branches WHERE repo = ? AND branch = ?`, r.Repo, r.Branch).
		Scan(&exHead, &exPub, &exID)
	if errors.Is(err, sql.ErrNoRows) {
		if expectedHead != "" {
			return fmt.Errorf("%w: %s/%s missing expected head %q", ErrBranchConflict, r.Repo, r.Branch, expectedHead)
		}
		_, err = rt.tx.ExecContext(context.Background(), `
			INSERT INTO mem_branches (repo, branch, head_commit, genesis_pub, genesis_shard_id, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)`,
			r.Repo, r.Branch, r.HeadCommit, r.GenesisPub, r.GenesisShardID, r.UpdatedAt,
		)
		return err
	}
	if err != nil {
		return err
	}
	if exHead != expectedHead {
		return fmt.Errorf("%w: %s/%s expected head %q got %q", ErrBranchConflict, r.Repo, r.Branch, expectedHead, exHead)
	}
	if r.HeadCommit == "" {
		r.HeadCommit = exHead
	}
	if r.GenesisPub == "" {
		r.GenesisPub = exPub
	}
	if r.GenesisShardID == "" {
		r.GenesisShardID = exID
	}
	res, uErr := rt.tx.ExecContext(context.Background(), `
		UPDATE mem_branches SET head_commit = ?, genesis_pub = ?, genesis_shard_id = ?, updated_at = ?
		WHERE repo = ? AND branch = ? AND head_commit = ?`,
		r.HeadCommit, r.GenesisPub, r.GenesisShardID, r.UpdatedAt, r.Repo, r.Branch, expectedHead,
	)
	if uErr != nil {
		return uErr
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s/%s head changed concurrently", ErrBranchConflict, r.Repo, r.Branch)
	}
	return nil
}

func (rt *RepoTx) SaveBatchAnchorStrict(anchor BatchAnchor) error {
	return saveBatchAnchorStrictExec(rt.tx, anchor)
}

// UpsertMemBranch saves or updates a branch ref (preserving existing GenesisPub/GenesisShardID if omitted).
func (d *DB) UpsertMemBranch(r MemBranchRow) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var exPub, exID, exHead string
	err := d.sql.QueryRowContext(context.Background(), `SELECT head_commit, genesis_pub, genesis_shard_id FROM mem_branches WHERE repo = ? AND branch = ?`, r.Repo, r.Branch).
		Scan(&exHead, &exPub, &exID)
	if err == nil {
		if r.HeadCommit == "" {
			r.HeadCommit = exHead
		}
		if r.GenesisPub == "" {
			r.GenesisPub = exPub
		}
		if r.GenesisShardID == "" {
			r.GenesisShardID = exID
		}
		_, err = d.sql.ExecContext(context.Background(), `
			UPDATE mem_branches SET head_commit = ?, genesis_pub = ?, genesis_shard_id = ?, updated_at = ?
			WHERE repo = ? AND branch = ?`,
			r.HeadCommit, r.GenesisPub, r.GenesisShardID, r.UpdatedAt, r.Repo, r.Branch,
		)
		return err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = d.sql.ExecContext(context.Background(), `
		INSERT INTO mem_branches (repo, branch, head_commit, genesis_pub, genesis_shard_id, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		r.Repo, r.Branch, r.HeadCommit, r.GenesisPub, r.GenesisShardID, r.UpdatedAt,
	)
	return err
}

// CreateMemBranchStrict inserts a brand-new branch and returns ErrBranchConflict if it already exists.
func (d *DB) CreateMemBranchStrict(r MemBranchRow) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var exists int
	if err := d.sql.QueryRowContext(context.Background(), `SELECT 1 FROM mem_branches WHERE repo = ? AND branch = ?`, r.Repo, r.Branch).Scan(&exists); err == nil {
		return fmt.Errorf("%w: branch %s/%s already exists", ErrBranchConflict, r.Repo, r.Branch)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err := d.sql.ExecContext(context.Background(), `
		INSERT INTO mem_branches (repo, branch, head_commit, genesis_pub, genesis_shard_id, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		r.Repo, r.Branch, r.HeadCommit, r.GenesisPub, r.GenesisShardID, r.UpdatedAt,
	)
	return err
}

// GetMemBranch returns the branch record for (repo, branch).
func (d *DB) GetMemBranch(repo, branch string) (MemBranchRow, error) {
	rdb, release := d.rdb()
	defer release()
	var r MemBranchRow
	err := rdb.QueryRowContext(context.Background(), `
		SELECT repo, branch, head_commit, genesis_pub, genesis_shard_id, updated_at
		FROM mem_branches WHERE repo = ? AND branch = ?`, repo, branch).
		Scan(&r.Repo, &r.Branch, &r.HeadCommit, &r.GenesisPub, &r.GenesisShardID, &r.UpdatedAt)
	return r, err
}

// ListMemBranches returns all branches of repo ordered with main first.
func (d *DB) ListMemBranches(repo string) ([]MemBranchRow, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT repo, branch, head_commit, genesis_pub, genesis_shard_id, updated_at
		FROM mem_branches WHERE repo = ?
		ORDER BY CASE WHEN branch = 'main' THEN 0 ELSE 1 END, branch ASC`, repo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemBranchRow
	for rows.Next() {
		var r MemBranchRow
		if err := rows.Scan(&r.Repo, &r.Branch, &r.HeadCommit, &r.GenesisPub, &r.GenesisShardID, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAllMemRepos returns the union of all repo names from fragments and mem_branches.
func (d *DB) ListAllMemRepos() ([]string, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT DISTINCT name FROM (
			SELECT shard AS name FROM fragments
			UNION
			SELECT repo AS name FROM mem_branches
		) ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// SaveMemTag inserts an immutable checkpoint tag (fails if tag already exists in repo).
func (d *DB) SaveMemTag(t MemTagRow) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t.AnchorN == 0 && t.AnchorTxID == "" {
		t.AnchorN = -1
	}
	_, err := d.sql.ExecContext(context.Background(), `
		INSERT INTO mem_tags (repo, tag, commit_hash, anchor_txid, anchor_n, message, author_pub, signature, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.Repo, t.Tag, t.CommitHash, t.AnchorTxID, t.AnchorN, t.Message, t.AuthorPub, t.Signature, t.CreatedAt,
	)
	return err
}

// GetMemTag fetches one tag record by (repo, tag).
func (d *DB) GetMemTag(repo, tag string) (MemTagRow, error) {
	rdb, release := d.rdb()
	defer release()
	var r MemTagRow
	err := rdb.QueryRowContext(context.Background(), `
		SELECT repo, tag, commit_hash, anchor_txid, anchor_n, message, author_pub, signature, created_at
		FROM mem_tags WHERE repo = ? AND tag = ?`, repo, tag).
		Scan(&r.Repo, &r.Tag, &r.CommitHash, &r.AnchorTxID, &r.AnchorN, &r.Message, &r.AuthorPub, &r.Signature, &r.CreatedAt)
	return r, err
}

// ListMemTags returns all tags in repo ordered newest first.
func (d *DB) ListMemTags(repo string) ([]MemTagRow, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT repo, tag, commit_hash, anchor_txid, anchor_n, message, author_pub, signature, created_at
		FROM mem_tags WHERE repo = ? ORDER BY created_at DESC, tag ASC`, repo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemTagRow
	for rows.Next() {
		var r MemTagRow
		if err := rows.Scan(&r.Repo, &r.Tag, &r.CommitHash, &r.AnchorTxID, &r.AnchorN, &r.Message, &r.AuthorPub, &r.Signature, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
