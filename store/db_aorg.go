package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

// FragmentClaimRow persists metadata (and plaintext ONLY for non-encrypted public fragments)
// for one MPE-committed atomic claim \phi_{i,k} inside (Shard, Seq).
type FragmentClaimRow struct {
	Shard         string `json:"shard"`
	Seq           int64  `json:"seq"`
	ClaimIdx      int    `json:"claimIdx"`
	ClaimHash     string `json:"claimHash"`
	StartOffset   int    `json:"startOffset"`
	EndOffset     int    `json:"endOffset"`
	Text          string `json:"text,omitempty"`
	Literal       string `json:"literal,omitempty"`
	AssertionHash string `json:"assertionHash,omitempty"`
	AssertionJSON string `json:"assertionJson,omitempty"`
	SubjectNorm   string `json:"subjectNorm,omitempty"`
	PredicateNorm string `json:"predicateNorm,omitempty"`
	ObjectType    string `json:"objectType,omitempty"`
	CreatedAt     int64  `json:"createdAt"`
}

// AORGEdgeRow indexes one directed edge (FromShard#FromSeq[#FromClaimIdx] -> ToShard#ToSeq[#ToClaimIdx])
// in the Append-Only Reasoning Graph (arXiv:2506.13246, AORG.tla) for O(1) bidirectional cross-shard traversal.
type AORGEdgeRow struct {
	FromShard       string `json:"fromShard"`
	FromSeq         int64  `json:"fromSeq"`
	FromClaimIdx    int    `json:"fromClaimIdx"` // -1 = whole source fragment
	ToShard         string `json:"toShard"`
	ToSeq           int64  `json:"toSeq"`
	ToClaimIdx      int    `json:"toClaimIdx"` // -1 = whole target fragment
	TargetHDP       string `json:"targetHdp"`
	TargetLeaf      string `json:"targetLeaf"`
	TargetClaimHash string `json:"targetClaimHash,omitempty"`
	Kind            string `json:"kind"`
	Reason          string `json:"reason,omitempty"`
	CreatedAt       int64  `json:"createdAt"`
	FromBatchN      int64  `json:"fromBatchN"`
}

func migrateAORGTx(tx *sql.Tx) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS fragment_claims (
	shard          TEXT    NOT NULL,
	seq            INTEGER NOT NULL,
	claim_idx      INTEGER NOT NULL,
	claim_hash     TEXT    NOT NULL,
	start_offset   INTEGER NOT NULL DEFAULT 0,
	end_offset     INTEGER NOT NULL DEFAULT 0,
	text           TEXT    NOT NULL DEFAULT '',
	literal        TEXT    NOT NULL DEFAULT '',
	assertion_hash TEXT    NOT NULL DEFAULT '',
	assertion_json TEXT    NOT NULL DEFAULT '',
	subject_norm   TEXT    NOT NULL DEFAULT '',
	predicate_norm TEXT    NOT NULL DEFAULT '',
	object_type    TEXT    NOT NULL DEFAULT '',
	created_at     INTEGER NOT NULL,
	PRIMARY KEY (shard, seq, claim_idx)
);
CREATE INDEX IF NOT EXISTS idx_fragment_claims_hash ON fragment_claims(shard, claim_hash);

CREATE TABLE IF NOT EXISTS aorg_edges (
	from_shard        TEXT    NOT NULL,
	from_seq          INTEGER NOT NULL,
	from_claim_idx    INTEGER NOT NULL DEFAULT -1,
	to_shard          TEXT    NOT NULL,
	to_seq            INTEGER NOT NULL DEFAULT 0,
	to_claim_idx      INTEGER NOT NULL DEFAULT -1,
	target_hdp        TEXT    NOT NULL,
	target_leaf       TEXT    NOT NULL,
	target_claim_hash TEXT    NOT NULL DEFAULT '',
	kind              TEXT    NOT NULL,
	reason            TEXT    NOT NULL DEFAULT '',
	created_at        INTEGER NOT NULL,
	PRIMARY KEY (from_shard, from_seq, from_claim_idx, to_shard, target_leaf, to_claim_idx, kind)
);
CREATE INDEX IF NOT EXISTS idx_aorg_to_coord ON aorg_edges(to_shard, to_seq, to_claim_idx);
CREATE INDEX IF NOT EXISTS idx_aorg_to_hdp   ON aorg_edges(to_shard, target_hdp);
CREATE INDEX IF NOT EXISTS idx_aorg_from     ON aorg_edges(from_shard, from_seq);
`
	ctx := context.Background()
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("store: migrate aorg tables: %w", err)
	}
	for _, col := range []struct{ name, def string }{
		{"assertion_hash", "TEXT NOT NULL DEFAULT ''"},
		{"assertion_json", "TEXT NOT NULL DEFAULT ''"},
		{"subject_norm", "TEXT NOT NULL DEFAULT ''"},
		{"predicate_norm", "TEXT NOT NULL DEFAULT ''"},
		{"object_type", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureColumnTx(tx, "fragment_claims", col.name, col.def); err != nil {
			return fmt.Errorf("store: ensure fragment_claims.%s: %w", col.name, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_fragment_claims_spo ON fragment_claims(shard, subject_norm, predicate_norm)`); err != nil {
		return fmt.Errorf("store: ensure idx_fragment_claims_spo: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM fragment_claims
		WHERE EXISTS (
			SELECT 1 FROM fragments f
			WHERE f.shard = fragment_claims.shard AND f.seq = fragment_claims.seq AND f.forgotten = 1
		)`); err != nil {
		return fmt.Errorf("store: clean forgotten fragment_claims: %w", err)
	}
	return backfillAORGEdgesTx(tx)
}

type backfillFragLite struct {
	shard      string
	seq        int64
	prov       []byte
	supersedes int64
	createdAt  int64
}

func loadBackfillFragmentsTx(ctx context.Context, tx *sql.Tx) ([]backfillFragLite, error) {
	rows, err := tx.QueryContext(ctx, `SELECT shard, seq, provenance, supersedes, created_at FROM fragments ORDER BY shard ASC, seq ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: query fragments for aorg backfill: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var list []backfillFragLite
	for rows.Next() {
		var f backfillFragLite
		if sErr := rows.Scan(&f.shard, &f.seq, &f.prov, &f.supersedes, &f.createdAt); sErr != nil {
			return nil, sErr
		}
		list = append(list, f)
	}
	if rErr := rows.Err(); rErr != nil {
		return nil, rErr
	}
	return list, nil
}

func backfillAORGEdgesTx(tx *sql.Tx) error {
	ctx := context.Background()
	var done int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM kv WHERE key = 'aorg_edges_backfill_v1' LIMIT 1`).Scan(&done)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: check aorg backfill sentinel: %w", err)
	}

	list, err := loadBackfillFragmentsTx(ctx, tx)
	if err != nil {
		return err
	}

	for _, f := range list {
		if bErr := indexFragmentAORGEdgesTx(tx, FragmentRecord{
			Shard:      f.shard,
			Seq:        f.seq,
			Provenance: f.prov,
			Supersedes: f.supersedes,
			CreatedAt:  f.createdAt,
		}); bErr != nil {
			return fmt.Errorf("store: backfill aorg edges for %s#%d: %w", f.shard, f.seq, bErr)
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO kv (key, value) VALUES ('aorg_edges_backfill_v1', ?)`, []byte("1"))
	return err
}

func indexFragmentAORGEdgesTx(tx *sql.Tx, rec FragmentRecord) error {
	var edges []core.RefinementEdge
	if len(rec.Provenance) > 0 {
		if prov, err := core.ParseProvenance(rec.Provenance); err == nil && len(prov.Refines) > 0 {
			edges = append(edges, prov.Refines...)
		}
	}
	hasExplicitSup := false
	for _, e := range edges {
		tShard := strings.TrimSpace(e.TargetShard)
		if tShard == "" {
			tShard = rec.Shard
		}
		if e.Kind == core.RefinementSupersedes && tShard == rec.Shard && e.TargetSeq == rec.Supersedes {
			hasExplicitSup = true
		}
	}
	if rec.Supersedes > 0 && rec.Supersedes != rec.Seq && !hasExplicitSup {
		var tHDP, tLeaf string
		if qErr := tx.QueryRowContext(context.Background(),
			`SELECT hdp, leaf FROM fragments WHERE shard = ? AND seq = ?`,
			rec.Shard, rec.Supersedes,
		).Scan(&tHDP, &tLeaf); qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
			return fmt.Errorf("store: lookup superseded fragment %s#%d: %w", rec.Shard, rec.Supersedes, qErr)
		}
		if tLeaf == "" {
			tLeaf = fmt.Sprintf("seq:%d", rec.Supersedes)
		}
		edges = append(edges, core.RefinementEdge{
			TargetShard: rec.Shard,
			TargetSeq:   rec.Supersedes,
			TargetHDP:   tHDP,
			TargetLeaf:  tLeaf,
			Kind:        core.RefinementSupersedes,
		})
	}
	if len(edges) == 0 {
		return nil
	}

	ctx := context.Background()
	for _, e := range edges {
		toShard := strings.TrimSpace(e.TargetShard)
		if toShard == "" {
			toShard = rec.Shard
		}
		toSeq := e.TargetSeq
		tHDP := strings.ToLower(strings.TrimSpace(e.TargetHDP))
		tLeaf := strings.ToLower(strings.TrimSpace(e.TargetLeaf))
		if toSeq <= 0 && tHDP != "" {
			if qErr := tx.QueryRowContext(ctx, `SELECT seq, leaf FROM fragments WHERE shard = ? AND lower(hdp) = ?`, toShard, tHDP).Scan(&toSeq, &tLeaf); qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
				return fmt.Errorf("store: resolve aorg_edge target hdp %s/%s: %w", toShard, tHDP, qErr)
			}
		}
		if tLeaf == "" {
			tLeaf = fmt.Sprintf("seq:%d", toSeq)
		}
		fromClaim := -1
		if e.SourceClaim != nil {
			fromClaim = *e.SourceClaim
		}
		toClaim := -1
		if e.TargetClaim != nil {
			toClaim = *e.TargetClaim
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT OR REPLACE INTO aorg_edges (
				from_shard, from_seq, from_claim_idx, to_shard, to_seq, to_claim_idx,
				target_hdp, target_leaf, target_claim_hash, kind, reason, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.Shard, rec.Seq, fromClaim, toShard, toSeq, toClaim,
			tHDP, strings.ToLower(tLeaf), strings.ToLower(strings.TrimSpace(e.TargetClaimHash)),
			string(e.Kind), e.Reason, rec.CreatedAt,
		); err != nil {
			return fmt.Errorf("store: insert aorg_edge: %w", err)
		}
	}
	return nil
}

// RebindImportedAORGEdges updates intra-capsule AORG edges on newly imported fragments when
// imported under a new Memory name (targetShard != originRepo) or merged at shifted sequence numbers.
func (rt *RepoTx) RebindImportedAORGEdges(targetShard, originRepo string, importedSeqs []int64, seqMap map[int64]int64) error {
	if len(importedSeqs) == 0 {
		return nil
	}
	ctx := context.Background()
	edgeFromSeqs, err := rt.listAORGEdgeSourceSeqs(ctx, targetShard)
	if err != nil || len(edgeFromSeqs) == 0 {
		return err
	}
	orig := strings.TrimSpace(originRepo)

	for _, fromSeq := range importedSeqs {
		if !edgeFromSeqs[fromSeq] {
			continue
		}
		// 1. Rebind by exact committed target_hdp when the target fragment also lives in targetShard.
		if _, err := rt.tx.ExecContext(ctx, `
			UPDATE OR REPLACE aorg_edges
			SET to_shard = ?,
			    to_seq = COALESCE((SELECT tf.seq FROM fragments tf WHERE tf.shard = ? AND lower(tf.hdp) = aorg_edges.target_hdp LIMIT 1), to_seq)
			WHERE from_shard = ? AND from_seq = ? AND target_hdp != ''
			  AND (to_shard = ? OR (? != '' AND to_shard = ?))
			  AND EXISTS (SELECT 1 FROM fragments tf WHERE tf.shard = ? AND lower(tf.hdp) = aorg_edges.target_hdp)`,
			targetShard, targetShard, targetShard, fromSeq, targetShard, orig, orig, targetShard,
		); err != nil {
			return err
		}
		if err := rt.rebindUntargetedEdgesAtomic(ctx, targetShard, orig, fromSeq, seqMap); err != nil {
			return err
		}
	}
	return nil
}

func (rt *RepoTx) listAORGEdgeSourceSeqs(ctx context.Context, targetShard string) (map[int64]bool, error) {
	rows, err := rt.tx.QueryContext(ctx, `SELECT DISTINCT from_seq FROM aorg_edges WHERE from_shard = ?`, targetShard)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[int64]bool)
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			return nil, err
		}
		out[seq] = true
	}
	return out, rows.Err()
}

func (rt *RepoTx) rebindUntargetedEdgesAtomic(
	ctx context.Context,
	targetShard, orig string,
	fromSeq int64,
	seqMap map[int64]int64,
) error {
	rows, err := rt.tx.QueryContext(ctx, `
		SELECT DISTINCT to_seq FROM aorg_edges
		WHERE from_shard = ? AND from_seq = ? AND target_hdp = ''
		  AND (to_shard = ? OR (? != '' AND to_shard = ?))`,
		targetShard, fromSeq, targetShard, orig, orig,
	)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var existingTargets []int64
	for rows.Next() {
		var ts int64
		if sErr := rows.Scan(&ts); sErr != nil {
			return sErr
		}
		existingTargets = append(existingTargets, ts)
	}
	if rErr := rows.Err(); rErr != nil {
		return rErr
	}
	_ = rows.Close()
	if len(existingTargets) == 0 {
		return nil
	}
	slices.Sort(existingTargets)

	var whenClauses []string
	var inMarks []string
	var caseArgs []any
	var inArgs []any
	needsUpdate := false
	for _, oldSeq := range existingTargets {
		newSeq := seqMap[oldSeq]
		if newSeq <= 0 || newSeq == fromSeq {
			continue
		}
		if oldSeq != newSeq || (orig != "" && orig != targetShard) {
			needsUpdate = true
		}
		whenClauses = append(whenClauses, "WHEN ? THEN ?")
		caseArgs = append(caseArgs, oldSeq, newSeq)
		inMarks = append(inMarks, "?")
		inArgs = append(inArgs, oldSeq)
	}
	if !needsUpdate || len(whenClauses) == 0 {
		return nil
	}
	args := make([]any, 0, 1+len(caseArgs)+5+len(inArgs))
	args = append(args, targetShard)
	args = append(args, caseArgs...)
	args = append(args, targetShard, fromSeq, targetShard, orig, orig)
	args = append(args, inArgs...)

	query := "UPDATE OR REPLACE aorg_edges SET to_shard = ?, to_seq = CASE to_seq " + //nolint:gosec // placeholders only; zero user strings interpolated
		strings.Join(whenClauses, " ") +
		" ELSE to_seq END WHERE from_shard = ? AND from_seq = ? AND target_hdp = '' AND (to_shard = ? OR (? != '' AND to_shard = ?)) AND to_seq IN (" +
		strings.Join(inMarks, ", ") + ")"
	_, err = rt.tx.ExecContext(ctx, query, args...)
	return err
}

// SaveFragmentClaims persists per-claim index metadata inside an active RepoTx.
// Enforces Zero-Plaintext-at-Rest: whenever encrypted is true (CLKA or Borg), text, literal,
// and all structured assertion metadata are stored empty (”).
func (rt *RepoTx) SaveFragmentClaims(shard string, seq int64, claims []protocol.AtomicClaim, encrypted bool, createdAt int64) error {
	if len(claims) == 0 {
		return nil
	}
	ctx := context.Background()
	for _, c := range claims {
		txt := c.Text
		lit := c.Literal
		var assertHash, assertJSON, subjNorm, predNorm, objType string
		if encrypted {
			txt = ""
			lit = ""
		} else if c.Assertion != nil {
			na := protocol.NormalizeAssertion(*c.Assertion)
			assertHash = strings.ToLower(strings.TrimSpace(na.AssertionHash))
			if raw, mErr := json.Marshal(na); mErr == nil {
				assertJSON = string(raw)
			}
			subjNorm = strings.ToLower(strings.TrimSpace(na.Subject))
			predNorm = strings.ToLower(strings.TrimSpace(na.Predicate))
			objType = strings.ToLower(strings.TrimSpace(na.ObjectType))
		}
		if _, err := rt.tx.ExecContext(ctx, `
			INSERT OR REPLACE INTO fragment_claims (
				shard, seq, claim_idx, claim_hash, start_offset, end_offset, text, literal,
				assertion_hash, assertion_json, subject_norm, predicate_norm, object_type, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			shard, seq, c.Index, strings.ToLower(strings.TrimSpace(c.ClaimHash)),
			c.StartOffset, c.EndOffset, txt, lit,
			assertHash, assertJSON, subjNorm, predNorm, objType, createdAt,
		); err != nil {
			return fmt.Errorf("store: save fragment_claim %s#%d#%d: %w", shard, seq, c.Index, err)
		}
	}
	return nil
}

// ListFragmentClaims returns all persisted claim rows for (shard, seq) ordered by claim_idx ASC.
func (d *DB) ListFragmentClaims(shard string, seq int64) ([]FragmentClaimRow, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT shard, seq, claim_idx, claim_hash, start_offset, end_offset, text, literal,
		       assertion_hash, assertion_json, subject_norm, predicate_norm, object_type, created_at
		FROM fragment_claims
		WHERE shard = ? AND seq = ?
		ORDER BY claim_idx ASC`, shard, seq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentClaimRow
	for rows.Next() {
		var r FragmentClaimRow
		if err := rows.Scan(
			&r.Shard, &r.Seq, &r.ClaimIdx, &r.ClaimHash, &r.StartOffset, &r.EndOffset, &r.Text, &r.Literal,
			&r.AssertionHash, &r.AssertionJSON, &r.SubjectNorm, &r.PredicateNorm, &r.ObjectType, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetFragmentClaim fetches a single persisted claim row by (shard, seq, claimIdx).
func (d *DB) GetFragmentClaim(shard string, seq int64, claimIdx int) (FragmentClaimRow, error) {
	rdb, release := d.rdb()
	defer release()
	var r FragmentClaimRow
	err := rdb.QueryRowContext(context.Background(), `
		SELECT shard, seq, claim_idx, claim_hash, start_offset, end_offset, text, literal,
		       assertion_hash, assertion_json, subject_norm, predicate_norm, object_type, created_at
		FROM fragment_claims
		WHERE shard = ? AND seq = ? AND claim_idx = ?`, shard, seq, claimIdx,
	).Scan(
		&r.Shard, &r.Seq, &r.ClaimIdx, &r.ClaimHash, &r.StartOffset, &r.EndOffset, &r.Text, &r.Literal,
		&r.AssertionHash, &r.AssertionJSON, &r.SubjectNorm, &r.PredicateNorm, &r.ObjectType, &r.CreatedAt,
	)
	return r, err
}

// ListShardClaimsBySubjectPredicate returns non-forgotten public claims in shard matching (subjectNorm, predicateNorm).
func (d *DB) ListShardClaimsBySubjectPredicate(shard, subjectNorm, predicateNorm string) ([]FragmentClaimRow, error) {
	sNorm := strings.ToLower(strings.TrimSpace(subjectNorm))
	pNorm := strings.ToLower(strings.TrimSpace(predicateNorm))
	if shard == "" || sNorm == "" || pNorm == "" {
		return nil, nil
	}
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT fc.shard, fc.seq, fc.claim_idx, fc.claim_hash, fc.start_offset, fc.end_offset, fc.text, fc.literal,
		       fc.assertion_hash, fc.assertion_json, fc.subject_norm, fc.predicate_norm, fc.object_type, fc.created_at
		FROM fragment_claims fc
		JOIN fragments f ON f.shard = fc.shard AND f.seq = fc.seq
		WHERE fc.shard = ? AND fc.subject_norm = ? AND fc.predicate_norm = ? AND f.forgotten = 0
		ORDER BY fc.seq ASC, fc.claim_idx ASC`, shard, sNorm, pNorm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentClaimRow
	for rows.Next() {
		var r FragmentClaimRow
		if err := rows.Scan(
			&r.Shard, &r.Seq, &r.ClaimIdx, &r.ClaimHash, &r.StartOffset, &r.EndOffset, &r.Text, &r.Literal,
			&r.AssertionHash, &r.AssertionJSON, &r.SubjectNorm, &r.PredicateNorm, &r.ObjectType, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const aorgEdgeSelectCols = `
	e.from_shard, e.from_seq, e.from_claim_idx, e.to_shard,
	CASE WHEN e.to_seq > 0 THEN e.to_seq
	     ELSE COALESCE((SELECT tf.seq FROM fragments tf WHERE tf.shard = e.to_shard AND lower(tf.hdp) = e.target_hdp LIMIT 1), 0)
	END,
	e.to_claim_idx,
	e.target_hdp, e.target_leaf, e.target_claim_hash, e.kind, e.reason, e.created_at,
	COALESCE(f.batch_n, -1)`

func scanAORGEdge(s scanner) (AORGEdgeRow, error) {
	var r AORGEdgeRow
	err := s.Scan(
		&r.FromShard, &r.FromSeq, &r.FromClaimIdx, &r.ToShard, &r.ToSeq, &r.ToClaimIdx,
		&r.TargetHDP, &r.TargetLeaf, &r.TargetClaimHash, &r.Kind, &r.Reason, &r.CreatedAt,
		&r.FromBatchN,
	)
	return r, err
}

// ListAORGChildren returns all active (non-forgotten) incoming edges targeting (toShard, toSeq) or toHDP across ALL shards.
func (d *DB) ListAORGChildren(toShard string, toSeq int64, toHDP string) ([]AORGEdgeRow, error) {
	return d.ListAORGChildrenOpts(toShard, toSeq, toHDP, false)
}

// ListAORGChildrenOpts returns incoming edges targeting (toShard, toSeq) or toHDP, optionally including forgotten sources (for historical height replay).
func (d *DB) ListAORGChildrenOpts(toShard string, toSeq int64, toHDP string, includeForgotten bool) ([]AORGEdgeRow, error) {
	rdb, release := d.rdb()
	defer release()
	normHDP := strings.ToLower(strings.TrimSpace(toHDP))
	forgottenClause := "f.forgotten = 0 AND "
	if includeForgotten {
		forgottenClause = ""
	}
	var (
		rows *sql.Rows
		err  error
	)
	switch {
	case toSeq > 0 && normHDP != "":
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT `+aorgEdgeSelectCols+`
			FROM aorg_edges e
			JOIN fragments f ON f.shard = e.from_shard AND f.seq = e.from_seq
			WHERE `+forgottenClause+`e.to_shard = ? AND (e.to_seq = ? OR e.target_hdp = ?)
			ORDER BY e.created_at ASC, e.from_shard ASC, e.from_seq ASC, e.from_claim_idx ASC`,
			toShard, toSeq, normHDP)
	case toSeq > 0:
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT `+aorgEdgeSelectCols+`
			FROM aorg_edges e
			JOIN fragments f ON f.shard = e.from_shard AND f.seq = e.from_seq
			WHERE `+forgottenClause+`e.to_shard = ? AND e.to_seq = ?
			ORDER BY e.created_at ASC, e.from_shard ASC, e.from_seq ASC, e.from_claim_idx ASC`,
			toShard, toSeq)
	default:
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT `+aorgEdgeSelectCols+`
			FROM aorg_edges e
			JOIN fragments f ON f.shard = e.from_shard AND f.seq = e.from_seq
			WHERE `+forgottenClause+`e.to_shard = ? AND e.target_hdp = ?
			ORDER BY e.created_at ASC, e.from_shard ASC, e.from_seq ASC, e.from_claim_idx ASC`,
			toShard, normHDP)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AORGEdgeRow
	for rows.Next() {
		r, sErr := scanAORGEdge(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListShardAORGIncomingEdges returns all active incoming edges (from any shard) targeting fragments in toShard in 1 query.
func (d *DB) ListShardAORGIncomingEdges(toShard string) ([]AORGEdgeRow, error) {
	return d.ListShardAORGIncomingEdgesOpts(toShard, false)
}

// ListShardAORGIncomingEdgesOpts returns incoming edges targeting toShard, optionally including forgotten source fragments.
func (d *DB) ListShardAORGIncomingEdgesOpts(toShard string, includeForgotten bool) ([]AORGEdgeRow, error) {
	rdb, release := d.rdb()
	defer release()
	forgottenClause := "f.forgotten = 0 AND "
	if includeForgotten {
		forgottenClause = ""
	}
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT `+aorgEdgeSelectCols+`
		FROM aorg_edges e
		JOIN fragments f ON f.shard = e.from_shard AND f.seq = e.from_seq
		WHERE `+forgottenClause+`e.to_shard = ?
		ORDER BY e.created_at ASC, e.from_shard ASC, e.from_seq ASC, e.from_claim_idx ASC`,
		toShard)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AORGEdgeRow
	for rows.Next() {
		r, sErr := scanAORGEdge(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListShardAORGOutgoingSeqs returns distinct non-forgotten fragment seqs in fromShard that commit outgoing AORG edges.
func (d *DB) ListShardAORGOutgoingSeqs(fromShard string) ([]int64, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT DISTINCT e.from_seq
		FROM aorg_edges e
		JOIN fragments f ON f.shard = e.from_shard AND f.seq = e.from_seq
		WHERE f.forgotten = 0 AND e.from_shard = ?
		ORDER BY e.from_seq ASC`,
		fromShard)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var sq int64
		if sErr := rows.Scan(&sq); sErr != nil {
			return nil, sErr
		}
		out = append(out, sq)
	}
	return out, rows.Err()
}

// ListAORGParents returns all outgoing premise/refinement edges committed by (fromShard, fromSeq).
func (d *DB) ListAORGParents(fromShard string, fromSeq int64) ([]AORGEdgeRow, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `
		SELECT `+aorgEdgeSelectCols+`
		FROM aorg_edges e
		JOIN fragments f ON f.shard = e.from_shard AND f.seq = e.from_seq
		WHERE e.from_shard = ? AND e.from_seq = ?
		ORDER BY e.from_claim_idx ASC, e.to_shard ASC, e.to_seq ASC, e.to_claim_idx ASC`,
		fromShard, fromSeq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AORGEdgeRow
	for rows.Next() {
		r, sErr := scanAORGEdge(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
