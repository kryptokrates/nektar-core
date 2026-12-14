package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"
)

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type blobPayloadLite struct {
	Inline    []byte
	KeyedMeta []byte
	Forgotten bool
	Redacted  bool
}

func decodeBlobPayloadLite(raw []byte) (blobPayloadLite, bool) {
	if len(raw) == 0 {
		return blobPayloadLite{}, false
	}
	if raw[0] == '{' {
		var j struct {
			Inline    []byte `json:"inline"`
			KeyedMeta []byte `json:"keyedMeta"`
			Forgotten bool   `json:"forgotten"`
			Redacted  bool   `json:"redacted"`
		}
		if json.Unmarshal(raw, &j) != nil {
			return blobPayloadLite{}, false
		}
		return blobPayloadLite{
			Inline:    j.Inline,
			KeyedMeta: j.KeyedMeta,
			Forgotten: j.Forgotten,
			Redacted:  j.Redacted,
		}, true
	}
	v, err := cbor.DecodeValue(raw)
	if err != nil {
		return blobPayloadLite{}, false
	}
	m, ok := v.(cbor.Map)
	if !ok {
		return blobPayloadLite{}, false
	}
	var out blobPayloadLite
	for _, p := range m {
		k, ok := p.Key.(uint64)
		if !ok {
			continue
		}
		switch k {
		case 14:
			if b, ok := p.Val.([]byte); ok {
				out.Inline = b
			}
		case 15:
			if b, ok := p.Val.([]byte); ok {
				out.KeyedMeta = b
			}
		case 16:
			if b, ok := p.Val.(bool); ok {
				out.Redacted = b
			}
		case 17:
			if b, ok := p.Val.(bool); ok {
				out.Forgotten = b
			}
		}
	}
	return out, true
}

func extractCiphertextFromKeyedMeta(keyedMeta []byte) []byte {
	var env struct {
		Ciphertext string `json:"ciphertext"`
	}
	if json.Unmarshal(keyedMeta, &env) != nil || env.Ciphertext == "" {
		return nil
	}
	ct, err := hex.DecodeString(env.Ciphertext)
	if err != nil {
		return nil
	}
	return ct
}

func hydrateFragment(q rowQuerier, r *FragmentRecord) {
	if r == nil || r.Forgotten || r.BlobHash == "" || len(r.Data) > 0 || len(r.KeyedMeta) > 0 {
		return
	}
	var raw []byte
	if err := q.QueryRowContext(context.Background(), `SELECT body_json FROM mem_objects WHERE hash = ? AND kind = 'blob'`, r.BlobHash).Scan(&raw); err != nil {
		return
	}
	bp, ok := decodeBlobPayloadLite(raw)
	if !ok || bp.Forgotten || bp.Redacted {
		return
	}
	if r.BorgGroup == "" && r.LatticeEpoch == 0 && len(bp.Inline) > 0 {
		r.Data = bp.Inline
	}
	if len(bp.KeyedMeta) == 0 {
		return
	}
	r.KeyedMeta = bp.KeyedMeta
	if len(r.Ciphertext) == 0 {
		if ct := extractCiphertextFromKeyedMeta(bp.KeyedMeta); ct != nil {
			r.Ciphertext = ct
		}
	}
}

// ComputeFragmentChainHash computes the domain-separated double-SHA-256 chain hash binding
// each appended fragment to its shard predecessor: DSHA256("nektar:frag-chain:v1" || prevChain32 || leaf).
func ComputeFragmentChainHash(prevChainHex, leafHex string) string {
	var prev [32]byte
	if prevChainHex != "" {
		if b, err := hex.DecodeString(prevChainHex); err == nil && len(b) == 32 {
			copy(prev[:], b)
		}
	}
	leafBytes, _ := hex.DecodeString(leafHex)
	buf := make([]byte, 0, len("nektar:frag-chain:v1")+32+len(leafBytes))
	buf = append(buf, "nektar:frag-chain:v1"...)
	buf = append(buf, prev[:]...)
	buf = append(buf, leafBytes...)
	h1 := sha256.Sum256(buf)
	h2 := sha256.Sum256(h1[:])
	return hex.EncodeToString(h2[:])
}

// dedupBlobPayloadTx avoids duplicating inline plaintext / keyedMeta / ciphertext in fragments
// when mem_objects already holds the identical content-addressed BlobObject.
func dedupBlobPayloadTx(tx *sql.Tx, rec FragmentRecord) (data, ciphertext, keyedMeta []byte) {
	data = rec.Data
	ciphertext = rec.Ciphertext
	keyedMeta = rec.KeyedMeta
	if rec.BlobHash == "" {
		return data, ciphertext, keyedMeta
	}
	var blobRaw []byte
	if err := tx.QueryRowContext(context.Background(), `SELECT body_json FROM mem_objects WHERE hash = ? AND kind = 'blob'`, rec.BlobHash).Scan(&blobRaw); err != nil {
		return data, ciphertext, keyedMeta
	}
	bp, ok := decodeBlobPayloadLite(blobRaw)
	if !ok || bp.Forgotten || bp.Redacted {
		return data, ciphertext, keyedMeta
	}
	if rec.BorgGroup == "" && rec.LatticeEpoch == 0 && len(data) > 0 && bytes.Equal(bp.Inline, data) {
		data = nil
	}
	if len(data) == 0 && len(keyedMeta) > 0 && bytes.Equal(bp.KeyedMeta, keyedMeta) {
		keyedMeta = nil
		// Ciphertext is deterministically recoverable from KeyedMeta JSON "ciphertext" hex.
		if ct := extractCiphertextFromKeyedMeta(bp.KeyedMeta); ct != nil && bytes.Equal(ct, ciphertext) {
			ciphertext = nil
		}
	}
	return data, ciphertext, keyedMeta
}

// appendFragmentTx inserts a deduplicated append-only fragment inside an existing SQLite tx,
// always computing prev_leaf and chain_hash so shard integrity holds for every shard (including __receipts__).
func appendFragmentTx(tx *sql.Tx, rec FragmentRecord) (FragmentRecord, bool, error) {
	existing, err := scanFragment(tx.QueryRowContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND hdp = ?`, rec.Shard, rec.HDP))
	if err == nil {
		return existing, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return FragmentRecord{}, false, err
	}

	var nextSeq int64
	if err := tx.QueryRowContext(context.Background(), `SELECT COALESCE(MAX(seq), 0) + 1 FROM fragments WHERE shard = ?`, rec.Shard).Scan(&nextSeq); err != nil {
		return FragmentRecord{}, false, err
	}
	rec.Seq = nextSeq
	var prevLeaf, prevChain string
	if nextSeq > 1 {
		if err := tx.QueryRowContext(context.Background(), `SELECT leaf, COALESCE(chain_hash, '') FROM fragments WHERE shard = ? AND seq = ?`, rec.Shard, nextSeq-1).Scan(&prevLeaf, &prevChain); err != nil {
			return FragmentRecord{}, false, fmt.Errorf("store: read predecessor %s#%d: %w", rec.Shard, nextSeq-1, err)
		}
	}
	rec.PrevLeaf = prevLeaf
	rec.ChainHash = ComputeFragmentChainHash(prevChain, rec.Leaf)
	if rec.BatchN == 0 && rec.AnchorTxID == "" {
		rec.BatchN = -1
		rec.LeafIndex = -1
	}
	if rec.Class == "" {
		rec.Class = "general"
	}
	if strings.EqualFold(strings.TrimSpace(rec.RecordClass), "trace") {
		rec.RecordClass = "trace"
	} else {
		rec.RecordClass = "note"
	}
	var derivedJSON []byte
	if len(rec.DerivedFromIDs) > 0 {
		derivedJSON, _ = json.Marshal(rec.DerivedFromIDs)
	}
	storeData, storeCiphertext, storeKeyedMeta := dedupBlobPayloadTx(tx, rec)
	_, err = tx.ExecContext(context.Background(), `
		INSERT INTO fragments (
			shard, seq, hdp, leaf, prev_leaf, chain_hash, data, ciphertext, keyed_meta, provenance,
			level, class, borg_group, borg_epoch, lattice_epoch, public_flag, batch_n, leaf_index,
			anchor_txid, supersedes, forgotten, tainted, created_at,
			path, media_type, chirp_url, content_sha256, mpe_root, commit_hash, transition_hash, blob_hash,
			distilled, ontology_id, triples_json,
			record_class, session_id, trace_id, prev_trace_hash, derived_from_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Shard, rec.Seq, rec.HDP, rec.Leaf, rec.PrevLeaf, rec.ChainHash, storeData, storeCiphertext, storeKeyedMeta, rec.Provenance,
		rec.Level, rec.Class, rec.BorgGroup, rec.BorgEpoch, rec.LatticeEpoch, boolToInt(rec.Public), rec.BatchN, rec.LeafIndex,
		rec.AnchorTxID, rec.Supersedes, boolToInt(rec.Forgotten), boolToInt(rec.Tainted), rec.CreatedAt,
		rec.Path, rec.MediaType, rec.ChirpURL, rec.ContentSHA256, rec.MPERoot, rec.CommitHash, rec.TransitionHash, rec.BlobHash,
		boolToInt(rec.Distilled), rec.OntologyID, rec.TriplesJSON,
		rec.RecordClass, rec.SessionID, rec.TraceID, rec.PrevTraceHash, derivedJSON,
	)
	if err != nil {
		return FragmentRecord{}, false, err
	}
	if err := indexFragmentAORGEdgesTx(tx, rec); err != nil {
		return FragmentRecord{}, false, err
	}
	if err := indexTraceEdgesExec(tx, rec); err != nil {
		return FragmentRecord{}, false, err
	}
	return rec, false, nil
}

// AppendFragment inserts a deduplicated append-only fragment into shard.
// If a fragment with the same (shard, hdp) already exists, it returns the existing record and dedup=true.
func (d *DB) AppendFragment(rec FragmentRecord) (FragmentRecord, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	tx, err := d.sql.BeginTx(context.Background(), nil)
	if err != nil {
		return FragmentRecord{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	out, dedup, err := appendFragmentTx(tx, rec)
	if err != nil {
		return FragmentRecord{}, false, err
	}
	if dedup {
		return out, true, nil
	}
	if err := tx.Commit(); err != nil {
		return FragmentRecord{}, false, err
	}
	return out, false, nil
}

// FTSHit is a weighted FTS5 BM25 match over (title, tags, text).
type FTSHit struct {
	Shard string
	Seq   int64
	BM25  float64 // positive magnitude of SQLite's negative bm25() score (higher = more relevant)
}

// SearchFTSRanked returns (shard, seq, bm25) hits ranked by column-weighted SQLite FTS5 BM25
// over title (2.0), tags (1.5), and text (1.0). If shard is empty, searches all non-system shards.
func (d *DB) SearchFTSRanked(shard, query string, limit int) ([]FTSHit, error) {
	rdb, release := d.rdb()
	defer release()
	if limit <= 0 {
		limit = 50
	}
	ftsQ := buildFTSQuery(query)
	if ftsQ == "" {
		return nil, nil
	}
	var rows *sql.Rows
	var err error
	if shard != "" {
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT shard, seq, bm25(fragments_fts, 0.0, 0.0, 2.0, 1.5, 1.0) AS score
			FROM fragments_fts
			WHERE shard = ? AND fragments_fts MATCH ?
			ORDER BY score ASC LIMIT ?`, shard, ftsQ, limit)
	} else {
		rows, err = rdb.QueryContext(context.Background(), `
			SELECT shard, seq, bm25(fragments_fts, 0.0, 0.0, 2.0, 1.5, 1.0) AS score
			FROM fragments_fts
			WHERE shard NOT IN ('__receipts__', '__deals__', '__policies__', '__ontology__', '__identity__', '__access__', '__decisions__', '__revocations__') AND fragments_fts MATCH ?
			ORDER BY score ASC LIMIT ?`, ftsQ, limit)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []FTSHit
	for rows.Next() {
		var item FTSHit
		var rawScore float64
		if err := rows.Scan(&item.Shard, &item.Seq, &rawScore); err != nil {
			return nil, err
		}
		if rawScore < 0 {
			item.BM25 = -rawScore
		} else {
			item.BM25 = rawScore
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// SearchFTS returns (shard, seq) hits ranked by SQLite FTS5 BM25 relevance.
// If shard is empty, searches across all non-system shards.
func (d *DB) SearchFTS(shard, query string, limit int) ([]struct {
	Shard string
	Seq   int64
}, error) {
	ranked, err := d.SearchFTSRanked(shard, query, limit)
	if err != nil {
		return nil, err
	}
	out := make([]struct {
		Shard string
		Seq   int64
	}, len(ranked))
	for i, h := range ranked {
		out[i].Shard = h.Shard
		out[i].Seq = h.Seq
	}
	return out, nil
}

func buildFTSQuery(raw string) string {
	var parts []string
	var cur []rune
	flush := func() {
		if len(cur) >= 2 {
			parts = append(parts, `"`+string(cur)+`"*`)
		}
		cur = cur[:0]
	}
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r > 127 {
			cur = append(cur, r)
		} else {
			flush()
		}
	}
	flush()
	if len(parts) == 0 {
		return ""
	}
	if len(parts) > 8 {
		parts = parts[:8]
	}
	var out strings.Builder
	out.WriteString(parts[0])
	for _, p := range parts[1:] {
		out.WriteString(" OR " + p)
	}
	return out.String()
}

// SupersededBy returns the newer seq that superseded (shard, seq), or 0 if still current.
func (d *DB) SupersededBy(shard string, seq int64) (int64, error) {
	rdb, release := d.rdb()
	defer release()
	var newer int64
	err := rdb.QueryRowContext(context.Background(), `SELECT seq FROM fragments WHERE shard = ? AND supersedes = ? AND forgotten = 0 ORDER BY seq DESC LIMIT 1`, shard, seq).Scan(&newer)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return newer, err
}

const fragmentSelectCols = `shard, seq, hdp, leaf, COALESCE(prev_leaf, ''), COALESCE(chain_hash, ''), data, ciphertext, keyed_meta, provenance,
		       level, class, borg_group, borg_epoch, COALESCE(lattice_epoch, 0), COALESCE(public_flag, 0), batch_n, leaf_index,
		       anchor_txid, supersedes, forgotten, tainted, created_at,
		       COALESCE(path, ''), COALESCE(media_type, ''), COALESCE(chirp_url, ''),
		       COALESCE(content_sha256, ''), COALESCE(mpe_root, ''), COALESCE(commit_hash, ''), COALESCE(transition_hash, ''), COALESCE(blob_hash, ''),
		       COALESCE(distilled, 0), COALESCE(ontology_id, ''), triples_json,
		       COALESCE(record_class, 'note'), COALESCE(session_id, ''), COALESCE(trace_id, ''), COALESCE(prev_trace_hash, ''), derived_from_json`

// GetFragment fetches a single fragment by (shard, seq).
func (d *DB) GetFragment(shard string, seq int64) (FragmentRecord, error) {
	rdb, release := d.rdb()
	defer release()
	row := rdb.QueryRowContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND seq = ?`, shard, seq)
	r, err := scanFragment(row)
	if err != nil {
		return r, err
	}
	hydrateFragment(rdb, &r)
	return r, nil
}

// ListFragments lists all records in a shard ordered by seq.
func (d *DB) ListFragments(shard string) ([]FragmentRecord, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? ORDER BY seq ASC`, shard)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, err := scanFragment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		hydrateFragment(rdb, &out[i])
	}
	return out, nil
}

// ListFragmentsSince returns non-forgotten fragments in shard with seq > afterSeq ordered by seq ASC.
func (d *DB) ListFragmentsSince(shard string, afterSeq int64, limit int) ([]FragmentRecord, error) {
	rdb, release := d.rdb()
	defer release()
	if limit <= 0 {
		limit = 256
	}
	rows, err := rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND seq > ? AND forgotten = 0 ORDER BY seq ASC LIMIT ?`, shard, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, err := scanFragment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		hydrateFragment(rdb, &out[i])
	}
	return out, nil
}

// ListFragmentsByPathPrefixSince returns non-forgotten fragments in shard with seq > afterSeq
// whose path starts with pathPrefix, ordered by seq ASC. Used by mdsync to avoid O(N) full-shard
// scans per watched Markdown file when checking for remote MCP edits.
func (d *DB) ListFragmentsByPathPrefixSince(shard, pathPrefix string, afterSeq int64) ([]FragmentRecord, error) {
	if pathPrefix == "" {
		return d.ListFragmentsSince(shard, afterSeq, 1024)
	}
	hiBytes := []byte(pathPrefix)
	hiBytes[len(hiBytes)-1]++
	pathHi := string(hiBytes)

	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND seq > ? AND path >= ? AND path < ? AND forgotten = 0 ORDER BY seq ASC`, shard, afterSeq, pathPrefix, pathHi)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, err := scanFragment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		hydrateFragment(rdb, &out[i])
	}
	return out, nil
}

// ListRecentFragments returns the newest active (non-forgotten, non-system) fragments across user shards.
func (d *DB) ListRecentFragments(limit int) ([]FragmentRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments
		WHERE shard NOT IN ('__receipts__', '__deals__', '__policies__', '__ontology__', '__identity__', '__access__', '__decisions__', '__revocations__')
		  AND shard NOT LIKE 'code-%' AND shard NOT LIKE 'repo-%' AND forgotten = 0 AND COALESCE(record_class, 'note') = 'note'
		ORDER BY created_at DESC, seq DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, err := scanFragment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		hydrateFragment(rdb, &out[i])
	}
	return out, nil
}

// ListRecentShardFragments returns the newest active (non-forgotten) fragments in a single shard.
func (d *DB) ListRecentShardFragments(shard string, limit int) ([]FragmentRecord, error) {
	if limit <= 0 {
		limit = 60
	}
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments
		WHERE shard = ? AND forgotten = 0 AND COALESCE(record_class, 'note') = 'note'
		ORDER BY created_at DESC, seq DESC
		LIMIT ?`, shard, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, err := scanFragment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		hydrateFragment(rdb, &out[i])
	}
	return out, nil
}

// SearchFragmentsMeta returns active non-system fragments whose commit hash, anchor txid, HDP, path, shard, or seq matches query.
func (d *DB) SearchFragmentsMeta(shard, query string, limit int) ([]FragmentRecord, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		if shard != "" {
			return d.ListRecentShardFragments(shard, limit)
		}
		return d.ListRecentFragments(limit)
	}
	if limit <= 0 {
		limit = 60
	}
	like := "%" + q + "%"
	seqStr := strings.TrimPrefix(q, "#")
	rdb, release := d.rdb()
	defer release()
	var (
		rows *sql.Rows
		err  error
	)
	if shard != "" {
		rows, err = rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments
			WHERE shard = ? AND forgotten = 0 AND COALESCE(record_class, 'note') = 'note'
			  AND (lower(commit_hash) LIKE ? OR lower(anchor_txid) LIKE ? OR lower(hdp) LIKE ? OR lower(path) LIKE ? OR CAST(seq AS TEXT) = ?)
			ORDER BY created_at DESC, seq DESC
			LIMIT ?`, shard, like, like, like, like, seqStr, limit)
	} else {
		rows, err = rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments
			WHERE shard NOT IN ('__receipts__', '__deals__', '__policies__', '__ontology__', '__identity__', '__access__', '__decisions__', '__revocations__')
			  AND shard NOT LIKE 'code-%' AND shard NOT LIKE 'repo-%' AND forgotten = 0 AND COALESCE(record_class, 'note') = 'note'
			  AND (lower(commit_hash) LIKE ? OR lower(anchor_txid) LIKE ? OR lower(hdp) LIKE ? OR lower(path) LIKE ? OR lower(shard) LIKE ? OR CAST(seq AS TEXT) = ?)
			ORDER BY created_at DESC, seq DESC
			LIMIT ?`, like, like, like, like, like, seqStr, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, err := scanFragment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		hydrateFragment(rdb, &out[i])
	}
	return out, nil
}

// ListUnanchored returns fragments in shard not yet committed to a batch anchor.
func (d *DB) ListUnanchored(shard string) ([]FragmentRecord, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND batch_n < 0 ORDER BY seq ASC`, shard)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, err := scanFragment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		hydrateFragment(rdb, &out[i])
	}
	return out, nil
}

// ListBatchFragments returns fragments belonging to (shard, batchN) in leaf_index order.
func (d *DB) ListBatchFragments(shard string, batchN int64) ([]FragmentRecord, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND batch_n = ? ORDER BY leaf_index ASC`, shard, batchN)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, err := scanFragment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		hydrateFragment(rdb, &out[i])
	}
	return out, nil
}

// ListBatchLeafHashes returns ONLY the 32-byte hex leaf hashes in (shard, batchN) in leaf_index order,
// avoiding multi-MB data/ciphertext/keyed_meta/provenance BLOB reads during Merkle proof construction.
func (d *DB) ListBatchLeafHashes(shard string, batchN int64) ([]string, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT leaf FROM fragments WHERE shard = ? AND batch_n = ? ORDER BY leaf_index ASC`, shard, batchN)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// UpdateFragmentCommitHash binds a persisted fragment row to its canonical Git/Metanet CommitHash.
func (d *DB) UpdateFragmentCommitHash(shard string, seq int64, commitHash string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(context.Background(), `UPDATE fragments SET commit_hash = ? WHERE shard = ? AND seq = ?`, commitHash, shard, seq)
	return err
}

// ListShards returns all distinct shard names.
func (d *DB) ListShards() ([]string, error) {
	rdb, release := d.rdb()
	defer release()
	rows, err := rdb.QueryContext(context.Background(), `SELECT DISTINCT shard FROM fragments ORDER BY shard ASC`)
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

// CountShardFragments returns the total fragment count for shard without loading data/ciphertext blobs.
func (d *DB) CountShardFragments(shard string) (int, error) {
	rdb, release := d.rdb()
	defer release()
	var n int
	err := rdb.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM fragments WHERE shard = ?`, shard).Scan(&n)
	return n, err
}

func scanFragment(s scanner) (FragmentRecord, error) {
	var r FragmentRecord
	var forgotten, tainted, pubFlag, distilled int
	var derivedJSON []byte
	err := s.Scan(
		&r.Shard, &r.Seq, &r.HDP, &r.Leaf, &r.PrevLeaf, &r.ChainHash, &r.Data, &r.Ciphertext, &r.KeyedMeta, &r.Provenance,
		&r.Level, &r.Class, &r.BorgGroup, &r.BorgEpoch, &r.LatticeEpoch, &pubFlag, &r.BatchN, &r.LeafIndex,
		&r.AnchorTxID, &r.Supersedes, &forgotten, &tainted, &r.CreatedAt,
		&r.Path, &r.MediaType, &r.ChirpURL, &r.ContentSHA256, &r.MPERoot, &r.CommitHash, &r.TransitionHash, &r.BlobHash,
		&distilled, &r.OntologyID, &r.TriplesJSON,
		&r.RecordClass, &r.SessionID, &r.TraceID, &r.PrevTraceHash, &derivedJSON,
	)
	r.Public = pubFlag != 0
	r.Forgotten = forgotten != 0
	r.Tainted = tainted != 0
	r.Distilled = distilled != 0
	if len(derivedJSON) > 0 {
		_ = json.Unmarshal(derivedJSON, &r.DerivedFromIDs)
	}
	return r, err
}
