//go:build windows

package hub

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"
	sqlite "modernc.org/sqlite"

	"github.com/kryptokrates/nektar-core/sqliteutil"
	"github.com/kryptokrates/nektar-core/sysutil"
)

const latestWinOverlaySchemaVersion = 1

type winBlobStore struct {
	root string
}

func (b *winBlobStore) path(txid chainhash.Hash) (string, string) {
	hx := txid.String()
	dir := filepath.Join(b.root, hx[:2], hx[2:4])
	return dir, filepath.Join(dir, hx+".beef")
}

func (b *winBlobStore) Put(_ context.Context, txid chainhash.Hash, data []byte) error {
	dir, dst := b.path(txid)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, wErr := tmp.Write(data); wErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return wErr
	}
	if sErr := tmp.Sync(); sErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return sErr
	}
	if cErr := tmp.Close(); cErr != nil {
		_ = os.Remove(tmpName)
		return cErr
	}
	return os.Rename(tmpName, dst)
}

func (b *winBlobStore) Get(_ context.Context, txid chainhash.Hash) ([]byte, error) {
	_, dst := b.path(txid)
	raw, err := os.ReadFile(dst)
	if errors.Is(err, os.ErrNotExist) {
		return nil, engine.ErrNotFound
	}
	return raw, err
}

func (b *winBlobStore) Has(_ context.Context, txid chainhash.Hash) (bool, error) {
	_, dst := b.path(txid)
	_, err := os.Stat(dst)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func (b *winBlobStore) Delete(_ context.Context, txid chainhash.Hash) error {
	_, dst := b.path(txid)
	err := os.Remove(dst)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (b *winBlobStore) Close() error { return nil }

type prestagedBlobKey struct{}
type appliedMemoKey struct{}

type appliedMemo struct {
	mu sync.Mutex
	m  map[string]bool
}

// OverlayStore provides native pure-Go Windows storage (`modernc.org/sqlite` WAL outpoint index +
// sharded `<xx>/<yy>/<txid>.beef` atomic fileblobs) implementing `engine.Storage`.
type OverlayStore struct {
	db       *sql.DB
	blobsDir string
	Blobs    BlobStore
	scoreSeq atomic.Uint64
}

var _ engine.Storage = (*OverlayStore)(nil)

func OpenOverlayStore(ctx context.Context, idxPath, blobsDir string) (*OverlayStore, error) {
	return OpenOverlayStoreWithEnv(ctx, idxPath, blobsDir, nil)
}

func OpenOverlayStoreWithEnv(ctx context.Context, defaultIdxPath, defaultBlobsDir string, getenv func(string) string) (*OverlayStore, error) {
	get := func(k string) string {
		if getenv == nil {
			return ""
		}
		return strings.TrimSpace(getenv(k))
	}
	idxPath := defaultIdxPath
	if raw := get("OVERLAY_STORE_INDEX"); strings.HasPrefix(raw, "sqlite://") {
		idxPath = filepath.FromSlash(strings.TrimPrefix(raw, "sqlite://"))
	}
	blobsDir := defaultBlobsDir
	if raw := get("OVERLAY_STORE_BLOBS"); strings.HasPrefix(raw, "file://") {
		blobsDir = filepath.FromSlash(strings.TrimPrefix(raw, "file://"))
	}
	absIdx, err := filepath.Abs(idxPath)
	if err != nil {
		return nil, err
	}
	absBlobs, err := filepath.Abs(blobsDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(absIdx), 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absBlobs, 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(absIdx) + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=wal_autocheckpoint(4000)&_pragma=journal_size_limit(67108864)"
	db := sqliteutil.OpenPreparedSQLDB(&sqlite.Driver{}, dsn, nil)
	db.SetMaxOpenConns(1)
	schema := `
CREATE TABLE IF NOT EXISTS outputs (
	topic TEXT NOT NULL,
	txid TEXT NOT NULL,
	vout INTEGER NOT NULL,
	spent INTEGER NOT NULL DEFAULT 0,
	spend_txid TEXT NOT NULL DEFAULT '',
	score INTEGER NOT NULL,
	block_height INTEGER NOT NULL DEFAULT 0,
	block_idx INTEGER NOT NULL DEFAULT 0,
	merkle_root TEXT NOT NULL DEFAULT '',
	merkle_state INTEGER NOT NULL DEFAULT 0,
	outputs_consumed TEXT NOT NULL DEFAULT '[]',
	consumed_by TEXT NOT NULL DEFAULT '[]',
	ancillary_txids TEXT NOT NULL DEFAULT '[]',
	PRIMARY KEY (topic, txid, vout)
);
CREATE INDEX IF NOT EXISTS idx_outputs_topic_score ON outputs(topic, spent, score);
CREATE INDEX IF NOT EXISTS idx_outputs_txid ON outputs(txid);
CREATE TABLE IF NOT EXISTS applied_txs (
	topic TEXT NOT NULL,
	txid TEXT NOT NULL,
	PRIMARY KEY (topic, txid)
);
CREATE TABLE IF NOT EXISTS peer_interactions (
	host TEXT NOT NULL,
	topic TEXT NOT NULL,
	since REAL NOT NULL DEFAULT 0,
	PRIMARY KEY (host, topic)
);`
	ver, _, err := sqliteutil.GuardAndSnapshotSQLite(ctx, db, absIdx, "overlay/index.sqlite", latestWinOverlaySchemaVersion)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if ver < latestWinOverlaySchemaVersion {
		if err := sqliteutil.RunAtomicMigrationTx(ctx, db, "overlay/index.sqlite", latestWinOverlaySchemaVersion, func(tx *sql.Tx) error {
			_, e := tx.ExecContext(ctx, schema)
			return e
		}); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	_ = sysutil.HardenSecretFileACL(absIdx)
	st := &OverlayStore{
		db:       db,
		blobsDir: absBlobs,
		Blobs:    &winBlobStore{root: absBlobs},
	}
	st.scoreSeq.Store(uint64(time.Now().UnixMicro()))
	var maxScore sql.NullInt64
	_ = db.QueryRowContext(ctx, `SELECT MAX(score) FROM outputs`).Scan(&maxScore)
	if maxScore.Valid && uint64(maxScore.Int64) >= st.scoreSeq.Load() {
		st.scoreSeq.Store(uint64(maxScore.Int64) + 1)
	}
	return st, nil
}

// Backend reports the active overlay index backend ("sqlite" on Windows).
func (s *OverlayStore) Backend() string {
	if s == nil || s.db == nil {
		return ""
	}
	return "sqlite"
}

func (s *OverlayStore) nextScore() uint64 {
	now := uint64(time.Now().UnixMicro())
	for {
		cur := s.scoreSeq.Load()
		next := max(now, cur+1)
		if s.scoreSeq.CompareAndSwap(cur, next) {
			return next
		}
	}
}

func (s *OverlayStore) PrestageBlob(ctx context.Context, txid chainhash.Hash, atomicBytes []byte) (context.Context, error) {
	if s == nil || s.Blobs == nil || len(atomicBytes) == 0 {
		return ctx, nil
	}
	if err := s.Blobs.Put(ctx, txid, atomicBytes); err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, prestagedBlobKey{}, txid), nil
}

func (s *OverlayStore) PutRawBlob(ctx context.Context, txid chainhash.Hash, atomicBytes []byte) error {
	if s == nil || s.Blobs == nil {
		return nil
	}
	return s.Blobs.Put(ctx, txid, atomicBytes)
}

func (s *OverlayStore) WithAppliedMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, appliedMemoKey{}, &appliedMemo{m: make(map[string]bool)})
}

func (s *OverlayStore) RememberApplied(ctx context.Context, txid chainhash.Hash, topic string, applied bool) {
	if ctx == nil {
		return
	}
	if am, ok := ctx.Value(appliedMemoKey{}).(*appliedMemo); ok && am != nil {
		am.mu.Lock()
		am.m[topic+"|"+txid.String()] = applied
		am.mu.Unlock()
	}
}

func (s *OverlayStore) CheckpointTo(ctx context.Context, destDir string, includeBlobs bool) error {
	if s == nil || s.db == nil {
		return nil
	}
	idxDst := filepath.Join(destDir, "index")
	if err := os.MkdirAll(filepath.Dir(idxDst), 0o750); err != nil {
		return err
	}
	_ = os.Remove(idxDst)
	escaped := strings.ReplaceAll(filepath.ToSlash(idxDst), "'", "''")
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		return err
	}
	if includeBlobs {
		blobsDst := filepath.Join(destDir, "blobs")
		return filepath.WalkDir(s.blobsDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".beef") {
				return walkErr
			}
			rel, rErr := filepath.Rel(s.blobsDir, p)
			if rErr != nil {
				return rErr
			}
			target := filepath.Join(blobsDst, rel)
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			inF, oErr := os.Open(p)
			if oErr != nil {
				return oErr
			}
			defer inF.Close()
			outF, cErr := os.Create(target)
			if cErr != nil {
				return cErr
			}
			_, cpErr := io.Copy(outF, inF)
			_ = outF.Close()
			return cpErr
		})
	}
	return nil
}

func (s *OverlayStore) TryGC(ctx context.Context, dryRun, rowless bool) (any, bool, error) {
	if s == nil || s.db == nil || s.blobsDir == "" {
		return map[string]any{"dry_run": dryRun, "deleted": 0}, true, nil
	}
	liveTxids := make(map[string]bool)
	query := `SELECT DISTINCT txid FROM outputs WHERE spent = 0`
	if !rowless {
		query = `SELECT DISTINCT txid FROM outputs`
	}
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var txh string
		if rows.Scan(&txh) == nil && txh != "" {
			liveTxids[strings.ToLower(txh)] = true
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return nil, false, rErr
	}

	deleted := 0
	var reclaimedBytes int64
	_ = filepath.WalkDir(s.blobsDir, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".beef") {
			return nil //nolint:nilerr // best-effort GC skips unreadable or non-beef entries
		}
		txh := strings.ToLower(strings.TrimSuffix(d.Name(), ".beef"))
		if liveTxids[txh] {
			return nil
		}
		if fi, sErr := d.Info(); sErr == nil {
			reclaimedBytes += fi.Size()
		}
		if !dryRun {
			if os.Remove(p) == nil {
				deleted++
			}
		} else {
			deleted++
		}
		return nil
	})
	return map[string]any{
		"dry_run":      dryRun,
		"with_rowless": rowless,
		"deleted":      deleted,
		"reclaimed":    reclaimedBytes,
	}, true, nil
}

func (s *OverlayStore) StatsJSON(ctx context.Context, _ bool) (any, error) {
	topics := make(map[string]map[string]uint64)
	if s != nil && s.db != nil {
		rows, err := s.db.QueryContext(ctx, `SELECT topic, COUNT(*), SUM(CASE WHEN spent = 0 THEN 1 ELSE 0 END) FROM outputs GROUP BY topic`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var tp string
				var total, unspent uint64
				if rows.Scan(&tp, &total, &unspent) == nil {
					topics[tp] = map[string]uint64{"outputs": total, "unspent": unspent}
				}
			}
			_ = rows.Err()
		}
	}
	return map[string]any{"index": "sqlite", "topics": topics}, nil
}

func (s *OverlayStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func encodeOutpointsJSON(ops []*transaction.Outpoint) string {
	list := make([]string, 0, len(ops))
	for _, op := range ops {
		if op != nil {
			list = append(list, op.String())
		}
	}
	raw, _ := json.Marshal(list)
	return string(raw)
}

func decodeOutpointsJSON(raw string) []*transaction.Outpoint {
	var list []string
	if json.Unmarshal([]byte(raw), &list) != nil {
		return nil
	}
	out := make([]*transaction.Outpoint, 0, len(list))
	for _, s := range list {
		if op, err := transaction.OutpointFromString(s); err == nil && op != nil {
			out = append(out, op)
		}
	}
	return out
}

func encodeHashesJSON(hs []*chainhash.Hash) string {
	list := make([]string, 0, len(hs))
	for _, h := range hs {
		if h != nil {
			list = append(list, h.String())
		}
	}
	raw, _ := json.Marshal(list)
	return string(raw)
}

func decodeHashesJSON(raw string) []*chainhash.Hash {
	var list []string
	if json.Unmarshal([]byte(raw), &list) != nil {
		return nil
	}
	out := make([]*chainhash.Hash, 0, len(list))
	for _, s := range list {
		if h, err := chainhash.NewHashFromHex(s); err == nil && h != nil {
			out = append(out, h)
		}
	}
	return out
}

func (s *OverlayStore) loadBeef(ctx context.Context, txid chainhash.Hash) (*transaction.Beef, error) {
	raw, err := s.Blobs.Get(ctx, txid)
	if err != nil {
		return nil, err
	}
	beef, _, _, err := guard.ParseBEEF(raw, maxSubmitBodyBytes)
	return beef, err
}

func extractTxProofMeta(txid *chainhash.Hash, beef *transaction.Beef) (uint32, uint64, string, engine.MerkleState) {
	if txid == nil || beef == nil {
		return 0, 0, "", engine.MerkleStateUnmined
	}
	btx := beef.FindTransactionForSigningByHash(txid)
	if btx == nil || btx.MerklePath == nil {
		return 0, 0, "", engine.MerkleStateUnmined
	}
	mp := btx.MerklePath
	var idx uint64
	if len(mp.Path) > 0 {
		for _, leaf := range mp.Path[0] {
			if leaf != nil && leaf.Hash != nil && *leaf.Hash == *txid {
				idx = leaf.Offset
				break
			}
		}
	}
	if root, err := mp.ComputeRoot(txid); err == nil && root != nil {
		return mp.BlockHeight, idx, root.String(), engine.MerkleStateValidated
	}
	return mp.BlockHeight, idx, "", engine.MerkleStateUnmined
}

func (s *OverlayStore) InsertOutputs(ctx context.Context, topic string, txid *chainhash.Hash, outputs []uint32, outpointsConsumed []*transaction.Outpoint, beef *transaction.Beef, ancillaryTxids []*chainhash.Hash) error {
	if txid == nil {
		return errors.New("nil txid")
	}
	alreadyPrestaged := false
	if ctx != nil {
		if done, ok := ctx.Value(prestagedBlobKey{}).(chainhash.Hash); ok && done == *txid {
			alreadyPrestaged = true
		}
	}
	if !alreadyPrestaged && beef != nil {
		if atomicBytes, err := beef.AtomicBytes(txid); err == nil && len(atomicBytes) > 0 {
			if pErr := s.Blobs.Put(ctx, *txid, atomicBytes); pErr != nil {
				return pErr
			}
		}
	}
	bh, bidx, mroot, mstate := extractTxProofMeta(txid, beef)
	consumedJSON := encodeOutpointsJSON(outpointsConsumed)
	ancJSON := encodeHashesJSON(ancillaryTxids)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, vout := range outputs {
		score := s.nextScore()
		if _, err := tx.ExecContext(ctx, `
INSERT INTO outputs (topic, txid, vout, spent, score, block_height, block_idx, merkle_root, merkle_state, outputs_consumed, ancillary_txids)
VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(topic, txid, vout) DO UPDATE SET
	block_height = CASE WHEN excluded.block_height > 0 THEN excluded.block_height ELSE outputs.block_height END,
	block_idx = CASE WHEN excluded.block_height > 0 THEN excluded.block_idx ELSE outputs.block_idx END,
	merkle_root = CASE WHEN excluded.merkle_root != '' THEN excluded.merkle_root ELSE outputs.merkle_root END,
	merkle_state = CASE WHEN excluded.merkle_state > 0 THEN excluded.merkle_state ELSE outputs.merkle_state END`,
			topic, txid.String(), vout, int64(score), bh, int64(bidx), mroot, uint8(mstate), consumedJSON, ancJSON,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *OverlayStore) scanOutputRow(ctx context.Context, scanner interface{ Scan(...any) error }, includeBEEF bool) (*engine.Output, error) {
	var topic, txidHex, consumedStr, consumedByStr, ancStr, mrootHex string
	var vout, bh uint32
	var spentInt, mstateInt int
	var scoreInt, bidxInt int64
	if err := scanner.Scan(&topic, &txidHex, &vout, &spentInt, &scoreInt, &bh, &bidxInt, &mrootHex, &mstateInt, &consumedStr, &consumedByStr, &ancStr); err != nil {
		return nil, err
	}
	txh, err := chainhash.NewHashFromHex(txidHex)
	if err != nil {
		return nil, err
	}
	out := &engine.Output{
		Outpoint:        transaction.Outpoint{Txid: *txh, Index: vout},
		Topic:           topic,
		Spent:           spentInt != 0,
		OutputsConsumed: decodeOutpointsJSON(consumedStr),
		ConsumedBy:      decodeOutpointsJSON(consumedByStr),
		BlockHeight:     bh,
		BlockIdx:        uint64(bidxInt),
		Score:           float64(scoreInt),
		AncillaryTxids:  decodeHashesJSON(ancStr),
		MerkleState:     engine.MerkleState(mstateInt),
	}
	if mrootHex != "" {
		if mh, mErr := chainhash.NewHashFromHex(mrootHex); mErr == nil {
			out.MerkleRoot = mh
		}
	}
	if includeBEEF {
		if bf, bErr := s.loadBeef(ctx, *txh); bErr == nil {
			out.Beef = bf
		}
	}
	return out, nil
}

func (s *OverlayStore) FindOutput(ctx context.Context, outpoint *transaction.Outpoint, topic *string, spent *bool, includeBEEF bool) (*engine.Output, error) {
	if outpoint == nil {
		return nil, nil
	}
	q := `SELECT topic, txid, vout, spent, score, block_height, block_idx, merkle_root, merkle_state, outputs_consumed, consumed_by, ancillary_txids FROM outputs WHERE txid = ? AND vout = ?`
	args := []any{outpoint.Txid.String(), outpoint.Index}
	if topic != nil && *topic != "" {
		q += ` AND topic = ?`
		args = append(args, *topic)
	}
	if spent != nil {
		sp := 0
		if *spent {
			sp = 1
		}
		q += ` AND spent = ?`
		args = append(args, sp)
	}
	q += ` LIMIT 1`
	row := s.db.QueryRowContext(ctx, q, args...)
	out, err := s.scanOutputRow(ctx, row, includeBEEF)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return out, err
}

func (s *OverlayStore) FindOutputs(ctx context.Context, outpoints []*transaction.Outpoint, topic string, spent *bool, includeBEEF bool) ([]*engine.Output, error) {
	var res []*engine.Output
	var tp *string
	if topic != "" {
		tp = &topic
	}
	for _, op := range outpoints {
		o, err := s.FindOutput(ctx, op, tp, spent, includeBEEF)
		if err != nil {
			return nil, err
		}
		if o != nil {
			res = append(res, o)
		}
	}
	return res, nil
}

func (s *OverlayStore) FindOutputsForTransaction(ctx context.Context, txid *chainhash.Hash, includeBEEF bool) ([]*engine.Output, error) {
	if txid == nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT topic, txid, vout, spent, score, block_height, block_idx, merkle_root, merkle_state, outputs_consumed, consumed_by, ancillary_txids FROM outputs WHERE txid = ?`, txid.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []*engine.Output
	for rows.Next() {
		o, sErr := s.scanOutputRow(ctx, rows, includeBEEF)
		if sErr != nil {
			return nil, sErr
		}
		res = append(res, o)
	}
	return res, rows.Err()
}

func (s *OverlayStore) FindUTXOsForTopic(ctx context.Context, topic string, since float64, limit uint32, includeBEEF bool) ([]*engine.Output, error) {
	q := `SELECT topic, txid, vout, spent, score, block_height, block_idx, merkle_root, merkle_state, outputs_consumed, consumed_by, ancillary_txids FROM outputs WHERE topic = ? AND spent = 0 AND score >= ? ORDER BY score ASC`
	args := []any{topic, int64(since)}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []*engine.Output
	for rows.Next() {
		o, sErr := s.scanOutputRow(ctx, rows, includeBEEF)
		if sErr != nil {
			return nil, sErr
		}
		res = append(res, o)
	}
	return res, rows.Err()
}

func (s *OverlayStore) DeleteOutput(ctx context.Context, outpoint *transaction.Outpoint, topic string) error {
	if outpoint == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM outputs WHERE topic = ? AND txid = ? AND vout = ?`, topic, outpoint.Txid.String(), outpoint.Index)
	return err
}

func (s *OverlayStore) MarkUTXOsAsSpent(ctx context.Context, outpoints []*transaction.Outpoint, topic string, spendTxid *chainhash.Hash) error {
	if len(outpoints) == 0 {
		return nil
	}
	spHex := ""
	if spendTxid != nil {
		spHex = spendTxid.String()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `UPDATE outputs SET spent = 1, spend_txid = ? WHERE topic = ? AND txid = ? AND vout = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, op := range outpoints {
		if op == nil {
			continue
		}
		if _, err := stmt.ExecContext(ctx, spHex, topic, op.Txid.String(), op.Index); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *OverlayStore) UpdateConsumedBy(ctx context.Context, outpoint *transaction.Outpoint, topic string, consumedBy []*transaction.Outpoint) error {
	if outpoint == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE outputs SET consumed_by = ? WHERE topic = ? AND txid = ? AND vout = ?`, encodeOutpointsJSON(consumedBy), topic, outpoint.Txid.String(), outpoint.Index)
	return err
}

func (s *OverlayStore) UpdateTransactionBEEF(ctx context.Context, txid *chainhash.Hash, beef *transaction.Beef) error {
	if txid == nil || beef == nil {
		return nil
	}
	if atomicBytes, err := beef.AtomicBytes(txid); err == nil && len(atomicBytes) > 0 {
		if pErr := s.Blobs.Put(ctx, *txid, atomicBytes); pErr != nil {
			return pErr
		}
	}
	bh, bidx, mroot, mstate := extractTxProofMeta(txid, beef)
	_, err := s.db.ExecContext(ctx, `UPDATE outputs SET block_height = ?, block_idx = ?, merkle_root = ?, merkle_state = ? WHERE txid = ?`, bh, int64(bidx), mroot, uint8(mstate), txid.String())
	return err
}

func (s *OverlayStore) UpdateOutputBlockHeight(ctx context.Context, outpoint *transaction.Outpoint, topic string, blockHeight uint32, blockIndex uint64) error {
	if outpoint == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE outputs SET block_height = ?, block_idx = ? WHERE topic = ? AND txid = ? AND vout = ?`, blockHeight, int64(blockIndex), topic, outpoint.Txid.String(), outpoint.Index)
	return err
}

func (s *OverlayStore) InsertAppliedTransaction(ctx context.Context, tx *overlay.AppliedTransaction) error {
	if tx == nil || tx.Txid == nil {
		return nil
	}
	s.RememberApplied(ctx, *tx.Txid, tx.Topic, true)
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO applied_txs (topic, txid) VALUES (?, ?)`, tx.Topic, tx.Txid.String())
	return err
}

func (s *OverlayStore) DoesAppliedTransactionExist(ctx context.Context, tx *overlay.AppliedTransaction) (bool, error) {
	if tx == nil || tx.Txid == nil {
		return false, nil
	}
	if ctx != nil {
		if am, ok := ctx.Value(appliedMemoKey{}).(*appliedMemo); ok && am != nil {
			am.mu.Lock()
			val, hit := am.m[tx.Topic+"|"+tx.Txid.String()]
			am.mu.Unlock()
			if hit {
				return val, nil
			}
		}
	}
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM applied_txs WHERE topic = ? AND txid = ? LIMIT 1`, tx.Topic, tx.Txid.String()).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *OverlayStore) DeleteAppliedTransaction(ctx context.Context, txid *chainhash.Hash, topic string) error {
	if txid == nil {
		return nil
	}
	if ctx != nil {
		if am, ok := ctx.Value(appliedMemoKey{}).(*appliedMemo); ok && am != nil {
			am.mu.Lock()
			delete(am.m, topic+"|"+txid.String())
			am.mu.Unlock()
		}
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM applied_txs WHERE topic = ? AND txid = ?`, topic, txid.String())
	return err
}

func (s *OverlayStore) UpdateLastInteraction(ctx context.Context, host, topic string, since float64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO peer_interactions (host, topic, since) VALUES (?, ?, ?) ON CONFLICT(host, topic) DO UPDATE SET since = excluded.since`, host, topic, since)
	return err
}

func (s *OverlayStore) GetLastInteraction(ctx context.Context, host, topic string) (float64, error) {
	var since float64
	err := s.db.QueryRowContext(ctx, `SELECT since FROM peer_interactions WHERE host = ? AND topic = ?`, host, topic).Scan(&since)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return since, err
}

func (s *OverlayStore) FindOutpointsByMerkleState(ctx context.Context, topic string, state engine.MerkleState, limit uint32) ([]*transaction.Outpoint, error) {
	q := `SELECT txid, vout FROM outputs WHERE topic = ? AND merkle_state = ?`
	args := []any{topic, uint8(state)}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []*transaction.Outpoint
	for rows.Next() {
		var txh string
		var vout uint32
		if rows.Scan(&txh, &vout) == nil {
			if h, hErr := chainhash.NewHashFromHex(txh); hErr == nil {
				res = append(res, &transaction.Outpoint{Txid: *h, Index: vout})
			}
		}
	}
	return res, rows.Err()
}

func (s *OverlayStore) ReconcileMerkleRoot(ctx context.Context, topic string, blockHeight uint32, merkleRoot *chainhash.Hash) error {
	if merkleRoot == nil {
		return nil
	}
	want := merkleRoot.String()
	_, err := s.db.ExecContext(ctx, `
UPDATE outputs SET merkle_state = CASE
	WHEN merkle_root = '' THEN ?
	WHEN merkle_root = ? THEN ?
	ELSE ?
END WHERE topic = ? AND block_height = ?`,
		uint8(engine.MerkleStateUnmined), want, uint8(engine.MerkleStateValidated), uint8(engine.MerkleStateInvalidated), topic, blockHeight)
	return err
}

// TombstoneTx deletes all indexed outputs and the raw `<txid>.beef` blob while keeping `applied_txs`
// intact so BRC-88 GASP sync treats the transaction as already processed and never resurrects it.
func (s *OverlayStore) TombstoneTx(ctx context.Context, txid chainhash.Hash, _ []string) error {
	if s == nil || s.db == nil {
		return nil
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM outputs WHERE txid = ?`, txid.String())
	if s.Blobs != nil {
		_ = s.Blobs.Delete(ctx, txid)
	}
	return nil
}

func (s *OverlayStore) LoadAncillaryBeef(ctx context.Context, output *engine.Output) error {
	if output == nil || len(output.AncillaryTxids) == 0 {
		return nil
	}
	if output.Beef == nil {
		bf, err := s.loadBeef(ctx, output.Outpoint.Txid)
		if err != nil {
			return err
		}
		output.Beef = bf
	}
	for _, ah := range output.AncillaryTxids {
		if ah == nil {
			continue
		}
		raw, err := s.Blobs.Get(ctx, *ah)
		if err != nil {
			continue
		}
		_ = output.Beef.MergeBeefBytes(raw)
	}
	return nil
}
