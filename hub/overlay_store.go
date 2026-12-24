//go:build !windows

package hub

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	oestore "github.com/lightwebinc/overlay-engine/pkg/store"
	_ "modernc.org/sqlite" // pure-Go SQLite driver for one-time index.sqlite -> Pebble inspection

	"github.com/kryptokrates/nektar-core/sqliteutil"
)

const latestOverlayStoreEpoch = 1

type prestagedBlobKey struct{}

type prestagedBlobs struct {
	oestore.Blobs
}

func (p *prestagedBlobs) Put(ctx context.Context, txid chainhash.Hash, data []byte) error {
	if ctx != nil {
		if done, ok := ctx.Value(prestagedBlobKey{}).(chainhash.Hash); ok && done == txid {
			return nil
		}
	}
	return p.Blobs.Put(ctx, txid, data)
}

// OverlayStore wraps Lightweb's stock `overlay-engine/pkg/store.Store` (SQLite/Pebble outpoint index +
// atomic fileblobs), satisfying `go-overlay-services/pkg/core/engine.Storage` and `DeleteAppliedTransaction`
// with zero hand-rolled SQLite or forked schemas.
type OverlayStore struct {
	*oestore.Store
	Blobs BlobStore
}

// PrestageBlob writes the immutable `<txid>.beef` blob once BEFORE acquiring per-topic locks
// (honoring LightBSV's "blob written BEFORE index rows" invariant) and marks ctx so subsequent
// per-topic InsertOutputs calls skip redundant CreateTemp+Write+Chmod+Rename syscalls.
func (s *OverlayStore) PrestageBlob(ctx context.Context, txid chainhash.Hash, atomicBytes []byte) (context.Context, error) {
	if s == nil || s.Store == nil || s.Store.Blobs == nil || len(atomicBytes) == 0 {
		return ctx, nil
	}
	if err := s.PutRawBlob(ctx, txid, atomicBytes); err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, prestagedBlobKey{}, txid), nil
}

// PutRawBlob writes or overwrites `<txid>.beef` bypassing the per-request prestage memo.
func (s *OverlayStore) PutRawBlob(ctx context.Context, txid chainhash.Hash, atomicBytes []byte) error {
	if s == nil || s.Store == nil || s.Store.Blobs == nil {
		return nil
	}
	if pb, ok := s.Store.Blobs.(*prestagedBlobs); ok {
		return pb.Blobs.Put(ctx, txid, atomicBytes)
	}
	return s.Store.Blobs.Put(ctx, txid, atomicBytes)
}

// WithAppliedMemo attaches a request-scoped applied-tx cache to ctx.
func (s *OverlayStore) WithAppliedMemo(ctx context.Context) context.Context {
	return oestore.WithAppliedMemo(ctx)
}

// RememberApplied caches an applied-tx lookup result on ctx.
func (s *OverlayStore) RememberApplied(ctx context.Context, txid chainhash.Hash, topic string, applied bool) {
	oestore.RememberApplied(ctx, txid, topic, applied)
}

// CheckpointTo writes an atomic snapshot of the index and optionally BEEF blobs into destDir.
func (s *OverlayStore) CheckpointTo(ctx context.Context, destDir string, includeBlobs bool) error {
	if s == nil || s.Store == nil {
		return nil
	}
	if err := s.Index.Flush(); err != nil {
		return err
	}
	if err := s.Index.Checkpoint(ctx, filepath.Join(destDir, "index")); err != nil {
		return err
	}
	if includeBlobs {
		if _, err := s.Store.Blobs.Snapshot(ctx, filepath.Join(destDir, "blobs")); err != nil {
			return err
		}
	}
	return nil
}

// TryGC runs an online garbage-collection pass if no maintenance pass is active.
func (s *OverlayStore) TryGC(ctx context.Context, dryRun, rowless bool) (any, bool, error) {
	if s == nil || s.Store == nil {
		return nil, false, nil
	}
	return s.Store.TryGC(ctx, oestore.GCOptions{DryRun: dryRun, Rowless: rowless})
}

// StatsJSON returns current index & blob storage statistics.
func (s *OverlayStore) StatsJSON(ctx context.Context, includeFiles bool) (any, error) {
	if s == nil || s.Store == nil {
		return map[string]any{}, nil
	}
	return s.Stats(ctx, includeFiles)
}

// Backend reports the active overlay index backend ("pebble" or "sqlite").
func (s *OverlayStore) Backend() string {
	if s == nil || s.Store == nil || s.Index == nil {
		return ""
	}
	st, err := s.Index.Stats(context.Background())
	if err != nil {
		return ""
	}
	return st.Backend
}

// TombstoneTx removes all indexed topic outpoints for txid and unlinks `<txid>.beef` from disk
// while preserving the blobless `TxMeta` + `applied` markers so BRC-88 GASP never resurrects it.
func (s *OverlayStore) TombstoneTx(ctx context.Context, txid chainhash.Hash, topics []string) error {
	if s == nil || s.Store == nil {
		return nil
	}
	// Query actual indexed outpoints so outputs at vout >= 32 (and unmounted topics) are never orphaned.
	if outs, err := s.Index.ByTxid(ctx, txid); err == nil && len(outs) > 0 {
		for _, o := range outs {
			if o == nil || o.Outpoint == (transaction.Outpoint{}) {
				continue
			}
			op := o.Outpoint
			if o.Topic != "" {
				_ = s.DeleteOutput(ctx, &op, o.Topic)
			}
			for _, t := range topics {
				_ = s.DeleteOutput(ctx, &op, t)
			}
		}
	} else {
		for _, topic := range topics {
			for vout := uint32(0); vout < 32; vout++ {
				op := &transaction.Outpoint{Txid: txid, Index: vout}
				_ = s.DeleteOutput(ctx, op, topic)
			}
		}
	}
	_ = s.Index.SetTxBlob(ctx, txid, false, 0)
	if s.Blobs != nil {
		_ = s.Blobs.Delete(ctx, txid)
	}
	return nil
}

var _ engine.Storage = (*OverlayStore)(nil)

func toOverlayStoreURL(scheme, absPath string) string {
	slash := filepath.ToSlash(absPath)
	if len(slash) >= 2 && slash[1] == ':' {
		return scheme + "://" + slash[:2] + "/" + slash[2:]
	}
	return scheme + "://" + slash
}

func resolveUnixOverlayIndexURL(defaultIdxPath, envIdxURL string) (string, error) {
	if envIdxURL != "" {
		if dirPath, ok := strings.CutPrefix(envIdxURL, "pebble://"); ok {
			if err := os.MkdirAll(filepath.FromSlash(dirPath), 0o700); err != nil {
				return "", fmt.Errorf("hub overlay store: mkdir pebble index: %w", err)
			}
		} else if filePath, ok := strings.CutPrefix(envIdxURL, "sqlite://"); ok {
			if err := os.MkdirAll(filepath.Dir(filepath.FromSlash(filePath)), 0o700); err != nil {
				return "", fmt.Errorf("hub overlay store: mkdir sqlite index: %w", err)
			}
		}
		return envIdxURL, nil
	}
	absIdx, err := filepath.Abs(defaultIdxPath)
	if err != nil {
		return "", fmt.Errorf("hub overlay store: abs index path: %w", err)
	}
	overlayDir := filepath.Dir(absIdx)
	pebbleDir := filepath.Join(overlayDir, "pebble")
	if pInfo, pErr := os.Stat(pebbleDir); pErr != nil || !pInfo.IsDir() {
		if sInfo, sErr := os.Stat(absIdx); sErr == nil && !sInfo.IsDir() && sInfo.Size() > 0 {
			return toOverlayStoreURL("sqlite", absIdx), nil
		}
	}
	if err := os.MkdirAll(pebbleDir, 0o700); err != nil {
		return "", fmt.Errorf("hub overlay store: mkdir pebble index: %w", err)
	}
	return toOverlayStoreURL("pebble", pebbleDir), nil
}

// defaultPebbleWALSync is the group-commit WAL fsync cadence for Linux/macOS Pebble v2 overlay stores.
//
// Crash-Recovery Semantics (`pebble://` with `WALSync = 100ms`):
//  1. Immutable `<txid>.beef` payloads are written to `overlay/blobs` BEFORE Pebble index batches (`PrestageBlob`),
//     so an index entry can never reference a missing blob after crash recovery.
//  2. Under `SIGKILL` or sudden power loss, Pebble recovers atomically to the last synced WAL record, rolling back
//     at most the trailing `<= 100ms` of index mutations with zero SSTable or MANIFEST corruption.
//  3. Any `<= 100ms` admissions lost across a hard crash are idempotently re-replicated on startup via BRC-88 GASP +
//     `module.Replayer` (`OVERLAY_GASP_PEERS`) or normal client retry.
const defaultPebbleWALSync = 100 * time.Millisecond

// OpenOverlayStore opens Lightweb's stock `overlay-engine/pkg/store.Store` (defaulting to pure-Go Pebble v2
// with `WALSync = 100ms` on fresh Linux/macOS directories while preserving existing `index.sqlite` directories)
// and atomic sharded fileblobs at blobsDir.
func OpenOverlayStore(ctx context.Context, idxPath, blobsDir string) (*OverlayStore, error) {
	return OpenOverlayStoreWithEnv(ctx, idxPath, blobsDir, nil)
}

// OpenOverlayStoreWithEnv opens Lightweb's stock `overlay-engine/pkg/store.Store`, honoring
// LightBSV's OVERLAY_STORE_INDEX, OVERLAY_STORE_BLOBS, OVERLAY_STORE_WAL_SYNC_MS,
// OVERLAY_STORE_BLOB_FSYNC, and OVERLAY_STORE_CACHE_MB when set.
func OpenOverlayStoreWithEnv(ctx context.Context, defaultIdxPath, defaultBlobsDir string, getenv func(string) string) (*OverlayStore, error) {
	get := func(k string) string {
		if getenv == nil {
			return ""
		}
		return strings.TrimSpace(getenv(k))
	}

	idxURL, err := resolveUnixOverlayIndexURL(defaultIdxPath, get("OVERLAY_STORE_INDEX"))
	if err != nil {
		return nil, err
	}

	blobsURL := get("OVERLAY_STORE_BLOBS")
	if blobsURL == "" {
		absBlobs, bErr := filepath.Abs(defaultBlobsDir)
		if bErr != nil {
			return nil, fmt.Errorf("hub overlay store: abs blobs path: %w", bErr)
		}
		if bErr := os.MkdirAll(absBlobs, 0o700); bErr != nil {
			return nil, fmt.Errorf("hub overlay store: mkdir blobs: %w", bErr)
		}
		blobsURL = toOverlayStoreURL("file", absBlobs)
	} else if dirPath, ok := strings.CutPrefix(blobsURL, "file://"); ok {
		if bErr := os.MkdirAll(filepath.FromSlash(dirPath), 0o700); bErr != nil {
			return nil, fmt.Errorf("hub overlay store: mkdir blobs: %w", bErr)
		}
	}

	autoMigrate := strings.EqualFold(get("OVERLAY_AUTO_MIGRATE_PEBBLE"), "1") ||
		strings.EqualFold(get("OVERLAY_AUTO_MIGRATE_PEBBLE"), "true")
	if autoMigrate && get("OVERLAY_STORE_INDEX") == "" && strings.HasPrefix(idxURL, "sqlite://") {
		if migratedURL, mErr := tryAutoMigrateSQLiteToPebble(ctx, defaultIdxPath, blobsURL); mErr != nil {
			log.Printf("hub overlay store: sqlite -> pebble migration skipped (keeping sqlite): %v", mErr)
		} else if migratedURL != "" {
			idxURL = migratedURL
		}
	}

	storeCfg := oestore.Config{
		IndexURL: idxURL,
		BlobsURL: blobsURL,
	}
	if strings.HasPrefix(idxURL, "pebble://") {
		storeCfg.WALSync = defaultPebbleWALSync
	}
	if raw := get("OVERLAY_STORE_WAL_SYNC_MS"); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 0 {
			storeCfg.WALSync = time.Duration(ms) * time.Millisecond
		}
	}
	if raw := get("OVERLAY_STORE_BLOB_FSYNC"); strings.EqualFold(raw, "true") || raw == "1" {
		storeCfg.BlobFsync = true
	}
	if raw := get("OVERLAY_STORE_CACHE_MB"); raw != "" {
		if mb, err := strconv.Atoi(raw); err == nil && mb > 0 {
			storeCfg.CacheMB = mb
		}
	}

	if filePath, ok := strings.CutPrefix(idxURL, "sqlite://"); ok {
		nativeIdx := filepath.FromSlash(filePath)
		metaPath := filepath.Join(filepath.Dir(nativeIdx), "nektar-overlay-schema.json")
		if err := sqliteutil.GuardAndSnapshotDirEpoch(metaPath, nativeIdx, "overlay/index.sqlite", latestOverlayStoreEpoch); err != nil {
			return nil, err
		}
	} else if dirPath, ok := strings.CutPrefix(idxURL, "pebble://"); ok {
		metaPath := filepath.Join(filepath.FromSlash(dirPath), "nektar-overlay-schema.json")
		if err := sqliteutil.GuardAndSnapshotDirEpoch(metaPath, "", "overlay/pebble", latestOverlayStoreEpoch); err != nil {
			return nil, err
		}
	}

	st, err := oestore.Open(ctx, storeCfg)
	if err != nil {
		return nil, fmt.Errorf("hub overlay store: open overlay-engine store: %w", err)
	}
	pb := &prestagedBlobs{Blobs: st.Blobs}
	st.Blobs = pb
	return &OverlayStore{
		Store: st,
		Blobs: pb,
	}, nil
}

type sqliteSyncRow struct {
	host  string
	topic string
	since float64
}

func inspectLegacySQLiteOverlayExtras(absIdx string) ([]string, []sqliteSyncRow) {
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(absIdx)+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		return nil, nil
	}
	defer rawDB.Close()

	var appliedTopics []string
	func() {
		rows, qErr := rawDB.QueryContext(context.Background(), `SELECT DISTINCT topic FROM applied_transactions`)
		if qErr != nil {
			return
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var t string
			if rows.Scan(&t) == nil && t != "" {
				appliedTopics = append(appliedTopics, t)
			}
		}
		_ = rows.Err()
	}()
	var syncRows []sqliteSyncRow
	func() {
		rows, qErr := rawDB.QueryContext(context.Background(), `SELECT host, topic, since FROM host_sync_state`)
		if qErr != nil {
			return
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sr sqliteSyncRow
			if rows.Scan(&sr.host, &sr.topic, &sr.since) == nil && sr.host != "" && sr.topic != "" {
				syncRows = append(syncRows, sr)
			}
		}
		_ = rows.Err()
	}()
	return appliedTopics, syncRows
}

func tryAutoMigrateSQLiteToPebble(ctx context.Context, defaultIdxPath, blobsURL string) (string, error) {
	absIdx, err := filepath.Abs(defaultIdxPath)
	if err != nil {
		return "", err
	}
	overlayDir := filepath.Dir(absIdx)
	pebbleDir := filepath.Join(overlayDir, "pebble")
	if info, sErr := os.Stat(pebbleDir); sErr == nil && info.IsDir() {
		return toOverlayStoreURL("pebble", pebbleDir), nil
	}
	sInfo, sErr := os.Stat(absIdx)
	if sErr != nil || sInfo.IsDir() || sInfo.Size() == 0 {
		return "", nil
	}

	stagingDir := filepath.Join(overlayDir, "pebble.migrating")
	_ = os.RemoveAll(stagingDir)
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return "", err
	}
	cleanStaging := true
	defer func() {
		if cleanStaging {
			_ = os.RemoveAll(stagingDir)
		}
	}()

	appliedTopics, syncRows := inspectLegacySQLiteOverlayExtras(absIdx)

	src, err := oestore.Open(ctx, oestore.Config{
		IndexURL: toOverlayStoreURL("sqlite", absIdx),
		BlobsURL: blobsURL,
	})
	if err != nil {
		return "", err
	}
	dst, err := oestore.Open(ctx, oestore.Config{
		IndexURL: toOverlayStoreURL("pebble", stagingDir),
		BlobsURL: blobsURL,
		WALSync:  0,
	})
	if err != nil {
		_ = src.Close()
		return "", err
	}

	topicsCount, txsCount, copyErr := copyOverlayIndexContents(ctx, src.Index, dst.Index, appliedTopics, syncRows)
	if copyErr == nil {
		copyErr = dst.Index.Flush()
	}
	if copyErr == nil {
		copyErr = dst.Index.Sync()
	}
	_ = dst.Close()
	_ = src.Close()
	if copyErr != nil {
		return "", copyErr
	}

	if err := os.Rename(stagingDir, pebbleDir); err != nil {
		return "", err
	}
	cleanStaging = false
	_ = os.Rename(absIdx, absIdx+".migrated-bak")
	_ = os.Remove(absIdx + "-wal")
	_ = os.Remove(absIdx + "-shm")
	log.Printf("hub overlay store: migrated legacy index.sqlite -> pebble://%s (topics=%d txs=%d)", filepath.ToSlash(pebbleDir), topicsCount, txsCount)
	return toOverlayStoreURL("pebble", pebbleDir), nil
}

func copyOverlayIndexContents(
	ctx context.Context,
	src, dst oestore.Index,
	extraAppliedTopics []string,
	syncRows []sqliteSyncRow,
) (int, int, error) {
	if meta, err := src.Meta(ctx); err != nil {
		return 0, 0, err
	} else if meta != nil {
		if err := dst.SetMeta(ctx, *meta); err != nil {
			return 0, 0, err
		}
	}
	if tip, err := src.Tip(ctx); err != nil {
		return 0, 0, err
	} else if tip > 0 {
		if err := dst.SetTip(ctx, tip); err != nil {
			return 0, 0, err
		}
	}

	topics, err := src.Topics(ctx)
	if err != nil {
		return 0, 0, err
	}
	allTopics := make(map[string]struct{}, len(topics)+len(extraAppliedTopics))
	for _, topic := range topics {
		allTopics[topic] = struct{}{}
		if err := copyTopicRowsToPebble(ctx, src, dst, topic); err != nil {
			return 0, 0, err
		}
	}
	for _, t := range extraAppliedTopics {
		allTopics[t] = struct{}{}
	}

	txsCount := 0
	if err := src.Txs(ctx, func(tm oestore.TxMeta) error {
		txsCount++
		existing, tErr := dst.Tx(ctx, tm.Txid)
		if tErr != nil {
			return tErr
		}
		if existing == nil {
			cp := tm
			return dst.Insert(ctx, nil, &cp)
		}
		if existing.Blob != tm.Blob || existing.BlobBytes != tm.BlobBytes {
			return dst.SetTxBlob(ctx, tm.Txid, tm.Blob, tm.BlobBytes)
		}
		return nil
	}); err != nil {
		return 0, 0, err
	}

	for topic := range allTopics {
		applied, aErr := src.Applied(ctx, topic)
		if aErr != nil {
			return 0, 0, aErr
		}
		for _, txid := range applied {
			if pErr := dst.PutApplied(ctx, txid, topic); pErr != nil {
				return 0, 0, pErr
			}
		}
	}
	for _, sr := range syncRows {
		if iErr := dst.SetInteraction(ctx, sr.host, sr.topic, sr.since); iErr != nil {
			return 0, 0, iErr
		}
	}
	return len(allTopics), txsCount, nil
}

func copyTopicRowsToPebble(ctx context.Context, src, dst oestore.Index, topic string) error {
	return src.Rows(ctx, topic, func(rec *oestore.Record) error {
		if rec == nil {
			return nil
		}
		tm, err := src.Tx(ctx, rec.Outpoint.Txid)
		if err != nil {
			return err
		}
		cp := *rec
		cp.Topic = topic
		if err := dst.Insert(ctx, []*oestore.Record{&cp}, tm); err != nil {
			return err
		}
		if cp.Spent && cp.SpendTxid != nil {
			if err := dst.MarkSpent(ctx, topic, []transaction.Outpoint{cp.Outpoint}, *cp.SpendTxid); err != nil {
				return err
			}
		}
		return nil
	})
}
