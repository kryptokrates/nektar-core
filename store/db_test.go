package store

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStoreCRUDAndAnchors(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	rec, dedup, err := db.AppendFragment(FragmentRecord{
		Shard:      "alpha",
		HDP:        "hdp1",
		Leaf:       "leaf1",
		Data:       []byte("hello verifiable world"),
		Provenance: []byte("prov1"),
		Level:      1,
		Class:      "fact",
		CreatedAt:  time.Now().Unix(),
	})
	if err != nil || dedup || rec.Seq != 1 {
		t.Fatalf("unexpected append: rec=%+v dedup=%v err=%v", rec, dedup, err)
	}
	// Duplicate HDP deduplicates cleanly.
	rec2, dedup2, err := db.AppendFragment(FragmentRecord{
		Shard:      "alpha",
		HDP:        "hdp1",
		Leaf:       "leaf1",
		Data:       []byte("hello verifiable world"),
		Provenance: []byte("prov1"),
		CreatedAt:  time.Now().Unix(),
	})
	if err != nil || !dedup2 || rec2.Seq != 1 {
		t.Fatalf("expected dedup: rec=%+v dedup=%v err=%v", rec2, dedup2, err)
	}

	unanchored, err := db.ListUnanchored("alpha")
	if err != nil || len(unanchored) != 1 {
		t.Fatalf("expected 1 unanchored, got %d err=%v", len(unanchored), err)
	}
	if err := db.RecordBatchAnchor(BatchAnchor{
		Shard:      "alpha",
		ShardID:    "sid1",
		N:          0,
		Size:       1,
		RootHex:    "root0",
		ChainedHex: "rp0",
		TxID:       "tx0",
		Settled:    true,
		CreatedAt:  time.Now().Unix(),
	}, []int64{1}); err != nil {
		t.Fatalf("RecordBatchAnchor: %v", err)
	}
	unanchored, err = db.ListUnanchored("alpha")
	if err != nil || len(unanchored) != 0 {
		t.Fatalf("expected 0 unanchored after anchor, got %d", len(unanchored))
	}

	if _, err := db.CommitReceiptAtomic(FragmentRecord{
		Shard:      "__receipts__",
		HDP:        "rhdp1",
		Leaf:       "rleaf1",
		Data:       []byte(`{"answer":"ok"}`),
		Provenance: []byte("rprov1"),
		CreatedAt:  time.Now().Unix(),
	}, ReceiptRecord{
		ReceiptHash: "rhash1",
		BodyJSON:    []byte(`{"answer":"ok"}`),
		AnchorTxID:  "tx0",
		CreatedAt:   time.Now().Unix(),
	}, []CitationEdge{{Shard: "alpha", Seq: 1, ReceiptHash: "rhash1"}}); err != nil {
		t.Fatalf("CommitReceiptAtomic: %v", err)
	}
	cites, err := db.CitingReceipts("alpha", 1)
	if err != nil || len(cites) != 1 || cites[0] != "rhash1" {
		t.Fatalf("unexpected citations: %v err=%v", cites, err)
	}
}

// TestMultiHandleWALConcurrentRunRepoTxZeroBusyErrors verifies that two independent *DB handles
// (simulating a running daemon + concurrent CLI/MCP process on the same WAL file) execute read-then-write
// RunRepoTx transactions without instant deferred read-to-write upgrade SQLITE_BUSY failures (`_txlock=immediate`).
func TestMultiHandleWALConcurrentRunRepoTxZeroBusyErrors(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "multi.sqlite")
	dbA, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open dbA: %v", err)
	}
	defer func() { _ = dbA.Close() }()

	dbB, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open dbB: %v", err)
	}
	defer func() { _ = dbB.Close() }()

	const perWorker = 25
	errCh := make(chan error, 2*perWorker)
	var wg sync.WaitGroup
	for wIdx, h := range []*DB{dbA, dbB} {
		wg.Add(1)
		go func(worker int, d *DB) {
			defer wg.Done()
			for i := range perWorker {
				txErr := d.RunRepoTx(func(tx *RepoTx) error {
					// Read inside tx first, then write — under deferred BEGIN, two handles reading simultaneously
					// and then upgrading to write trigger immediate SQLITE_BUSY bypassing busy_timeout!
					var count int
					if qErr := tx.tx.QueryRow(`SELECT COUNT(*) FROM fragments WHERE shard = 'shared'`).Scan(&count); qErr != nil {
						return qErr
					}
					id := fmt.Sprintf("w%d-%d-%d", worker, i, count)
					_, _, aErr := tx.AppendFragment(FragmentRecord{
						Shard:      "shared",
						HDP:        "hdp-" + id,
						Leaf:       "leaf-" + id,
						Data:       []byte("payload-" + id),
						Provenance: []byte("prov"),
						CreatedAt:  time.Now().Unix(),
					})
					return aErr
				})
				if txErr != nil {
					errCh <- fmt.Errorf("worker %d iter %d: %w", worker, i, txErr)
					return
				}
			}
		}(wIdx, h)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent multi-handle WAL RunRepoTx failed: %v", e)
	}

	var integrity string
	if err := dbA.Conn().QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("expected PRAGMA integrity_check == ok, got %q (err=%v)", integrity, err)
	}
}
