package bstack

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSyncChunkSmallAndLargeRoundTripAndRestartResume(t *testing.T) {
	// 1. Small 500 B live edit -> N=1 fast path (zero disk staging created).
	stageDir := filepath.Join(t.TempDir(), "staging")
	asm := NewSyncChunkAssembler(stageDir)
	smallZip := []byte("PK\x03\x04small-live-edit-archive-bytes")
	smallDom := map[string]string{"deadbeef": "general"}
	meta := SyncDeltaEnvelope{
		Kind:       "shard_delta",
		Shard:      "semir-trail",
		Branch:     "main",
		HeadCommit: "commit-small",
	}
	chunks, tid, totalBytes, err := EncodeSyncShardChunks(meta, smallDom, smallZip)
	if err != nil {
		t.Fatalf("EncodeSyncShardChunks small: %v", err)
	}
	if len(chunks) != 1 || tid == "" || totalBytes == 0 {
		t.Fatalf("expected 1 chunk for small edit, got %d tid=%q bytes=%d", len(chunks), tid, totalBytes)
	}
	gotDom, gotZip, complete, err := asm.Accept(chunks[0])
	if err != nil || !complete {
		t.Fatalf("Accept small: complete=%v err=%v", complete, err)
	}
	if !bytes.Equal(gotZip, smallZip) || gotDom["deadbeef"] != "general" {
		t.Fatalf("small round-trip mismatch: dom=%+v zip=%q", gotDom, gotZip)
	}
	if _, err := os.Stat(stageDir); !os.IsNotExist(err) {
		t.Fatalf("expected zero disk staging I/O for N=1 fast path")
	}

	// 2. Large 6 MiB archive + 5,000-entry DomainsByHDP -> multi-chunk disk-backed assembly across restart & out-of-order delivery!
	bigZip := make([]byte, 6<<20)
	if _, err := rand.Read(bigZip); err != nil {
		t.Fatal(err)
	}
	bigDom := make(map[string]string, 5000)
	for i := range 5000 {
		bigDom[fmt.Sprintf("%064x", i)] = "confidential"
	}
	bigChunks, bigTID, bigTotal, err := EncodeSyncShardChunks(meta, bigDom, bigZip)
	if err != nil {
		t.Fatalf("EncodeSyncShardChunks big: %v", err)
	}
	if len(bigChunks) < 35 || bigTotal <= 6<<20 {
		t.Fatalf("expected >=35 chunks for 6 MiB payload, got %d total=%d", len(bigChunks), bigTotal)
	}
	// Outer metadata must NEVER carry raw DomainsByHDP on v2 chunks.
	if len(bigChunks[0].DomainsByHDP) != 0 || bigChunks[0].CapsuleB64 != "" {
		t.Fatalf("expected outer chunk metadata to stay compact, got domains=%d", len(bigChunks[0].DomainsByHDP))
	}

	// Feed first half in reverse order into asm1, then simulate a daemon restart by constructing a brand-new asm2 on the same stagingDir!
	half := len(bigChunks) / 2
	for i := half - 1; i >= 0; i-- {
		_, _, done, aErr := asm.Accept(bigChunks[i])
		if aErr != nil || done {
			t.Fatalf("chunk %d premature complete=%v err=%v", i, done, aErr)
		}
	}
	asm2 := NewSyncChunkAssembler(stageDir)
	var finalDom map[string]string
	var finalZip []byte
	var finalDone bool
	for i := half; i < len(bigChunks); i++ {
		d, z, done, aErr := asm2.Accept(bigChunks[i])
		if aErr != nil {
			t.Fatalf("chunk %d after restart: %v", i, aErr)
		}
		if done {
			finalDom, finalZip, finalDone = d, z, true
		}
	}
	if !finalDone || !bytes.Equal(finalZip, bigZip) || len(finalDom) != 5000 || finalDom[fmt.Sprintf("%064x", 4999)] != "confidential" {
		t.Fatalf("6 MiB restart-resumed assembly failed: done=%v zipMatch=%v domLen=%d", finalDone, bytes.Equal(finalZip, bigZip), len(finalDom))
	}
	// Staging directory for completed transfer must be removed cleanly.
	if _, err := os.Stat(filepath.Join(stageDir, bigTID)); !os.IsNotExist(err) {
		t.Fatalf("expected staging dir %s to be deleted after completion", bigTID)
	}
}

func TestSyncChunkTamperRejectionAndStalePrune(t *testing.T) {
	stageDir := filepath.Join(t.TempDir(), "staging")
	asm := NewSyncChunkAssembler(stageDir)

	bigZip := bytes.Repeat([]byte("tamper-check-data-"), 25000) // ~450 KiB -> 3 chunks
	chunks, tid, _, err := EncodeSyncShardChunks(SyncDeltaEnvelope{Shard: "audit"}, nil, bigZip)
	if err != nil || len(chunks) < 3 {
		t.Fatalf("expected >=3 chunks, got %d err=%v", len(chunks), err)
	}

	// Tamper 1 byte of chunk 1 -> complete reassembly MUST fail closed on PayloadSHA256!
	raw1, _ := base64.StdEncoding.DecodeString(chunks[1].ChunkB64)
	raw1[0] ^= 0xff
	chunks[1].ChunkB64 = base64.StdEncoding.EncodeToString(raw1)

	for i, c := range chunks {
		_, _, done, aErr := asm.Accept(c)
		if i < len(chunks)-1 {
			if aErr != nil || done {
				t.Fatalf("chunk %d unexpected err=%v done=%v", i, aErr, done)
			}
		} else if aErr == nil || done {
			t.Fatalf("SECURITY FAILURE: tampered chunk passed PayloadSHA256 verification!")
		}
	}

	// Incomplete transfer staged on disk must be cleaned by PruneStale.
	if _, _, done, err := asm.Accept(chunks[0]); err != nil || done {
		t.Fatalf("stage chunk 0: done=%v err=%v", done, err)
	}
	oldTime := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(filepath.Join(stageDir, tid), oldTime, oldTime)
	asm.PruneStale(24 * time.Hour)
	if _, err := os.Stat(filepath.Join(stageDir, tid)); !os.IsNotExist(err) {
		t.Fatalf("expected stale staging dir %s to be pruned", tid)
	}
}
