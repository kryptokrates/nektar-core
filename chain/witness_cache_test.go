package chain

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/lightwebinc/bcommon/headers"
)

type delayedWitness struct {
	headers map[uint32]*headers.Header
	tip     uint32
	delay   time.Duration
}

func (d *delayedWitness) HeaderAt(ctx context.Context, height uint32) (*headers.Header, error) {
	select {
	case <-time.After(d.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	h, ok := d.headers[height]
	if !ok {
		return nil, headers.ErrUnknownHeight
	}
	cp := *h
	return &cp, nil
}

func (d *delayedWitness) CurrentHeight(context.Context) (uint32, error) {
	return d.tip, nil
}

func (d *delayedWitness) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	h, err := d.HeaderAt(ctx, height)
	if err != nil {
		return false, err
	}
	return root != nil && h.MerkleRoot == *root, nil
}

func TestWitnessedTrackerParallelWindowAndPoWDiskCache(t *testing.T) {
	ctx := context.Background()
	chainHdrs := make(map[uint32]*headers.Header, 120)
	var prev chainhash.Hash
	for h := uint32(0); h <= 115; h++ {
		mr := chainhash.DoubleHashH([]byte{byte(h), 0x42})
		hdr := mineStubHeader(h, prev, mr, 1_700_000_000+h*600)
		chainHdrs[h] = hdr
		prev = hdr.Hash
	}

	w1 := &delayedWitness{headers: chainHdrs, tip: 115, delay: 40 * time.Millisecond}
	w2 := &delayedWitness{headers: chainHdrs, tip: 115, delay: 40 * time.Millisecond}
	wt, err := NewWitnessedTracker("regtest", []NamedWitness{
		{Name: "w1", Origin: "https://w1.example", Kind: headers.WhatsOnChain, Source: w1},
		{Name: "w2", Origin: "https://w2.example", Kind: headers.Arcade, Source: w2},
	})
	if err != nil {
		t.Fatalf("NewWitnessedTracker: %v", err)
	}
	wt.quorum = 2
	wt.minDifficulty = 0

	cachePath := filepath.Join(t.TempDir(), "headers-pow-cache.bin")
	wt.AttachDiskCache(cachePath)
	waitDiskFlush := func(tr *WitnessedTracker) {
		for range 200 {
			if !tr.diskFlushing.Load() {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	t.Cleanup(func() { waitDiskFlush(wt) })

	// Cold fetch of height 10 with linkWindow=6 should complete in ~1x delay (<< 6*40ms=240ms).
	t0 := time.Now()
	if _, err := wt.CurrentHeight(ctx); err != nil {
		t.Fatalf("CurrentHeight: %v", err)
	}
	hdr10, err := wt.HeaderAt(ctx, 10)
	if err != nil || hdr10 == nil || hdr10.Height != 10 {
		t.Fatalf("HeaderAt(10): %v, %+v", err, hdr10)
	}
	elapsed := time.Since(t0)
	if elapsed > 220*time.Millisecond {
		t.Fatalf("expected parallel linkWindow fetch (<220ms), took %v", elapsed)
	}

	// Flush deep headers (< tip-100 = 15) to disk and verify reload with offline witnesses.
	waitDiskFlush(wt)
	if err := wt.PersistDeepHeaders(); err != nil {
		t.Fatalf("PersistDeepHeaders: %v", err)
	}
	waitDiskFlush(wt)

	// Corrupt one byte of header 5 on disk; AttachDiskCache MUST reject the corrupted entry via PoW check!
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read cache: %v", err)
	}
	if len(raw) < len(diskHeaderCacheMagic)+diskHeaderRecordBytes*6 {
		t.Fatalf("unexpected cache size %d", len(raw))
	}
	raw[len(diskHeaderCacheMagic)+diskHeaderRecordBytes-1] ^= 0xff // corrupt first cached record's nonce
	if err := os.WriteFile(cachePath, raw, 0o600); err != nil {
		t.Fatalf("write corrupted cache: %v", err)
	}

	offline := &delayedWitness{headers: map[uint32]*headers.Header{}, tip: 115}
	wt2, err := NewWitnessedTracker("regtest", []NamedWitness{
		{Name: "off1", Origin: "https://off1.example", Kind: headers.WhatsOnChain, Source: offline},
		{Name: "off2", Origin: "https://off2.example", Kind: headers.Arcade, Source: offline},
	})
	if err != nil {
		t.Fatalf("NewWitnessedTracker wt2: %v", err)
	}
	wt2.quorum = 2
	wt2.minDifficulty = 0
	wt2.cachedTip = 115
	wt2.cachedTipAt = time.Now()
	loaded := wt2.AttachDiskCache(cachePath)
	t.Cleanup(func() { waitDiskFlush(wt2) })
	if loaded < 4 {
		t.Fatalf("expected >=4 valid PoW headers loaded from disk cache, got %d", loaded)
	}
	got10, err := wt2.HeaderAt(ctx, 10)
	if err != nil || got10 == nil || got10.Hash != hdr10.Hash {
		t.Fatalf("expected cached height 10 with 0 network calls, got %v err=%v", got10, err)
	}
}

func TestWitnessDiskCacheAndHistoricalHeadersDoNotSpoofStaleTip(t *testing.T) {
	ctx := context.Background()
	oldTs := uint32(time.Now().Add(-12 * time.Hour).Unix())
	freshTs := uint32(time.Now().Add(-2 * time.Minute).Unix())

	chainHdrs := make(map[uint32]*headers.Header, 125)
	var prev chainhash.Hash
	for h := uint32(0); h <= 115; h++ {
		mr := chainhash.DoubleHashH([]byte{byte(h), 0x77})
		ts := oldTs + h
		if h == 115 {
			ts = freshTs
		}
		hdr := mineStubHeader(h, prev, mr, ts)
		chainHdrs[h] = hdr
		prev = hdr.Hash
	}

	w1 := &delayedWitness{headers: chainHdrs, tip: 115, delay: 5 * time.Millisecond}
	w2 := &delayedWitness{headers: chainHdrs, tip: 115, delay: 5 * time.Millisecond}
	wt, err := NewWitnessedTracker("regtest", []NamedWitness{
		{Name: "w1", Origin: "https://w1.example", Kind: headers.WhatsOnChain, Source: w1},
		{Name: "w2", Origin: "https://w2.example", Kind: headers.Arcade, Source: w2},
	})
	if err != nil {
		t.Fatalf("NewWitnessedTracker: %v", err)
	}
	wt.quorum = 2
	wt.minDifficulty = 0

	cachePath := filepath.Join(t.TempDir(), "headers-pow-cache.bin")
	wt.AttachDiskCache(cachePath)
	if _, err := wt.CurrentHeight(ctx); err != nil {
		t.Fatalf("CurrentHeight: %v", err)
	}
	if _, err := wt.HeaderAt(ctx, 10); err != nil {
		t.Fatalf("HeaderAt(10): %v", err)
	}
	if err := wt.PersistDeepHeaders(); err != nil {
		t.Fatalf("PersistDeepHeaders: %v", err)
	}

	// Reload into a fresh tracker: disk cache MUST NOT stamp cachedTipAt = now, and historical
	// cached headers (12h old) MUST NOT spoof a stale tip in LatestHeaderAge() before live tip sync!
	wt2, err := NewWitnessedTracker("regtest", []NamedWitness{
		{Name: "w1", Origin: "https://w1.example", Kind: headers.WhatsOnChain, Source: w1},
		{Name: "w2", Origin: "https://w2.example", Kind: headers.Arcade, Source: w2},
	})
	if err != nil {
		t.Fatalf("NewWitnessedTracker wt2: %v", err)
	}
	wt2.quorum = 2
	wt2.minDifficulty = 0
	if loaded := wt2.AttachDiskCache(cachePath); loaded == 0 {
		t.Fatal("expected deep headers loaded from disk cache")
	}

	wt2.mu.RLock()
	tipAt := wt2.cachedTipAt
	wt2.mu.RUnlock()
	if !tipAt.IsZero() {
		t.Fatalf("AttachDiskCache must NOT stamp cachedTipAt=now on old disk headers (got %v)", tipAt)
	}
	if age, h, ok := wt2.LatestHeaderAge(); ok {
		t.Fatalf("LatestHeaderAge must return ok=false before live tip sync (got ok=true height=%d age=%v)", h, age)
	}

	// Live CurrentHeight MUST NOT be skipped by a fake cachedTipAt, and MUST populate fresh tip 115!
	gotTip, err := wt2.CurrentHeight(ctx)
	if err != nil || gotTip != 115 {
		t.Fatalf("expected live CurrentHeight=115, got %d err=%v", gotTip, err)
	}
	if _, err := wt2.HeaderAt(ctx, 115); err != nil {
		t.Fatalf("HeaderAt(115): %v", err)
	}
	age, h, ok := wt2.LatestHeaderAge()
	if !ok || h != 115 || age > 10*time.Minute {
		t.Fatalf("expected fresh LatestHeaderAge at tip 115 (<10m), got ok=%v h=%d age=%v", ok, h, age)
	}
}
