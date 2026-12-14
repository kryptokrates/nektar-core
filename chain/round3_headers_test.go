package chain

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/lightwebinc/bcommon/headers"
)

type toggleWitness struct {
	headers map[uint32]*headers.Header
	tip     atomic.Uint32
	fail    atomic.Bool
}

func (w *toggleWitness) HeaderAt(_ context.Context, h uint32) (*headers.Header, error) {
	if w.fail.Load() {
		return nil, errors.New("simulated 429")
	}
	hdr, ok := w.headers[h]
	if !ok {
		return nil, headers.ErrUnknownHeight
	}
	cp := *hdr
	return &cp, nil
}

func (w *toggleWitness) CurrentHeight(_ context.Context) (uint32, error) {
	if w.fail.Load() {
		return 0, errors.New("simulated 429")
	}
	return w.tip.Load(), nil
}

func (w *toggleWitness) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, h uint32) (bool, error) {
	hdr, err := w.HeaderAt(ctx, h)
	if err != nil {
		return false, err
	}
	return root != nil && hdr.MerkleRoot == *root, nil
}

func TestTestnetDefaultHeaderSourcesThreeWitnessQuorum(t *testing.T) {
	spec := DefaultHeaderSources("testnet")
	if !strings.Contains(spec, "anchor:"+DefaultTestnetHeaderAnchor) {
		t.Fatalf("expected testnet DefaultHeaderSources to include sovereign Hub anchor, got %q", spec)
	}
	if err := ValidateHeaderIndependence("testnet", spec, "woc:test", DefaultSettleSpec("testnet")); err != nil {
		t.Fatalf("DefaultHeaderSources(testnet) failed independence check: %v", err)
	}
	wt, err := NewWitnessedTrackerFromSpec("testnet", spec, "woc:test", DefaultSettleSpec("testnet"), nil)
	if err != nil {
		t.Fatalf("NewWitnessedTrackerFromSpec(testnet): %v", err)
	}
	if len(wt.witnesses) != 3 || wt.quorum != 2 {
		t.Fatalf("expected 3 witnesses with 2-of-3 quorum on testnet, got len=%d quorum=%d", len(wt.witnesses), wt.quorum)
	}
	hubSpec := DefaultHubHeaderSources("testnet")
	if strings.Contains(hubSpec, DefaultTestnetHeaderAnchor) {
		t.Fatalf("DefaultHubHeaderSources(testnet) must not self-reference %s, got %q", DefaultTestnetHeaderAnchor, hubSpec)
	}
}

func TestWitnessedTrackerStaleTipFallbackAndCachedHeight(t *testing.T) {
	ctx := context.Background()
	hdrs := make(map[uint32]*headers.Header, 12)
	var prev chainhash.Hash
	for h := uint32(0); h <= 10; h++ {
		mr := chainhash.DoubleHashH([]byte{byte(h), 0x77})
		hdr := mineStubHeader(h, prev, mr, 1_700_000_000+h*600)
		hdrs[h] = hdr
		prev = hdr.Hash
	}
	w1 := &toggleWitness{headers: hdrs}
	w2 := &toggleWitness{headers: hdrs}
	w1.tip.Store(10)
	w2.tip.Store(10)

	wt, err := NewWitnessedTracker("regtest", []NamedWitness{
		{Name: "w1", Origin: "https://w1.example", Kind: headers.Arcade, Source: w1},
		{Name: "w2", Origin: "https://w2.example", Kind: headers.WhatsOnChain, Source: w2},
	})
	if err != nil {
		t.Fatalf("NewWitnessedTracker: %v", err)
	}
	wt.quorum = 2
	wt.minDifficulty = 0
	wt.tipCacheTTL = 5 * time.Millisecond

	h, err := wt.CurrentHeight(ctx)
	if err != nil || h != 10 {
		t.Fatalf("initial CurrentHeight: got (%d, %v)", h, err)
	}

	// Simulate transient upstream 429 after tip TTL expires: must serve PoW-verified prevTip gracefully.
	time.Sleep(15 * time.Millisecond)
	w1.fail.Store(true)
	w2.fail.Store(true)
	h2, err := wt.CurrentHeight(ctx)
	if err != nil || h2 != 10 {
		t.Fatalf("expected stale-while-revalidate tip=10 on transient quorum outage, got (%d, %v)", h2, err)
	}

	// CachedHeight must return immediately without blocking.
	t0 := time.Now()
	hc, err := wt.CachedHeight(ctx)
	if err != nil || hc != 10 || time.Since(t0) > 100*time.Millisecond {
		t.Fatalf("CachedHeight failed: got (%d, %v) in %v", hc, err, time.Since(t0))
	}
}

func TestHeaderAnchorClientV1TipCurrentHeight(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tip" {
			_ = json.NewEncoder(w).Encode(SovereignHeaderJSON{Height: 1772918, Known: true, Source: "anchor"})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cli := NewHeaderAnchorClient(srv.URL, srv.Client())
	h, err := cli.CurrentHeight(context.Background())
	if err != nil || h != 1772918 {
		t.Fatalf("expected height 1772918 from /v1/tip, got (%d, %v)", h, err)
	}
}
