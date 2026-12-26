package chain

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
)

func TestDiscoverLocalBHeaderd_RootAndNetworkEnforcement(t *testing.T) {
	wantRootHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/tip":
			_ = json.NewEncoder(w).Encode(BHeaderTip{
				Height:  980835,
				Hash:    "00000000000000000123456789abcdef0123456789abcdef0123456789abcdef",
				Network: "main",
			})
		case "/v1/root/980835":
			_ = json.NewEncoder(w).Encode(map[string]string{"merkleRoot": wantRootHex})
		case "/v1/root/980834":
			_, _ = w.Write([]byte(wantRootHex + "\n"))
		case "/v1/root/980836":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("NEKTAR_NO_BHEADER", "")
	t.Setenv("NEKTAR_BHEADER_URL", srv.URL)

	ctx := context.Background()

	cli, tip, ok := DiscoverLocalBHeaderd(ctx, "main", srv.Client())
	if !ok || cli == nil || tip == nil {
		t.Fatalf("expected DiscoverLocalBHeaderd hit on main")
	}
	if tip.Height != 980835 {
		t.Fatalf("unexpected tip height: got %d want 980835", tip.Height)
	}
	h, err := cli.CurrentHeight(ctx)
	if err != nil || h != 980835 {
		t.Fatalf("CurrentHeight: got (%d, %v)", h, err)
	}
	wantHash, err := chainhash.NewHashFromHex(wantRootHex)
	if err != nil {
		t.Fatalf("parse hash: %v", err)
	}
	valid, err := cli.IsValidRootForHeight(ctx, wantHash, 980835)
	if err != nil || !valid {
		t.Fatalf("expected valid root at 980835 (JSON), got (%v, %v)", valid, err)
	}
	validPlain, err := cli.IsValidRootForHeight(ctx, wantHash, 980834)
	if err != nil || !validPlain {
		t.Fatalf("expected valid root at 980834 (plain text), got (%v, %v)", validPlain, err)
	}

	// Height <= tip returning 404 is genuinely absent (false, nil).
	notFoundBelowTip, err := cli.IsValidRootForHeight(ctx, wantHash, 980800)
	if err != nil || notFoundBelowTip {
		t.Fatalf("expected (false, nil) on 404 height <= tip, got (%v, %v)", notFoundBelowTip, err)
	}

	// F-04 / Paper 011 §7.3: height > tip (999999 > 980835) or HTTP 503 MUST return ErrTrackerUnavailable ("cannot say yet"),
	// never (false, nil) forged-BUMP!
	if _, err := cli.IsValidRootForHeight(ctx, wantHash, 999999); !errors.Is(err, ErrTrackerUnavailable) {
		t.Fatalf("F-04 regression: expected ErrTrackerUnavailable for height > tip, got %v", err)
	}
	if _, err := cli.IsValidRootForHeight(ctx, wantHash, 980836); !errors.Is(err, ErrTrackerUnavailable) {
		t.Fatalf("F-04 regression: expected ErrTrackerUnavailable on HTTP 503, got %v", err)
	}

	if _, _, okTest := DiscoverLocalBHeaderd(ctx, "testnet", srv.Client()); okTest {
		t.Fatalf("expected DiscoverLocalBHeaderd to reject main bheaderd when testnet requested")
	}

	t.Setenv("NEKTAR_NO_BHEADER", "1")
	if _, _, okOff := DiscoverLocalBHeaderd(ctx, "main", srv.Client()); okOff {
		t.Fatalf("expected NEKTAR_NO_BHEADER=1 to disable discovery")
	}
}

func TestEmbeddedBHeaderTrackerDefersUntilReady(t *testing.T) {
	ctx := context.Background()
	emb, err := OpenEmbeddedBHeaderTracker(ctx, "main", t.TempDir())
	if err != nil {
		t.Fatalf("OpenEmbeddedBHeaderTracker: %v", err)
	}
	defer emb.Close()

	if emb.Ready() {
		t.Fatal("fresh genesis-only mainnet tracker must not report Ready before passing checkpoints/minWork")
	}
	var dummy chainhash.Hash
	if _, err := emb.CurrentHeight(ctx); !errors.Is(err, ErrTrackerUnavailable) {
		t.Fatalf("expected ErrTrackerUnavailable before Ready, got %v", err)
	}
	if _, err := emb.IsValidRootForHeight(ctx, &dummy, 1); !errors.Is(err, ErrTrackerUnavailable) {
		t.Fatalf("expected ErrTrackerUnavailable on Verify before Ready, got %v", err)
	}
}
