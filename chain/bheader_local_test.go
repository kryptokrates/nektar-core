package chain

import (
	"context"
	"encoding/json"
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
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("NEKTAR_NO_BHEADER", "")
	t.Setenv("NEKTAR_BHEADER_URL", srv.URL)

	ctx := context.Background()

	// Matching network succeeds and verifies both JSON and plain-text root routes.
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
	notFound, err := cli.IsValidRootForHeight(ctx, wantHash, 999999)
	if err != nil || notFound {
		t.Fatalf("expected (false, nil) on 404 height, got (%v, %v)", notFound, err)
	}

	// Mismatched network MUST be rejected fail-closed.
	if _, _, okTest := DiscoverLocalBHeaderd(ctx, "testnet", srv.Client()); okTest {
		t.Fatalf("expected DiscoverLocalBHeaderd to reject main bheaderd when testnet requested")
	}

	// Explicit opt-out disables discovery.
	t.Setenv("NEKTAR_NO_BHEADER", "1")
	if _, _, okOff := DiscoverLocalBHeaderd(ctx, "main", srv.Client()); okOff {
		t.Fatalf("expected NEKTAR_NO_BHEADER=1 to disable discovery")
	}
}
