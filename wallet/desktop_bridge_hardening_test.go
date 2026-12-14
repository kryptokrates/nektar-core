package wallet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestDesktopBridgeReadRetryAndCreateActionFallbackHint(t *testing.T) {
	priv, err := dsecp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().SerializeCompressed())

	var getVerCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/getNetwork":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"network":"testnet"}`))
		case "/getVersion":
			if getVerCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":"error","code":"WALLET_BRIDGE_UNAVAILABLE","description":"WALLET_BRIDGE_UNAVAILABLE: renderer reloading"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"wallet-brc100-1.0.0"}`))
		case "/getPublicKey":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"publicKey": pubHex})
		case "/createAction":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"error","code":"WALLET_BRIDGE_UNAVAILABLE","description":"WALLET_BRIDGE_UNAVAILABLE: renderer reloading"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Read-only getVersion transparently retries once after transient WALLET_BRIDGE_UNAVAILABLE.
	cli := NewDesktopJSONClient("nektar.run", srv.URL, srv.Client())
	ver, err := cli.GetVersion(context.Background(), nil, "nektar.run")
	if err != nil || ver == nil || ver.Version != "wallet-brc100-1.0.0" {
		t.Fatalf("expected GetVersion retry to succeed, got ver=%+v err=%v", ver, err)
	}
	if getVerCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 getVersion calls (1 retry), got %d", getVerCalls.Load())
	}

	// 2. FundFromWireWallet wraps WALLET_BRIDGE_UNAVAILABLE on CreateAction with actionable direct P2PKH fallback.
	eng := newTestEngine(t, nil, nil, t.TempDir(), nil)
	defer func() { _ = eng.Close() }()

	fundAddr := eng.FundAddress()
	if fundAddr == "" {
		t.Fatalf("FundAddress returned empty")
	}
	_, err = FundFromWireWallet(context.Background(), srv.URL, 5000, eng)
	if err == nil {
		t.Fatal("expected FundFromWireWallet to fail on CreateAction 503")
	}
	if !strings.Contains(err.Error(), fundAddr) || !strings.Contains(err.Error(), "BSV Desktop -> Payments") {
		t.Fatalf("expected actionable direct-P2PKH fallback hint with %q, got: %v", fundAddr, err)
	}
}
