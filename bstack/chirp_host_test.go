package bstack

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

func TestChirpHostFreesCommittedSessionsAcrossSharedSubnet(t *testing.T) {
	t.Setenv("NEKTAR_TRUST_PROXY", "1")
	t.Setenv("NEKTAR_TRUSTED_PROXIES", "127.0.0.1/32,::1/128")

	ctx := context.Background()
	chHost, err := NewChirpHost(ctx, t.TempDir(), "", nil)
	if err != nil {
		t.Fatalf("NewChirpHost: %v", err)
	}
	defer func() { _ = chHost.Close() }()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.Header.Set("X-Forwarded-For", "203.0.113.42")
		chHost.ServeHTTP(w, r2)
	}))
	defer ts.Close()

	objStore, err := OpenNativeBackendStore(t.TempDir(), "")
	if err != nil {
		t.Fatalf("OpenNativeBackendStore: %v", err)
	}

	// Simulate 3 independent agents behind one shared NAT IP uploading 30 closures total
	// (10 each — far exceeding the old 4-per-identity / 8-per-subnet leaked-session caps).
	agents := make([]sdkwallet.Interface, 3)
	for i := range agents {
		priv, kErr := ec.NewPrivateKey()
		if kErr != nil {
			t.Fatalf("NewPrivateKey: %v", kErr)
		}
		pw, wErr := sdkwallet.NewCompletedProtoWallet(priv)
		if wErr != nil {
			t.Fatalf("NewCompletedProtoWallet: %v", wErr)
		}
		agents[i] = pw
	}

	for i := range 30 {
		payload := fmt.Appendf(nil, "verified-trade-capsule-closure-%02d-payload", i)
		_, rootHash, hashes, sErr := StoreChirpWithHashes(objStore, payload)
		if sErr != nil {
			t.Fatalf("StoreChirpWithHashes(%d): %v", i, sErr)
		}
		if uErr := UploadChirpClosure(ctx, agents[i%len(agents)], ts.Client(), ts.URL, rootHash, objStore, hashes, 3600); uErr != nil {
			t.Fatalf("UploadChirpClosure(%d) failed (expected 0 HTTP 429s across shared NAT IP): %v", i, uErr)
		}
	}

	chHost.mu.RLock()
	remaining := len(chHost.uploads)
	chHost.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("expected all committed upload sessions to be freed from h.uploads, got %d remaining", remaining)
	}
}

func TestUploadChirpClosureRetriesTransient429(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	chHost, err := NewChirpHost(ctx, t.TempDir(), "", nil)
	if err != nil {
		t.Fatalf("NewChirpHost: %v", err)
	}
	defer func() { _ = chHost.Close() }()

	var openAttempts atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/chirp/v1/uploads" {
			if openAttempts.Add(1) <= 2 {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"code":"ERR_RATE_LIMITED","message":"transient burst"}`))
				return
			}
		}
		chHost.ServeHTTP(w, r)
	}))
	defer ts.Close()

	objStore, err := OpenNativeBackendStore(t.TempDir(), "")
	if err != nil {
		t.Fatalf("OpenNativeBackendStore: %v", err)
	}
	_, rootHash, hashes, err := StoreChirpWithHashes(objStore, []byte("retry-after-429-capsule-body"))
	if err != nil {
		t.Fatalf("StoreChirpWithHashes: %v", err)
	}

	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatalf("NewCompletedProtoWallet: %v", err)
	}

	if err := UploadChirpClosure(ctx, pw, ts.Client(), ts.URL, rootHash, objStore, hashes, 3600); err != nil {
		t.Fatalf("expected UploadChirpClosure to retry transient 429 and succeed, got: %v", err)
	}
	if got := openAttempts.Load(); got != 3 {
		t.Fatalf("expected 3 upload open attempts (2 x 429 + 1 success), got %d", got)
	}
}
