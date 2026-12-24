package hub

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

func TestNotarizeRootFastFailsOnInsufficientFundsWithoutWaitingBatchWindow(t *testing.T) {
	ctx := context.Background()
	shared := chain.NewSharedMemoryChain()

	hubPort, err := chain.Open(ctx, chain.Config{
		Network:            "memory",
		DataDir:            t.TempDir(),
		SharedMemoryChain:  shared,
		ZeroInitialBalance: true,
	})
	if err != nil {
		t.Fatalf("chain.Open hub: %v", err)
	}
	t.Cleanup(func() { _ = hubPort.Close() })

	// Drain the hub wallet to 0 spendable sats (verify BalanceChecked == 0).
	if bal, err := hubPort.BalanceChecked(ctx); err != nil {
		t.Fatalf("BalanceChecked: %v", err)
	} else if bal > 0 {
		// Fresh memory port starts with 0 sats unless funded; guard explicitly.
		t.Fatalf("expected unfunded memory hub port to have 0 sats, got %d", bal)
	}

	hNode, err := NewNode(Config{
		Network:      "memory",
		DataDir:      t.TempDir(),
		ChainTracker: shared,
	})
	if err != nil {
		t.Fatalf("hub.NewNode: %v", err)
	}
	t.Cleanup(func() { _ = hNode.Close() })
	// Configure full 20-second batch window to prove we fast-fail instead of sleeping 20s!
	hNode.SetSponsoredNotarizerPort(hubPort, 20*time.Second)

	srv := httptest.NewServer(hNode.Handler())
	t.Cleanup(srv.Close)

	// Build a valid signed NotarizeRootRequest from an independent submitter.
	subPort, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("chain.Open submitter: %v", err)
	}
	t.Cleanup(func() { _ = subPort.Close() })
	subPub, err := subPort.SigningPubKey(ctx)
	if err != nil {
		t.Fatalf("SigningPubKey: %v", err)
	}
	subPubHex := strings.ToLower(hex.EncodeToString(subPub.Compressed()))
	rootHex := strings.Repeat("ab", 32)
	digest, err := protocol.SponsoredSpaceBatchDigest(rootHex, 3)
	if err != nil {
		t.Fatalf("SponsoredSpaceBatchDigest: %v", err)
	}
	sigBytes, err := subPort.SignDigest(ctx, digest)
	if err != nil {
		t.Fatalf("SignDigest: %v", err)
	}
	payload, _ := json.Marshal(NotarizeRootRequest{
		SpaceMerkleRoot: rootHex,
		SpaceBatchSize:  3,
		SpaceBatchSig:   hex.EncodeToString(sigBytes),
		SubmitterPub:    subPubHex,
	})

	af := authhttp.New(subPort.WalletInterface(), authhttp.WithHttpClient(srv.Client()), authhttp.WithoutLogging())

	t0 := time.Now()
	resp, err := af.Fetch(ctx, srv.URL+"/v1/notarize/root", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"content-type": "application/json"},
		Body:    payload,
	})
	if err != nil {
		t.Fatalf("POST /v1/notarize/root: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	elapsed := time.Since(t0)

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 fast-fail on unfunded sponsor wallet, got %d", resp.StatusCode)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("FAST-FAIL REGRESSION: unfunded sponsor hub waited %s (20s batch window leaked)", elapsed)
	}
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["code"] != "ERR_SPONSOR_INSUFFICIENT_FUNDS" {
		t.Fatalf("expected ERR_SPONSOR_INSUFFICIENT_FUNDS, got %+v", body)
	}

	// Cached proof MUST still be served immediately even when sponsor wallet is at 0 sats.
	hubLeaf, err := protocol.ComputeHubNotarizeLeaf(rootHex, subPubHex)
	if err != nil {
		t.Fatalf("ComputeHubNotarizeLeaf: %v", err)
	}
	hubLeafHex := core.ToHex(hubLeaf)
	hNode.activeNotarizer().proofCache.Add(hubLeafHex, NotarizeRootResponse{
		OK:      true,
		HubLeaf: hubLeafHex,
		TxID:    strings.Repeat("11", 32),
	})
	resp2, err := af.Fetch(ctx, srv.URL+"/v1/notarize/root", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"content-type": "application/json"},
		Body:    payload,
	})
	if err != nil {
		t.Fatalf("POST cached /v1/notarize/root: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 for already-cached proof even with 0 balance, got %d", resp2.StatusCode)
	}
}
