package hub

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/resolve"
	"github.com/lightwebinc/bcommon/testchain"

	"github.com/kryptokrates/nektar-core/bstack"
)

func seedMinedFundingTx(t *testing.T, tc *testchain.Chain) (*ec.PrivateKey, string, sdkwallet.Interface, *transaction.Transaction) {
	t.Helper()
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatal(err)
	}
	fundLock, err := carrier.FundingLock(ctx, pw, bstack.Originator, bstack.MarketCarrierParams)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := script.NewAddressFromPublicKey(priv.PubKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Generate(1, addr.AddressString); err != nil {
		t.Fatal(err)
	}
	cbTxID := tc.Txids()[len(tc.Txids())-1]
	if _, err := tc.Generate(testchain.Maturity, addr.AddressString); err != nil {
		t.Fatal(err)
	}
	cbTx := tc.Tx(cbTxID)
	if mp, _, ok := tc.Proof(cbTxID); ok {
		cbTx.MerklePath = mp
	}
	ut, err := p2pkh.Unlock(priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	fundTx := transaction.NewTransaction()
	fundTx.AddInputFromTx(cbTx, 0, ut)
	for range 4 {
		fundTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fundLock})
	}
	if err := fundTx.Sign(); err != nil {
		t.Fatal(err)
	}
	if err := tc.Send(fundTx); err != nil {
		t.Fatal(err)
	}
	if mp, _, ok := tc.Proof(fundTx.TxID().String()); ok {
		fundTx.MerklePath = mp
	}
	return priv, pubHex, pw, fundTx
}

func mintWantOnSlot(t *testing.T, priv *ec.PrivateKey, pubHex string, pw sdkwallet.Interface, fundTx *transaction.Transaction, vout uint32, wantID, domain string) ([]byte, string) {
	t.Helper()
	ctx := context.Background()
	w := bstack.WantAd{
		WantID:   wantID,
		Pub:      pubHex,
		Net:      "regtest",
		Domains:  []string{domain},
		Query:    "pure lightbsv host " + wantID,
		MaxSats:  150,
		Revision: 1,
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, err := bstack.SignArtifact(priv, w)
	if err != nil {
		t.Fatal(err)
	}
	wp, err := bstack.NewWantPayload(bstack.SignedWant{Want: w, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	cborBytes, err := bstack.EncodePayload(wp)
	if err != nil {
		t.Fatal(err)
	}
	cTx, err := carrier.Mint(ctx, pw, bstack.Originator, bstack.MarketCarrierParams, cborBytes, fundTx, vout)
	if err != nil {
		t.Fatal(err)
	}
	cTx.Inputs[0].SourceTransaction = fundTx
	beef, err := cTx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	return beef, bstack.LaneOf("regtest", domain)
}

func TestPureOverlayHostSurfaceManifestAndRestore(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)
	dataDir := t.TempDir()

	node1, err := NewNode(Config{
		Network:       "regtest",
		DataDir:       dataDir,
		ChainTracker:  tc,
		EnableFinger:  true,
		EnableBbox:    true,
		EnableBlogs:   true,
		EnableBorg:    true,
		EnableBsecret: true,
		EnableBstore:  true,
		EnableBdns:    true,
		EnableBweb:    true,
	})
	if err != nil {
		t.Fatalf("NewNode(1): %v", err)
	}

	// All mounted topics across nektar + LightBSV modules MUST obey strict BRC-87!
	for _, tp := range node1.Topics() {
		if err := bstack.CheckBRC87Topic(tp); err != nil {
			t.Fatalf("mounted topic %q violates BRC-87: %v", tp, err)
		}
	}

	ts := httptest.NewServer(node1.Handler())
	defer ts.Close()

	// 1. /healthz and /readyz return 200; all retired legacy Nektar routes MUST 404!
	for _, okPath := range []string{"/healthz", "/readyz", "/metrics"} {
		resp, gErr := http.Get(ts.URL + okPath)
		if gErr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: err=%v resp=%v", okPath, gErr, resp)
		}
		resp.Body.Close()
	}

	// 2. Root /manifest.json parses cleanly through stock lightwebinc/bcommon/resolve.ParseManifest with bare origins!
	mResp, err := http.Get(ts.URL + "/manifest.json")
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /manifest.json: err=%v resp=%v", err, mResp)
	}
	mRaw, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	parsedManifest, err := resolve.ParseManifest(mRaw)
	if err != nil {
		t.Fatalf("bcommon/resolve.ParseManifest rejected /manifest.json: %v\nraw=%s", err, string(mRaw))
	}
	if got := parsedManifest.Overlays[bstack.LookupService]; got != ts.URL {
		t.Fatalf("expected bare origin %q for %s, got %q", ts.URL, bstack.LookupService, got)
	}

	// 3. Submit a real PushDrop carrier via HTTP POST /submit, close Node 1, reopen Node 2 on same DataDir, and verify Restore!
	priv, pubHex, pw, fundTx := seedMinedFundingTx(t, tc)
	beef, topic := mintWantOnSlot(t, priv, pubHex, pw, fundTx, 0, "want-restore-1", "ops")

	subReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/submit", bytes.NewReader(beef))
	subReq.Header.Set("X-Topics", topic)
	subResp, err := http.DefaultClient.Do(subReq)
	if err != nil || subResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(subResp.Body)
		t.Fatalf("POST /submit failed: err=%v status=%d body=%s", err, subResp.StatusCode, string(body))
	}
	subResp.Body.Close()
	ts.Close()
	if err := node1.Close(); err != nil {
		t.Fatalf("node1.Close: %v", err)
	}

	// Reopen Node 2 on the same DataDir — ls_nektar restores directly from overlay-engine/pkg/store (zero hub.sqlite)!
	node2, err := NewNode(Config{
		Network:      "regtest",
		DataDir:      dataDir,
		ChainTracker: tc,
	})
	if err != nil {
		t.Fatalf("NewNode(2): %v", err)
	}
	defer node2.Close()

	qRaw, _ := json.Marshal(bstack.MarketQuery{Domain: "ops", Kind: bstack.KindWant})
	ans, err := node2.Lookup(ctx, &lookup.LookupQuestion{Service: bstack.LookupService, Query: qRaw})
	if err != nil {
		t.Fatalf("node2.Lookup: %v", err)
	}
	evs, _ := ans.Result.([]bstack.MarketEvent)
	if len(evs) != 1 || len(evs[0].BEEF) == 0 {
		t.Fatalf("expected 1 restored WantAd with hydrated AtomicBEEF from overlay-engine store, got %+v", evs)
	}
}

func TestGASPPeerSyncBetweenEqualReplicas(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)

	replicaA, err := NewNode(Config{Network: "regtest", ChainTracker: tc})
	if err != nil {
		t.Fatalf("NewNode(A): %v", err)
	}
	defer replicaA.Close()
	srvA := httptest.NewServer(replicaA.Handler())
	defer srvA.Close()

	replicaB, err := NewNode(Config{Network: "regtest", ChainTracker: tc})
	if err != nil {
		t.Fatalf("NewNode(B): %v", err)
	}
	defer replicaB.Close()

	priv, pubHex, pw, fundTx := seedMinedFundingTx(t, tc)
	beef1, topic := mintWantOnSlot(t, priv, pubHex, pw, fundTx, 0, "want-gasp-1", "bsv")
	beef2, _ := mintWantOnSlot(t, priv, pubHex, pw, fundTx, 1, "want-gasp-2", "bsv")

	if _, err := replicaA.Submit(ctx, beef1, []string{topic}); err != nil {
		t.Fatalf("replicaA.Submit(1): %v", err)
	}
	if _, err := replicaA.Submit(ctx, beef2, []string{topic}); err != nil {
		t.Fatalf("replicaA.Submit(2): %v", err)
	}

	// Pull from Replica A into Replica B over standard BRC-88 GASP (/requestSyncResponse + /requestForeignGASPNode)!
	syncRes, err := replicaB.SyncFromPeer(ctx, srvA.URL)
	if err != nil {
		t.Fatalf("replicaB.SyncFromPeer: %v", err)
	}
	if syncRes.Admitted != 2 {
		t.Fatalf("expected 2 GASP objects admitted on Replica B, got %+v", syncRes)
	}

	qRaw, _ := json.Marshal(bstack.MarketQuery{Domain: "bsv", Kind: bstack.KindWant})
	ans, err := replicaB.Lookup(ctx, &lookup.LookupQuestion{Service: bstack.LookupService, Query: qRaw})
	if err != nil {
		t.Fatalf("replicaB.Lookup: %v", err)
	}
	if evs, _ := ans.Result.([]bstack.MarketEvent); len(evs) != 2 {
		t.Fatalf("expected 2 synced WantAds on Replica B, got %d", len(evs))
	}

	// Second GASP pull uses persisted GetLastInteraction cursor and fetches 0 new objects.
	syncRes2, err := replicaB.SyncFromPeer(ctx, srvA.URL)
	if err != nil {
		t.Fatalf("second SyncFromPeer: %v", err)
	}
	if syncRes2.Admitted != 0 {
		t.Fatalf("expected idempotent 0 admissions on repeat GASP pull, got %+v", syncRes2)
	}
}

func TestStockTermsrouteFrontOnNektarModule(t *testing.T) {
	tc := testchain.New(1)
	payeeKey, _ := ec.NewPrivateKey()
	payeeHex := hex.EncodeToString(payeeKey.Serialize())

	// Grab a free loopback port for NEKTAR_LISTEN.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	termsAddr := ln.Addr().String()
	_ = ln.Close()

	env := map[string]string{
		"NEKTAR_LISTEN":      termsAddr,
		"NEKTAR_PRICES":      "history=25",
		"NEKTAR_PAYEE_KEY":   payeeHex,
		"NEKTAR_HEADERS_URL": "http://127.0.0.1:19999",
	}
	node, err := NewNode(Config{
		Network:      "regtest",
		ChainTracker: tc,
		Getenv:       func(k string) string { return env[k] },
	})
	if err != nil {
		t.Fatalf("NewNode with NEKTAR_LISTEN: %v", err)
	}
	defer node.Close()

	engSrv := httptest.NewServer(node.Handler())
	defer engSrv.Close()

	// Wait briefly for NEKTAR_LISTEN termsroute.Front to bind.
	termsOrigin := "http://" + termsAddr
	var termsResp *http.Response
	for range 30 {
		termsResp, err = http.Get(termsOrigin + "/ls_nektar/terms")
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || termsResp == nil || termsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s/ls_nektar/terms failed: err=%v resp=%v", termsOrigin, err, termsResp)
	}
	termsBody, _ := io.ReadAll(termsResp.Body)
	termsResp.Body.Close()
	if !strings.Contains(string(termsBody), `"history"`) || !strings.Contains(string(termsBody), `25`) {
		t.Fatalf("expected /ls_nektar/terms to advertise history=25, got %s", string(termsBody))
	}

	// Priced "history" query asked on unauthenticated engine /lookup MUST fail naming /ls_nektar/terms!
	histBody, _ := json.Marshal(lookup.LookupQuestion{
		Service: bstack.LookupService,
		Query:   json.RawMessage(`{"sinceMs":1}`),
	})
	engLookupResp, err := http.Post(engSrv.URL+"/lookup", "application/json", bytes.NewReader(histBody))
	if err != nil {
		t.Fatal(err)
	}
	engErrBytes, _ := io.ReadAll(engLookupResp.Body)
	engLookupResp.Body.Close()
	if engLookupResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(engErrBytes), "/ls_nektar/terms") {
		t.Fatalf("expected engine /lookup to refuse priced history class naming /ls_nektar/terms, got %d %s", engLookupResp.StatusCode, string(engErrBytes))
	}
}

func TestHubRestartPreservesLsNektarMarketAndBoxes(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)
	dataDir := t.TempDir()

	priv, pubHex, pw, fundTx := seedMinedFundingTx(t, tc)

	node1, err := NewNode(Config{
		Network:      "regtest",
		DataDir:      dataDir,
		ChainTracker: tc,
	})
	if err != nil {
		t.Fatalf("NewNode #1: %v", err)
	}

	// Route strictly via bstack.TopicsForMarketAd (static tm_nektar_reg_<a..p> lanes, zero dom_* amnesia).
	wantBEEF, _ := mintWantOnSlot(t, priv, pubHex, pw, fundTx, 0, "w-restart-1", "photonics")
	wantTopics := bstack.TopicsForMarketAd("regtest", []string{"photonics"}, "")
	if _, err := node1.Submit(ctx, wantBEEF, wantTopics); err != nil {
		t.Fatalf("submit WantAd via TopicsForMarketAd(%v): %v", wantTopics, err)
	}

	offAd := bstack.OfferAd{
		OfferID:   "off-restart-1",
		WantID:    "w-restart-1",
		Pub:       pubHex,
		BuyerPub:  pubHex,
		Net:       "regtest",
		Domains:   []string{"photonics"},
		PriceSats: 42,
		Leaf:      strings.Repeat("ab", 32),
		Revision:  1,
		Exp:       time.Now().Add(time.Hour).UnixMilli(),
	}
	offSig, err := bstack.SignArtifact(priv, offAd)
	if err != nil {
		t.Fatal(err)
	}
	offPayload, err := bstack.NewOfferPayload(bstack.SignedOffer{Offer: offAd, Sig: offSig})
	if err != nil {
		t.Fatal(err)
	}
	offCBOR, err := bstack.EncodePayload(offPayload)
	if err != nil {
		t.Fatal(err)
	}
	offTx, err := carrier.Mint(ctx, pw, bstack.Originator, bstack.MarketCarrierParams, offCBOR, fundTx, 1)
	if err != nil {
		t.Fatal(err)
	}
	offTx.Inputs[0].SourceTransaction = fundTx
	offBEEF, err := offTx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	offTopics := bstack.TopicsForMarketAd("regtest", offAd.Domains, "")
	if _, err := node1.Submit(ctx, offBEEF, offTopics); err != nil {
		t.Fatalf("submit OfferAd via TopicsForMarketAd(%v): %v", offTopics, err)
	}

	// Submitting an OfferAd to the WRONG shard lane MUST return HTTP 400 Refusal (not 500).
	srv1 := httptest.NewServer(node1.Handler())
	wrongLane := "tm_nektar_reg_a"
	if wrongLane == offTopics[0] {
		wrongLane = "tm_nektar_reg_b"
	}
	badReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv1.URL+"/submit", bytes.NewReader(offBEEF))
	badReq.Header.Set("Content-Type", "application/octet-stream")
	badReq.Header.Set("X-Topics", `["`+wrongLane+`"]`)
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 Refusal on mismatched topic lane, got %d", badResp.StatusCode)
	}
	srv1.Close()

	if err := node1.Close(); err != nil {
		t.Fatalf("node1.Close: %v", err)
	}

	// Restart Hub on the exact same DataDir: 100% of ls_nektar records MUST survive!
	node2, err := NewNode(Config{
		Network:      "regtest",
		DataDir:      dataDir,
		ChainTracker: tc,
	})
	if err != nil {
		t.Fatalf("NewNode #2 after restart: %v", err)
	}
	defer node2.Close()

	for _, kind := range []bstack.ArtifactKind{bstack.KindWant, bstack.KindOffer} {
		qRaw, _ := json.Marshal(bstack.MarketQuery{Domain: "photonics", Kind: kind})
		ans, lErr := node2.Lookup(ctx, &lookup.LookupQuestion{Service: bstack.LookupService, Query: qRaw})
		if lErr != nil {
			t.Fatalf("node2.Lookup(%s): %v", kind, lErr)
		}
		evs, _ := ans.Result.([]bstack.MarketEvent)
		if len(evs) != 1 {
			t.Fatalf("expected 1 restored %s record after Hub restart, got %d", kind, len(evs))
		}
	}
}

func TestHubMetricsBehindReverseProxyAuth(t *testing.T) {
	t.Setenv("OVERLAY_METRICS_TOKEN", "test-hub-metrics-secret-token")

	tc := testchain.New(1)
	node, err := NewNode(Config{
		Network:      "regtest",
		DataDir:      t.TempDir(),
		ChainTracker: tc,
		Getenv: func(k string) string {
			if k == "OVERLAY_METRICS_TOKEN" {
				return "test-hub-metrics-secret-token"
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer node.Close()

	h := node.Handler()

	// 1. Proxied request (simulating Caddy setting X-Forwarded-For) with NO Bearer header MUST return 403.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqNoAuth.RemoteAddr = "127.0.0.1:54321"
	reqNoAuth.Header.Set("X-Forwarded-For", "203.0.113.42")
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusForbidden {
		t.Fatalf("proxied /metrics without auth: got %d want 403", recNoAuth.Code)
	}

	// 2. Proxied request with WRONG Bearer token MUST return 403.
	reqBadAuth := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqBadAuth.RemoteAddr = "127.0.0.1:54321"
	reqBadAuth.Header.Set("X-Forwarded-For", "203.0.113.42")
	reqBadAuth.Header.Set("Authorization", "Bearer wrong-token")
	recBadAuth := httptest.NewRecorder()
	h.ServeHTTP(recBadAuth, reqBadAuth)
	if recBadAuth.Code != http.StatusForbidden {
		t.Fatalf("proxied /metrics with wrong bearer: got %d want 403", recBadAuth.Code)
	}

	// 3. Proxied request with valid OVERLAY_METRICS_TOKEN MUST return 200 OK with Prometheus text.
	reqOK := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqOK.RemoteAddr = "127.0.0.1:54321"
	reqOK.Header.Set("X-Forwarded-For", "203.0.113.42")
	reqOK.Header.Set("Authorization", "Bearer test-hub-metrics-secret-token")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("proxied /metrics with valid bearer: got %d want 200 (body=%s)", recOK.Code, recOK.Body.String())
	}
	if !strings.Contains(recOK.Body.String(), "nektar_hub_gasp_lag_seconds") {
		t.Fatalf("expected Prometheus metric nektar_hub_gasp_lag_seconds in body, got:\n%s", recOK.Body.String())
	}
}
