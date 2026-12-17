package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/bstack"
)

func newTestSyncBRC104Client(t *testing.T, httpCli *http.Client) (*authhttp.AuthFetch, string) {
	t.Helper()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	w, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatal(err)
	}
	return authhttp.New(w, authhttp.WithHttpClient(httpCli)), strings.ToLower(priv.PubKey().ToDERHex())
}

func TestHubSyncRendezvousSSEAndBuiltInSTUN(t *testing.T) {
	node, err := NewNode(Config{
		Network:        "regtest",
		STUNListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer func() { _ = node.Close() }()

	if node.stunSrv == nil || node.stunSrv.Addr() == "" {
		t.Fatal("expected built-in STUN server to be running")
	}

	ts := httptest.NewServer(node.Handler())
	defer ts.Close()

	// Verify manifest advertises syncP2P + stunAddr!
	mResp, err := ts.Client().Get(ts.URL + "/manifest.json")
	if err != nil {
		t.Fatalf("GET /manifest.json: %v", err)
	}
	var mDoc map[string]any
	_ = json.NewDecoder(mResp.Body).Decode(&mDoc)
	_ = mResp.Body.Close()
	metanet, _ := mDoc["metanet"].(map[string]any)
	syncP2P, _ := metanet["syncP2P"].(map[string]any)
	if syncP2P == nil || syncP2P["stunAddr"] == "" {
		t.Fatalf("expected syncP2P.stunAddr in manifest, got %+v", mDoc)
	}

	tag := bstack.DeriveSyncGroupTag("test-rdv-group")
	afA, pubA := newTestSyncBRC104Client(t, ts.Client())
	afB, pubB := newTestSyncBRC104Client(t, ts.Client())

	// Subscribe Device B to scoped SSE before Device A posts an encrypted ICE knock!
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/v1/events/topics?keys=sync:"+tag, nil)
	sseResp, err := ts.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("open SSE: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()

	wakeCh := make(chan SSEWakeupEvent, 4)
	go func() {
		rd := bufio.NewReader(sseResp.Body)
		var ev, data string
		for {
			line, rErr := rd.ReadString('\n')
			if rErr != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if ev == "wakeup" && data != "" {
					var wk SSEWakeupEvent
					if json.Unmarshal([]byte(data), &wk) == nil {
						wakeCh <- wk
					}
				}
				ev, data = "", ""
				continue
			}
			if v, ok := strings.CutPrefix(line, "event:"); ok {
				ev = strings.TrimSpace(v)
			} else if v, ok := strings.CutPrefix(line, "data:"); ok {
				data = strings.TrimSpace(v)
			}
		}
	}()
	time.Sleep(80 * time.Millisecond)

	// Device A posts a tiny encrypted signaling knock.
	body, _ := json.Marshal(SyncRendezvousPostRequest{
		GroupTag:  tag,
		TargetPub: pubB,
		SealedB64: base64.StdEncoding.EncodeToString([]byte("NKSY-encrypted-ice-card")),
	})
	resp, err := afA.Fetch(context.Background(), ts.URL+"/v1/sync/rendezvous", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    body,
	})
	if err != nil {
		t.Fatalf("POST /v1/sync/rendezvous: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}

	// Device B receives instant O(1) SSE wakeup tagged "rdv:<pubA>"!
	select {
	case wk := <-wakeCh:
		if wk.Hash != "rdv:"+pubA || wk.Seq != 0 {
			t.Fatalf("unexpected SSE rendezvous wakeup: %+v", wk)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE rendezvous wakeup")
	}

	// Device B fetches the signaling card via GET /v1/sync/rendezvous.
	gResp, err := afB.Fetch(context.Background(), ts.URL+"/v1/sync/rendezvous?tag="+tag, &authhttp.SimplifiedFetchRequestOptions{
		Method: http.MethodGet,
	})
	if err != nil {
		t.Fatalf("GET /v1/sync/rendezvous: %v", err)
	}
	var listRes SyncRendezvousListResponse
	_ = json.NewDecoder(gResp.Body).Decode(&listRes)
	_ = gResp.Body.Close()
	if !listRes.OK || len(listRes.Cards) != 1 || listRes.Cards[0].WriterPub != pubA {
		t.Fatalf("unexpected rendezvous cards: %+v", listRes)
	}

	// Oversized card (>4 KiB) must be rejected!
	bigBody, _ := json.Marshal(SyncRendezvousPostRequest{
		GroupTag:  tag,
		SealedB64: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("A"), 5000)),
	})
	bigResp, err := afA.Fetch(context.Background(), ts.URL+"/v1/sync/rendezvous", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    bigBody,
	})
	if err != nil {
		t.Fatalf("POST oversized rendezvous: %v", err)
	}
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for >4 KiB signaling card, got %d", bigResp.StatusCode)
	}
}

func TestHubSyncRingBRC105MeteringAfterFreeDailyQuota(t *testing.T) {
	envMap := map[string]string{
		"NEKTAR_SYNC_RING_FREE_DAILY_PER_PUB": "2",
		"NEKTAR_SYNC_RING_PRICE_SATS":         "5",
	}
	node, err := NewNode(Config{
		Network: "regtest",
		Getenv:  func(k string) string { return envMap[k] },
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer func() { _ = node.Close() }()

	// Install deterministic BRC-105 payment verifier stub that validates prefix consumption
	// and accepts real authhttp BRC-29 payment headers!
	node.SetSyncRingPaymentVerifier(func(_ context.Context, _ string, reqSats uint64, payHdr string, consumePrefix func(string) (uint64, bool)) error {
		var p struct {
			DerivationPrefix string `json:"derivationPrefix"`
			DerivationSuffix string `json:"derivationSuffix"`
			Valid            bool   `json:"valid"`
		}
		if err := json.Unmarshal([]byte(payHdr), &p); err != nil {
			return errors.New("malformed payment json")
		}
		if !p.Valid && p.DerivationSuffix == "" {
			return errors.New("missing derivationSuffix")
		}
		issued, ok := consumePrefix(p.DerivationPrefix)
		if !ok || issued < reqSats {
			return errors.New("prefix missing or expired")
		}
		return nil
	})

	ts := httptest.NewServer(node.Handler())
	defer ts.Close()

	af, pub := newTestSyncBRC104Client(t, ts.Client())
	tag := bstack.DeriveSyncGroupTag("metered-mailbox-group")

	pushFrame := func(payload string) (*http.Response, map[string]any, error) {
		body, _ := json.Marshal(SyncRingPushRequest{
			GroupTag:      tag,
			WriterPub:     pub,
			CiphertextB64: base64.StdEncoding.EncodeToString([]byte(payload)),
		})
		resp, fErr := af.Fetch(context.Background(), ts.URL+"/v1/sync/push", &authhttp.SimplifiedFetchRequestOptions{
			Method:  http.MethodPost,
			Headers: map[string]string{"Content-Type": "application/json"},
			Body:    body,
		})
		if fErr != nil {
			return nil, nil, fErr
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out, nil
	}

	// Frames 1 & 2 succeed free within daily onboarding quota.
	if r1, _, e1 := pushFrame("frame-1-free"); e1 != nil || r1.StatusCode != http.StatusCreated {
		t.Fatalf("frame 1 expected 201, got err=%v resp=%v", e1, r1)
	}
	if r2, _, e2 := pushFrame("frame-2-free"); e2 != nil || r2.StatusCode != http.StatusCreated {
		t.Fatalf("frame 2 expected 201, got err=%v resp=%v", e2, r2)
	}

	// Frame 3 exceeds free daily quota (2): Hub responds with official BRC-105 HTTP 402,
	// and go-sdk authhttp.AuthFetch AUTOMATICALLY generates the BRC-29 payment, attaches X-BSV-Payment,
	// and retries POST /v1/sync/push -> 201 Created!
	r3, _, e3 := pushFrame("frame-3-auto-brc105-paid")
	if e3 != nil || r3.StatusCode != http.StatusCreated {
		t.Fatalf("frame 3 automatic BRC-105 retry expected 201, got err=%v resp=%v", e3, r3)
	}
	st := node.syncRing.stats(context.Background())
	if st.Refused402 != 1 || st.PaidPushes != 1 || st.SatsEarned != 5 {
		t.Fatalf("expected Refused402=1, PaidPushes=1, SatsEarned=5 after automatic BRC-105 flow, got %+v", st)
	}

	// Frame 4 with forged/invalid X-BSV-Payment header must be rejected with 400 Bad Request!
	forgedBody, _ := json.Marshal(SyncRingPushRequest{
		GroupTag:      tag,
		WriterPub:     pub,
		CiphertextB64: base64.StdEncoding.EncodeToString([]byte("frame-4-forged")),
	})
	respBad, err := af.Fetch(context.Background(), ts.URL+"/v1/sync/push", &authhttp.SimplifiedFetchRequestOptions{
		Method: http.MethodPost,
		Headers: map[string]string{
			"Content-Type":  "application/json",
			"X-BSV-Payment": `{"derivationPrefix":"forged","derivationSuffix":"bad","valid":false}`,
		},
		Body: forgedBody,
	})
	if err != nil {
		t.Fatalf("forged frame 4 fetch: %v", err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("forged payment expected 400, got %d", respBad.StatusCode)
	}
}

func TestHubTURNCredentialsBRC105Metering(t *testing.T) {
	envMap := map[string]string{
		"NEKTAR_HUB_TURN_FREE_DAILY_PER_PUB": "1",
		"NEKTAR_HUB_TURN_PRICE_SATS":         "10",
	}
	node, err := NewNode(Config{
		Network:           "regtest",
		STUNListenAddr:    "127.0.0.1:0",
		TURNAllowLoopback: true,
		Getenv:            func(k string) string { return envMap[k] },
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer func() { _ = node.Close() }()

	if node.turnSrv == nil || node.turnSrv.Port() <= 0 {
		t.Fatal("expected unified STUN/TURN server to be active")
	}

	node.SetTURNPaymentVerifier(func(_ context.Context, _ string, reqSats uint64, payHdr string, consumePrefix func(string) (uint64, bool)) error {
		var p struct {
			DerivationPrefix string `json:"derivationPrefix"`
			DerivationSuffix string `json:"derivationSuffix"`
			Valid            bool   `json:"valid"`
		}
		if err := json.Unmarshal([]byte(payHdr), &p); err != nil {
			return errors.New("malformed payment json")
		}
		if !p.Valid && p.DerivationSuffix == "" {
			return errors.New("missing derivationSuffix")
		}
		issued, ok := consumePrefix(p.DerivationPrefix)
		if !ok || issued < reqSats {
			return errors.New("prefix missing or expired")
		}
		return nil
	})

	ts := httptest.NewServer(node.Handler())
	defer ts.Close()

	// Verify /manifest.json advertises TURN credentials endpoint + pricing.
	mResp, err := ts.Client().Get(ts.URL + "/manifest.json")
	if err != nil {
		t.Fatalf("GET /manifest.json: %v", err)
	}
	var mDoc map[string]any
	_ = json.NewDecoder(mResp.Body).Decode(&mDoc)
	_ = mResp.Body.Close()
	metanet, _ := mDoc["metanet"].(map[string]any)
	syncP2P, _ := metanet["syncP2P"].(map[string]any)
	if syncP2P == nil || syncP2P["turnCredentialsUrl"] == "" || syncP2P["stunAddr"] == "" {
		t.Fatalf("expected syncP2P TURN metadata in manifest, got %+v", syncP2P)
	}

	af, _ := newTestSyncBRC104Client(t, ts.Client())

	// Lease #1: free daily allowance (200 OK, Paid: false).
	r1, err := af.Fetch(context.Background(), ts.URL+"/v1/sync/turn-credentials", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    []byte("{}"),
	})
	if err != nil {
		t.Fatalf("lease 1: %v", err)
	}
	var c1 SyncTURNCredentialsResponse
	_ = json.NewDecoder(r1.Body).Decode(&c1)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK || !c1.OK || c1.Paid || len(c1.URLs) == 0 || c1.Username == "" || c1.Credential == "" {
		t.Fatalf("unexpected free TURN lease 1: status=%d body=%+v", r1.StatusCode, c1)
	}

	// Lease #2: exceeds free daily quota (1) -> Hub issues BRC-105 402 -> go-sdk authhttp auto-pays -> 200 OK, Paid: true!
	r2, err := af.Fetch(context.Background(), ts.URL+"/v1/sync/turn-credentials", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    []byte("{}"),
	})
	if err != nil {
		t.Fatalf("lease 2: %v", err)
	}
	var c2 SyncTURNCredentialsResponse
	_ = json.NewDecoder(r2.Body).Decode(&c2)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusOK || !c2.OK || !c2.Paid {
		t.Fatalf("expected paid BRC-105 TURN lease 2, got status=%d body=%+v", r2.StatusCode, c2)
	}
	st := node.turnStats()
	if st.PaidLeases != 1 || st.Refused402 != 1 || st.SatsEarned != 10 || st.CredsIssued != 2 {
		t.Fatalf("unexpected TURN stats after paid lease: %+v", st)
	}

	// Lease #3: forged X-BSV-Payment header must be rejected with 400 Bad Request (no recursive 402).
	r3, err := af.Fetch(context.Background(), ts.URL+"/v1/sync/turn-credentials", &authhttp.SimplifiedFetchRequestOptions{
		Method: http.MethodPost,
		Headers: map[string]string{
			"Content-Type":  "application/json",
			"X-BSV-Payment": `{"derivationPrefix":"forged","derivationSuffix":"bad","valid":false}`,
		},
		Body: []byte("{}"),
	})
	if err != nil {
		t.Fatalf("lease 3 forged: %v", err)
	}
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusBadRequest {
		t.Fatalf("forged TURN payment expected 400, got %d", r3.StatusCode)
	}
}
