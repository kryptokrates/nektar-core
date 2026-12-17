package hub

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

func newTestProtoWallet(t *testing.T) (*sdkwallet.CompletedProtoWallet, string) {
	t.Helper()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	w, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatalf("new proto wallet: %v", err)
	}
	return w, strings.ToLower(hex.EncodeToString(priv.PubKey().Compressed()))
}

func TestHubSyncRingDurablePushPullWakeupAndRestart(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	node, err := NewNode(Config{
		Network: "memory",
		DataDir: dataDir,
	})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	ts := httptest.NewServer(node.Handler())

	devAW, devAPub := newTestProtoWallet(t)
	devBW, _ := newTestProtoWallet(t)

	afA := authhttp.New(devAW, authhttp.WithHttpClient(ts.Client()))

	groupTag := strings.Repeat("ab", 32)

	// Device B subscribes to scoped O(1) SSE wakeup strictly for sync:<groupTag>.
	sseCtx, sseCancel := context.WithCancel(ctx)
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/v1/events/topics?keys=sync:"+groupTag, nil)
	sseResp, err := ts.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	sseReader := bufio.NewReader(sseResp.Body)
	if _, err := sseReader.ReadString('\n'); err != nil {
		t.Fatalf("drain SSE connected: %v", err)
	}

	// Device A pushes encrypted delta frame #1 at 0 sats over BRC-104.
	payload1 := []byte("opaque-borg-ciphertext-frame-1")
	pushBody, _ := json.Marshal(SyncRingPushRequest{
		GroupTag:      groupTag,
		CiphertextB64: base64.StdEncoding.EncodeToString(payload1),
	})
	pushResp, err := afA.Fetch(ctx, ts.URL+"/v1/sync/push", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    pushBody,
	})
	if err != nil {
		t.Fatalf("push frame 1: %v", err)
	}
	defer func() { _ = pushResp.Body.Close() }()
	if pushResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created on push, got %d", pushResp.StatusCode)
	}
	var pRes SyncRingPushResponse
	if err := json.NewDecoder(pushResp.Body).Decode(&pRes); err != nil {
		t.Fatalf("decode push resp: %v", err)
	}
	if !pRes.OK || pRes.Seq != 1 || pRes.Duplicate {
		t.Fatalf("unexpected push resp: %+v", pRes)
	}

	// Verify Device B receives scoped SSE wakeup immediately!
	evName, evData := readNextSSEEvent(t, sseReader, 2*time.Second)
	if evName != "wakeup" {
		t.Fatalf("expected event=wakeup, got %q", evName)
	}
	var wk SSEWakeupEvent
	if err := json.Unmarshal([]byte(evData), &wk); err != nil {
		t.Fatalf("unmarshal wakeup: %v", err)
	}
	if wk.Key != "sync:"+groupTag || wk.Seq != 1 || wk.Writer != devAPub {
		t.Fatalf("unexpected wakeup payload: %+v", wk)
	}

	// Idempotent duplicate push returns 200 OK with same seq and duplicate=true.
	dupResp, err := afA.Fetch(ctx, ts.URL+"/v1/sync/push", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    pushBody,
	})
	if err != nil {
		t.Fatalf("duplicate push: %v", err)
	}
	defer func() { _ = dupResp.Body.Close() }()
	var dupRes SyncRingPushResponse
	_ = json.NewDecoder(dupResp.Body).Decode(&dupRes)
	if dupResp.StatusCode != http.StatusOK || !dupRes.Duplicate || dupRes.Seq != 1 {
		t.Fatalf("expected idempotent dup seq=1, got status=%d resp=%+v", dupResp.StatusCode, dupRes)
	}

	// Close SSE & RESTART Hub to prove durability across Hub restarts!
	sseCancel()
	_ = sseResp.Body.Close()
	ts.Close()
	if err := node.Close(); err != nil {
		t.Fatalf("close hub: %v", err)
	}

	node2, err := NewNode(Config{
		Network: "memory",
		DataDir: dataDir,
	})
	if err != nil {
		t.Fatalf("restart hub: %v", err)
	}
	defer func() { _ = node2.Close() }()
	ts2 := httptest.NewServer(node2.Handler())
	defer ts2.Close()

	// Device B pulls missed frame after Hub restart!
	afB2 := authhttp.New(devBW, authhttp.WithHttpClient(ts2.Client()))
	pullResp, err := afB2.Fetch(ctx, fmt.Sprintf("%s/v1/sync/pull?tag=%s&since=0", ts2.URL, groupTag), &authhttp.SimplifiedFetchRequestOptions{
		Method: http.MethodGet,
	})
	if err != nil {
		t.Fatalf("pull after restart: %v", err)
	}
	defer func() { _ = pullResp.Body.Close() }()
	if pullResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on pull, got %d", pullResp.StatusCode)
	}
	var pullRes SyncRingPullResponse
	if err := json.NewDecoder(pullResp.Body).Decode(&pullRes); err != nil {
		t.Fatalf("decode pull resp: %v", err)
	}
	if pullRes.HeadSeq != 1 || len(pullRes.Frames) != 1 {
		t.Fatalf("expected 1 persisted frame after restart, got %+v", pullRes)
	}
	gotBytes, _ := base64.StdEncoding.DecodeString(pullRes.Frames[0].CiphertextB64)
	if string(gotBytes) != string(payload1) {
		t.Fatalf("ciphertext mismatch: got %q want %q", string(gotBytes), string(payload1))
	}

	// Verify rolling per-group delta quota eviction.
	ring, err := openHubSyncRing(":memory:", func(k string) string {
		if k == "NEKTAR_SYNC_MAX_DELTAS_PER_GROUP" {
			return "3"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("open quota ring: %v", err)
	}
	defer func() { _ = ring.close() }()
	for i := 1; i <= 5; i++ {
		if _, err := ring.push(ctx, groupTag, devAPub, "", "", []byte(fmt.Sprintf("frame-%d", i)), time.Now()); err != nil {
			t.Fatalf("quota push %d: %v", i, err)
		}
	}
	qPull, err := ring.pull(ctx, groupTag, 0, 10, time.Now())
	if err != nil {
		t.Fatalf("quota pull: %v", err)
	}
	if len(qPull.Frames) != 3 || qPull.Frames[0].Seq != 3 || qPull.Frames[2].Seq != 5 {
		t.Fatalf("expected rolling retention of seqs 3..5, got %+v", qPull.Frames)
	}
}

func TestHubSyncRingCrossHubForwardingAndWakeup(t *testing.T) {
	ctx := context.Background()
	hubB, err := NewNode(Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("hubB: %v", err)
	}
	defer func() { _ = hubB.Close() }()
	tsB := httptest.NewServer(hubB.Handler())
	defer tsB.Close()

	hubA, err := NewNode(Config{
		Network:   "memory",
		DataDir:   t.TempDir(),
		GASPPeers: []string{tsB.URL},
	})
	if err != nil {
		t.Fatalf("hubA: %v", err)
	}
	defer func() { _ = hubA.Close() }()
	tsA := httptest.NewServer(hubA.Handler())
	defer tsA.Close()

	devAW, devAPub := newTestProtoWallet(t)
	devBW, _ := newTestProtoWallet(t)
	groupTag := strings.Repeat("cd", 32)

	// Device B listens on Hub B (e.g. GCP) while Device A pushes to Hub A (e.g. Hetzner)!
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, tsB.URL+"/v1/events/topics?keys=sync:"+groupTag, nil)
	sseResp, err := tsB.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("SSE hubB: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseReader := bufio.NewReader(sseResp.Body)
	_, _ = sseReader.ReadString('\n')

	afA := authhttp.New(devAW, authhttp.WithHttpClient(tsA.Client()))
	body, _ := json.Marshal(SyncRingPushRequest{
		GroupTag:      groupTag,
		CiphertextB64: base64.StdEncoding.EncodeToString([]byte("cross-hub-encrypted-delta")),
	})
	resp, err := afA.Fetch(ctx, tsA.URL+"/v1/sync/push", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    body,
	})
	if err != nil {
		t.Fatalf("push hubA: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 from hubA, got %d", resp.StatusCode)
	}

	evName, evData := readNextSSEEvent(t, sseReader, 3*time.Second)
	if evName != "wakeup" {
		t.Fatalf("expected cross-hub wakeup on hubB, got %q (%s)", evName, evData)
	}
	var wk SSEWakeupEvent
	_ = json.Unmarshal([]byte(evData), &wk)
	if wk.Key != "sync:"+groupTag || wk.Writer != devAPub {
		t.Fatalf("unexpected cross-hub wakeup: %+v", wk)
	}

	// Device B pulls directly from Hub B!
	afB := authhttp.New(devBW, authhttp.WithHttpClient(tsB.Client()))
	pResp, err := afB.Fetch(ctx, fmt.Sprintf("%s/v1/sync/pull?tag=%s&since=0", tsB.URL, groupTag), &authhttp.SimplifiedFetchRequestOptions{
		Method: http.MethodGet,
	})
	if err != nil {
		t.Fatalf("pull hubB: %v", err)
	}
	defer func() { _ = pResp.Body.Close() }()
	var pullRes SyncRingPullResponse
	_ = json.NewDecoder(pResp.Body).Decode(&pullRes)
	if len(pullRes.Frames) != 1 || pullRes.Frames[0].WriterPub != devAPub {
		t.Fatalf("expected replicated frame on hubB, got %+v", pullRes)
	}
}

func TestSyncRingTransferSinglePaymentTicketAndAtomicEviction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	envMap := map[string]string{
		"NEKTAR_SYNC_RING_PRICE_SATS":         "2",
		"NEKTAR_SYNC_RING_FREE_DAILY_PER_PUB": "0",
	}
	node, err := NewNode(Config{
		Network: "memory",
		DataDir: t.TempDir(),
		Getenv:  func(k string) string { return envMap[k] },
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer func() { _ = node.Close() }()

	var rejectPayments bool
	var paymentCalls int
	var lastPaidSats uint64
	node.SetSyncRingPaymentVerifier(func(_ context.Context, _ string, requiredSats uint64, payHdr string, consumePrefix func(string) (uint64, bool)) error {
		if rejectPayments {
			return fmt.Errorf("test: payment rejected after budget")
		}
		var p struct {
			DerivationPrefix string `json:"derivationPrefix"`
		}
		if err := json.Unmarshal([]byte(payHdr), &p); err != nil {
			return err
		}
		sats, ok := consumePrefix(p.DerivationPrefix)
		if !ok || sats != requiredSats {
			return fmt.Errorf("prefix mismatch: ok=%v sats=%d want=%d", ok, sats, requiredSats)
		}
		paymentCalls++
		lastPaidSats = requiredSats
		return nil
	})
	ts := httptest.NewServer(node.Handler())
	defer ts.Close()

	devW, _ := newTestProtoWallet(t)
	af := authhttp.New(devW, authhttp.WithHttpClient(ts.Client()))
	groupTag := strings.Repeat("ef", 32)
	transferID := strings.Repeat("ab", 16)

	// 1. Request a transfer lease for 18 chunks (~2.5 MiB -> ceil 3 MiB * 2 = 6 sats):
	//    authhttp automatically completes the single BRC-105 402 handshake and gets back one ticket!
	trBody, _ := json.Marshal(SyncTransferRequest{
		GroupTag:   groupTag,
		TransferID: transferID,
		ChunkCount: 18,
		TotalBytes: (2 << 20) + (500 << 10),
	})
	rOK, err := af.Fetch(ctx, ts.URL+"/v1/sync/transfer", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    trBody,
	})
	if err != nil {
		t.Fatalf("transfer lease: %v", err)
	}
	var trResp SyncTransferResponse
	_ = json.NewDecoder(rOK.Body).Decode(&trResp)
	_ = rOK.Body.Close()
	if rOK.StatusCode != http.StatusCreated || trResp.TransferTicket == "" || !trResp.Paid || trResp.SatoshisPaid != 6 {
		t.Fatalf("expected 201 paid ticket (6 sats), got status=%d resp=%+v", rOK.StatusCode, trResp)
	}

	// 2. Push all 18 chunks + 1 duplicate retry -> ZERO extra 402s and ZERO PoW stalls!
	rejectPayments = true // any unexpected per-chunk 402 immediately fails the test!
	for i := range 18 {
		ct := []byte(fmt.Sprintf("chunk-payload-%02d", i))
		pBody, _ := json.Marshal(SyncRingPushRequest{
			GroupTag:       groupTag,
			TransferID:     transferID,
			TransferTicket: trResp.TransferTicket,
			SuppressWakeup: i < 17,
			CiphertextB64:  base64.StdEncoding.EncodeToString(ct),
		})
		resp, pErr := af.Fetch(ctx, ts.URL+"/v1/sync/push", &authhttp.SimplifiedFetchRequestOptions{
			Method:  http.MethodPost,
			Headers: map[string]string{"Content-Type": "application/json"},
			Body:    pBody,
		})
		if pErr != nil {
			t.Fatalf("chunk %d push: %v", i, pErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("chunk %d expected 201, got %d", i, resp.StatusCode)
		}
		// Retry chunk 0 once mid-transfer: duplicate MUST NOT consume remaining ticket budget!
		if i == 0 {
			dupResp, dErr := af.Fetch(ctx, ts.URL+"/v1/sync/push", &authhttp.SimplifiedFetchRequestOptions{
				Method:  http.MethodPost,
				Headers: map[string]string{"Content-Type": "application/json"},
				Body:    pBody,
			})
			if dErr != nil {
				t.Fatalf("chunk 0 duplicate: %v", dErr)
			}
			_ = dupResp.Body.Close()
			if dupResp.StatusCode != http.StatusOK {
				t.Fatalf("chunk 0 dup expected 200, got %d", dupResp.StatusCode)
			}
		}
	}
	if paymentCalls != 1 || lastPaidSats != 6 {
		t.Fatalf("expected exactly 1 BRC-105 payment (6 sats) for 18-chunk transfer, got calls=%d sats=%d", paymentCalls, lastPaidSats)
	}

	// 3. Attempting a 19th chunk with the now-exhausted ticket MUST trigger 402 (rejected by rejectPayments=true -> 400)!
	extraBody, _ := json.Marshal(SyncRingPushRequest{
		GroupTag:       groupTag,
		TransferID:     transferID,
		TransferTicket: trResp.TransferTicket,
		CiphertextB64:  base64.StdEncoding.EncodeToString([]byte("chunk-19-over-budget")),
	})
	rExtra, err := af.Fetch(ctx, ts.URL+"/v1/sync/push", &authhttp.SimplifiedFetchRequestOptions{
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    extraBody,
	})
	if err != nil {
		t.Fatalf("chunk 19 push: %v", err)
	}
	_ = rExtra.Body.Close()
	if rExtra.StatusCode != http.StatusPaymentRequired && rExtra.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected exhausted ticket to require payment (402/400), got %d", rExtra.StatusCode)
	}

	// 5. Atomic whole-transfer eviction: lower maxBytesPerGrp so a newer transfer triggers quota eviction
	//    and verify ALL 18 chunks of transferID are evicted together (zero orphan chunks left!).
	node.syncRing.maxBytesPerGrp = 100
	newTID := strings.Repeat("12", 16)
	if _, err := node.syncRing.push(ctx, groupTag, "02"+strings.Repeat("aa", 32), "", newTID, make([]byte, 80), time.Now()); err != nil {
		t.Fatalf("push newer transfer: %v", err)
	}
	pullRes, err := node.syncRing.pull(ctx, groupTag, 0, 64, time.Now())
	if err != nil {
		t.Fatalf("pull after eviction: %v", err)
	}
	if len(pullRes.Frames) != 1 {
		t.Fatalf("expected atomic eviction of all 18 old transfer chunks leaving only 1 new frame, got %d", len(pullRes.Frames))
	}
}
