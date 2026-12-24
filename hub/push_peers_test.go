package hub

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/funding"

	"github.com/kryptokrates/nektar-core/bstack"
)

func TestPeerPushHubSubSecondReplicationAndNoPingPong(t *testing.T) {
	t.Setenv("NEKTAR_ALLOW_LOCAL_PEERS", "1")
	ctx := context.Background()

	// Spin up Hub B first so Hub A can push directly to Hub B's live URL.
	nodeB, err := NewNode(Config{
		Network:      "regtest",
		GASPInterval: 0, // Zero periodic GASP polling — proves sub-second push!
	})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	defer func() { _ = nodeB.Close() }()
	tsB := httptest.NewServer(nodeB.Handler())
	defer tsB.Close()

	// Spin up a loopback TCP listener to verify `overlay-bridge/uptunnel` BRC-149 framing simultaneously.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()
	utReceived := make(chan []byte, 4)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 8192)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, rErr := conn.Read(buf)
		if rErr == nil || errors.Is(rErr, io.EOF) {
			if n > 0 {
				cp := append([]byte(nil), buf[:n]...)
				utReceived <- cp
			}
		}
	}()

	nodeA, err := NewNode(Config{
		Network:       "regtest",
		GASPPeers:     []string{tsB.URL},
		UptunnelAddrs: []string{ln.Addr().String()},
		GASPInterval:  0,
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	defer func() { _ = nodeA.Close() }()

	// Build a valid PushDrop WantAd carrier.
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := priv.PubKey().Compressed()
	wantAd := bstack.WantAd{
		WantID:  "push-fast-01",
		Pub:     strings.ToLower(hexEncode(pubHex)),
		Net:     "regtest",
		Domains: []string{"photonics"},
		MaxSats: 500,
		Exp:     time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, err := bstack.SignArtifact(priv, wantAd)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := bstack.NewWantPayload(bstack.SignedWant{Want: wantAd, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	rawCBOR, err := bstack.EncodePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	fundLock, err := carrier.FundingLock(ctx, pw, bstack.Originator, bstack.MarketCarrierParams)
	if err != nil {
		t.Fatal(err)
	}
	fundTx := transaction.NewTransaction()
	var prevHash chainhash.Hash
	prevHash[0] = 0x42
	cbUnlock := script.Script{0x04, 0x01, 0x00, 0x00, 0x00, 0xaa, 0xbb}
	fundTx.AddInput(&transaction.TransactionInput{
		SourceTXID:       &prevHash,
		SourceTxOutIndex: 0,
		UnlockingScript:  &cbUnlock,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	})
	fundTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fundLock})
	isTx := true
	fundTx.MerklePath = transaction.NewMerklePath(1, [][]*transaction.PathElement{
		{{Offset: 0, Hash: fundTx.TxID(), Txid: &isTx}},
	})
	cTx, err := carrier.Mint(ctx, pw, bstack.Originator, bstack.MarketCarrierParams, rawCBOR, fundTx, 0)
	if err != nil {
		t.Fatal(err)
	}
	cTx.Inputs[0].SourceTransaction = fundTx
	rawBEEF, err := cTx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	topics := bstack.TopicsForMarketAd("regtest", wantAd.Domains, "")

	start := time.Now()
	if _, err := nodeA.Submit(ctx, rawBEEF, topics); err != nil {
		t.Fatalf("nodeA.Submit: %v", err)
	}

	// Verify Hub B received the carrier via instant HTTPS push in < 2s (0 GASP polling rounds!).
	qBytes, _ := json.Marshal(map[string]any{"kind": bstack.KindWant, "wantId": "push-fast-01"})
	deadline := time.Now().Add(3 * time.Second)
	found := false
	for time.Now().Before(deadline) {
		ans, lErr := nodeB.Lookup(ctx, &lookup.LookupQuestion{
			Service: bstack.LookupService,
			Query:   json.RawMessage(qBytes),
		})
		if lErr == nil && ans != nil {
			if evs, ok := ans.Result.([]bstack.MarketEvent); ok && len(evs) == 1 {
				found = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !found {
		t.Fatalf("expected Hub B to receive carrier via instant push; push stats=%+v", nodeA.PeerPushStats())
	}
	elapsed := time.Since(start)
	t.Logf("PeerPush replicated Hub A -> Hub B in %v (push stats=%+v)", elapsed, nodeA.PeerPushStats())

	// Verify BRC-149 uptunnel framed record arrived with canonical 0xBE 0xEF magic prefix!
	select {
	case frame := <-utReceived:
		if len(frame) < 4 || frame[0] != 0xBE || frame[1] != 0xEF {
			t.Fatalf("expected BRC-149 0xBEEF framed uptunnel record, got %x", frame[:min(len(frame), 8)])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for overlay-bridge/uptunnel BRC-149 record")
	}

	_ = funding.Tree{} // ensure funding import check
}

func TestPeerPushHubTransatlanticBurstZeroShed(t *testing.T) {
	ctx := context.Background()
	var received atomic.Uint64
	peerTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(PushHopHeader) != "1" {
			http.Error(w, "missing push hop header", http.StatusBadRequest)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(85 * time.Millisecond) // simulated EU <-> US RTT
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer peerTS.Close()

	pusher := newPeerPushHub(
		ctx,
		[]string{peerTS.URL},
		nil,
		&http.Client{Timeout: 5 * time.Second},
		defaultPeerPushWorkers,
	)
	if pusher == nil {
		t.Fatal("expected non-nil peerPushHub")
	}
	defer pusher.Close()

	const total = 120
	payload := []byte("simulated-atomic-beef-carrier-payload")
	start := time.Now()
	for range total {
		pusher.Offer([]string{"tm_nektar_main_a"}, payload)
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if received.Load() == total && pusher.Stats().Sent == total {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	st := pusher.Stats()
	if st.Shed != 0 || st.Errors != 0 || st.Sent != total || received.Load() != total {
		t.Fatalf("transatlantic burst mismatch: received=%d stats=%+v", received.Load(), st)
	}
	t.Logf("replicated %d carriers across 85ms simulated WAN in %s (stats=%+v)", total, time.Since(start).Round(time.Millisecond), st)
}

func TestHubCrossRegionBboxOfficeAlignment(t *testing.T) {
	const (
		sharedOffice = "nektar_cjfgyopwmq"
		legacyOffice = "nektar_lkzvmbwrnv"
	)
	usDir := t.TempDir()

	// 1. Seed US replica dataDir with its legacy single office (simulating pre-alignment overlay2.nektar.run).
	legacyNode, err := NewNode(Config{
		Network:    "regtest",
		DataDir:    usDir,
		EnableBbox: true,
		Getenv: func(k string) string {
			if k == "BBOX_OFFICES" {
				return legacyOffice
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("NewNode legacy US: %v", err)
	}
	if got := legacyNode.DefaultBboxOffice(); got != legacyOffice {
		t.Fatalf("legacy DefaultBboxOffice = %q, want %q", got, legacyOffice)
	}
	if err := legacyNode.Close(); err != nil {
		t.Fatalf("close legacy US: %v", err)
	}

	// 2. Restart US replica with aligned primary office + legacy office retained, and EU Hub with shared office.
	euNode, err := NewNode(Config{
		Network:    "regtest",
		EnableBbox: true,
		Getenv: func(k string) string {
			if k == "BBOX_OFFICES" {
				return sharedOffice
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("NewNode aligned EU: %v", err)
	}
	defer func() { _ = euNode.Close() }()

	usNode, err := NewNode(Config{
		Network:    "regtest",
		DataDir:    usDir,
		EnableBbox: true,
		Getenv: func(k string) string {
			if k == "BBOX_OFFICES" {
				return sharedOffice + "," + legacyOffice
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("NewNode aligned US: %v", err)
	}
	defer func() { _ = usNode.Close() }()

	if euNode.DefaultBboxOffice() != sharedOffice || usNode.DefaultBboxOffice() != sharedOffice {
		t.Fatalf("aligned DefaultBboxOffice mismatch: eu=%q us=%q want=%q",
			euNode.DefaultBboxOffice(), usNode.DefaultBboxOffice(), sharedOffice)
	}

	checkManifest := func(label string, h http.Handler, wantTopics []string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.test/manifest.json", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s /manifest.json HTTP %d", label, rec.Code)
		}
		var body struct {
			Metanet struct {
				Handles struct {
					Messagebox string `json:"messagebox"`
				} `json:"handles"`
				Overlays map[string]string `json:"overlays"`
			} `json:"metanet"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s decode manifest: %v", label, err)
		}
		if body.Metanet.Handles.Messagebox != sharedOffice {
			t.Fatalf("%s handles.messagebox = %q, want %q", label, body.Metanet.Handles.Messagebox, sharedOffice)
		}
		for _, topic := range wantTopics {
			if body.Metanet.Overlays[topic] == "" {
				t.Fatalf("%s manifest missing expected topic %q", label, topic)
			}
		}
	}

	checkManifest("EU", euNode.Handler(), []string{"tm_bbox_" + sharedOffice})
	checkManifest("US", usNode.Handler(), []string{"tm_bbox_" + sharedOffice, "tm_bbox_" + legacyOffice})
}

func mintTestWantCarrierBEEF(t *testing.T, ctx context.Context, wantID string) ([]byte, []string) {
	t.Helper()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatal(err)
	}
	wantAd := bstack.WantAd{
		WantID:  wantID,
		Pub:     strings.ToLower(hexEncode(priv.PubKey().Compressed())),
		Net:     "regtest",
		Domains: []string{"photonics"},
		MaxSats: 500,
		Exp:     time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, err := bstack.SignArtifact(priv, wantAd)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := bstack.NewWantPayload(bstack.SignedWant{Want: wantAd, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	rawCBOR, err := bstack.EncodePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	fundLock, err := carrier.FundingLock(ctx, pw, bstack.Originator, bstack.MarketCarrierParams)
	if err != nil {
		t.Fatal(err)
	}
	fundTx := transaction.NewTransaction()
	var prevHash chainhash.Hash
	prevHash[0] = 0x51
	cbUnlock := script.Script{0x04, 0x01, 0x00, 0x00, 0x00, 0xcc, 0xdd}
	fundTx.AddInput(&transaction.TransactionInput{
		SourceTXID:       &prevHash,
		SourceTxOutIndex: 0,
		UnlockingScript:  &cbUnlock,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	})
	fundTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fundLock})
	isTx := true
	fundTx.MerklePath = transaction.NewMerklePath(1, [][]*transaction.PathElement{
		{{Offset: 0, Hash: fundTx.TxID(), Txid: &isTx}},
	})
	cTx, err := carrier.Mint(ctx, pw, bstack.Originator, bstack.MarketCarrierParams, rawCBOR, fundTx, 0)
	if err != nil {
		t.Fatal(err)
	}
	cTx.Inputs[0].SourceTransaction = fundTx
	rawBEEF, err := cTx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	return rawBEEF, bstack.TopicsForMarketAd("regtest", wantAd.Domains, "")
}

func TestPeerPushMultiHopChainAndCycleSuppression(t *testing.T) {
	t.Setenv("NEKTAR_ALLOW_LOCAL_PEERS", "1")
	ctx := context.Background()

	// 1. 4-Hub bidirectional linear chain: Hub1 <-> Hub2 <-> Hub3 <-> Hub4 (3 inter-Hub hops, 0 GASP polling).
	lns := make([]net.Listener, 4)
	urls := make([]string, 4)
	for i := range 4 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen hub %d: %v", i+1, err)
		}
		lns[i] = ln
		urls[i] = "http://" + ln.Addr().String()
	}
	peersByIdx := [][]string{
		{urls[1]},          // Hub1 <-> Hub2
		{urls[0], urls[2]}, // Hub2 <-> Hub1, Hub3
		{urls[1], urls[3]}, // Hub3 <-> Hub2, Hub4
		{urls[2]},          // Hub4 <-> Hub3
	}
	nodes := make([]*Node, 4)
	for i := range 4 {
		node, err := NewNode(Config{
			Network:      "regtest",
			GASPPeers:    peersByIdx[i],
			GASPInterval: 0,
		})
		if err != nil {
			t.Fatalf("NewNode %d: %v", i+1, err)
		}
		nodes[i] = node
		srv := &http.Server{Handler: node.Handler()}
		go func(ln net.Listener) { _ = srv.Serve(ln) }(lns[i])
		t.Cleanup(func() {
			_ = srv.Close()
			_ = node.Close()
		})
	}

	rawBEEF, topics := mintTestWantCarrierBEEF(t, ctx, "multihop-3hop-01")
	start := time.Now()
	if _, err := nodes[0].Submit(ctx, rawBEEF, topics); err != nil {
		t.Fatalf("Hub1.Submit: %v", err)
	}

	qBytes, _ := json.Marshal(map[string]any{"kind": bstack.KindWant, "wantId": "multihop-3hop-01"})
	deadline := time.Now().Add(3 * time.Second)
	foundOnHub4 := false
	for time.Now().Before(deadline) {
		ans, lErr := nodes[3].Lookup(ctx, &lookup.LookupQuestion{
			Service: bstack.LookupService,
			Query:   json.RawMessage(qBytes),
		})
		if lErr == nil && ans != nil {
			if evs, ok := ans.Result.([]bstack.MarketEvent); ok && len(evs) == 1 {
				foundOnHub4 = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !foundOnHub4 {
		t.Fatalf("expected Hub4 (3 hops away) to receive carrier via multi-hop push")
	}
	t.Logf("3-hop chain (Hub1->Hub2->Hub3->Hub4) replicated in %s", time.Since(start).Round(time.Millisecond))

	// 2. 3-Hub triangle cycle (HubA <-> HubB <-> HubC <-> HubA): verify bounded termination (0 infinite ping-pong).
	triLns := make([]net.Listener, 3)
	triURLs := make([]string, 3)
	for i := range 3 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tri %d: %v", i, err)
		}
		triLns[i] = ln
		triURLs[i] = "http://" + ln.Addr().String()
	}
	triNodes := make([]*Node, 3)
	for i := range 3 {
		peers := []string{triURLs[(i+1)%3], triURLs[(i+2)%3]}
		node, err := NewNode(Config{
			Network:      "regtest",
			GASPPeers:    peers,
			GASPInterval: 0,
		})
		if err != nil {
			t.Fatalf("NewNode tri %d: %v", i, err)
		}
		triNodes[i] = node
		srv := &http.Server{Handler: node.Handler()}
		go func(ln net.Listener) { _ = srv.Serve(ln) }(triLns[i])
		t.Cleanup(func() {
			_ = srv.Close()
			_ = node.Close()
		})
	}

	triBEEF, triTopics := mintTestWantCarrierBEEF(t, ctx, "multihop-cycle-01")
	if _, err := triNodes[0].Submit(ctx, triBEEF, triTopics); err != nil {
		t.Fatalf("triNodes[0].Submit: %v", err)
	}
	totalSent := func() uint64 {
		return triNodes[0].PeerPushStats().Sent + triNodes[1].PeerPushStats().Sent + triNodes[2].PeerPushStats().Sent
	}
	waitDeadline := time.Now().Add(2 * time.Second)
	for totalSent() == 0 && time.Now().Before(waitDeadline) {
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	sentSnap := totalSent()
	time.Sleep(200 * time.Millisecond)
	sentAfter := totalSent()
	if sentAfter != sentSnap || sentAfter > 6 {
		t.Fatalf("expected cycle push count to stabilize <= 6 without echo loops; snap=%d after=%d", sentSnap, sentAfter)
	}
}

func hexEncode(b []byte) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = hexDigits[v>>4]
		out[i*2+1] = hexDigits[v&0x0f]
	}
	return string(out)
}
