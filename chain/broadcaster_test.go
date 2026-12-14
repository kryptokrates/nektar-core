package chain

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/acceptance"
	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/payee"

	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

func makeDummyTx(t *testing.T) *transaction.Transaction {
	t.Helper()
	tx := transaction.NewTransaction()
	s, err := script.NewFromHex("006a046e656b74")
	if err != nil {
		t.Fatal(err)
	}
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: s})
	return tx
}

func TestBSVBroadcasterImmediateAcceptAndFailover(t *testing.T) {
	ctx := context.Background()
	tx := makeDummyTx(t)
	txid := tx.TxID().String()

	var srv1Hits, srv2Hits atomic.Int32
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv1Hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 503, "detail": "overloaded"})
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv2Hits.Add(1)
		if r.Method == http.MethodPost && r.URL.Path == "/tx" {
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["rawTx"] == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"txid":     txid,
				"txStatus": "RECEIVED",
			})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/tx/"+txid {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"txid":     txid,
				"txStatus": "SEEN_ON_NETWORK",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv2.Close()

	bcast, urls, err := ParseBroadcaster("broadcaster:"+srv1.URL+",broadcaster:"+srv2.URL, BroadcasterOptions{
		Client: srv1.Client(),
	})
	if err != nil {
		t.Fatalf("ParseBroadcaster: %v", err)
	}
	if len(urls) != 2 {
		t.Fatalf("expected 2 broadcaster URLs, got %v", urls)
	}

	// First broadcast hits srv1 (503) -> automatically fails over to srv2 (202 RECEIVED) and returns immediately!
	if err := bcast.Broadcast(ctx, tx); err != nil {
		t.Fatalf("expected failover broadcast to succeed, got %v", err)
	}
	if srv1Hits.Load() != 1 || srv2Hits.Load() != 1 {
		t.Fatalf("expected 1 hit on srv1 and 1 failover hit on srv2, got %d/%d", srv1Hits.Load(), srv2Hits.Load())
	}

	// Second broadcast round-robins directly to srv2 first (0 extra hits on srv1)!
	if err := bcast.Broadcast(ctx, tx); err != nil {
		t.Fatalf("expected round-robin broadcast to srv2 to succeed, got %v", err)
	}
	if srv1Hits.Load() != 1 || srv2Hits.Load() != 2 {
		t.Fatalf("expected round-robin direct hit on srv2 (1/2), got %d/%d", srv1Hits.Load(), srv2Hits.Load())
	}

	// Proof lookup on unmined tx returns (nil, 0, false, nil) cleanly.
	mp, h, found, err := bcast.Proof(ctx, txid)
	if err != nil || found || mp != nil || h != 0 {
		t.Fatalf("expected unmined Proof=(nil,0,false,nil), got (%v,%d,%v,%v)", mp, h, found, err)
	}
}

func TestBSVBroadcaster410GoneFailsOverToHealthyVendor(t *testing.T) {
	ctx := context.Background()
	tx := makeDummyTx(t)
	txid := tx.TxID().String()

	var goneHits, healthyHits atomic.Int32
	srvGone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		goneHits.Add(1)
		w.WriteHeader(http.StatusGone)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": 410,
			"title":  "Gone",
			"detail": "This ARC service has been shut down.",
		})
	}))
	defer srvGone.Close()

	srvHealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		healthyHits.Add(1)
		if r.Method == http.MethodPost && r.URL.Path == "/tx" {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"txid":     txid,
				"txStatus": "RECEIVED",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvHealthy.Close()

	bcast, _, err := ParseBroadcaster("arc:"+srvGone.URL+",broadcaster:"+srvHealthy.URL, BroadcasterOptions{
		Client: srvGone.Client(),
	})
	if err != nil {
		t.Fatalf("ParseBroadcaster: %v", err)
	}

	// Retired vendor returning HTTP 410 Gone must fail over immediately instead of aborting the tx.
	if err := bcast.Broadcast(ctx, tx); err != nil {
		t.Fatalf("expected 410 Gone to fail over to healthy broadcaster, got %v", err)
	}
	if goneHits.Load() != 1 || healthyHits.Load() != 1 {
		t.Fatalf("expected 1 hit on gone vendor and 1 on healthy vendor, got %d/%d", goneHits.Load(), healthyHits.Load())
	}
}

func TestBSVBroadcasterDeterministicRejectionDoesNotFailoverAndAll5xxIsUnknown(t *testing.T) {
	ctx := context.Background()
	tx := makeDummyTx(t)
	txid := tx.TxID().String()

	var rejHits, backupHits atomic.Int32
	srvReject := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rejHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"txid":      txid,
			"txStatus":  "REJECTED",
			"extraInfo": "bad-txns-inputs-missingorspent",
		})
	}))
	defer srvReject.Close()

	srvBackup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupHits.Add(1)
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"txid": txid, "txStatus": "RECEIVED"})
	}))
	defer srvBackup.Close()

	bcast, _, err := ParseBroadcaster("broadcaster:"+srvReject.URL+",broadcaster:"+srvBackup.URL, BroadcasterOptions{
		Client: srvReject.Client(),
	})
	if err != nil {
		t.Fatalf("ParseBroadcaster: %v", err)
	}
	err = bcast.Broadcast(ctx, tx)
	if err == nil {
		t.Fatal("expected deterministic REJECTED error")
	}
	if errors.Is(err, nwallet.ErrBroadcastUnknown) {
		t.Fatalf("deterministic REJECTED should not wrap ErrBroadcastUnknown: %v", err)
	}
	if rejHits.Load() != 1 || backupHits.Load() != 0 {
		t.Fatalf("expected deterministic rejection to stop without failover (1/0), got %d/%d", rejHits.Load(), backupHits.Load())
	}

	// All endpoints returning 503 MUST fail closed wrapping nwallet.ErrBroadcastUnknown!
	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 503, "detail": "down"})
	}))
	defer srv503.Close()
	b503, _, err := ParseBroadcaster("broadcaster:"+srv503.URL, BroadcasterOptions{Client: srv503.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := b503.Broadcast(ctx, tx); !errors.Is(err, nwallet.ErrBroadcastUnknown) {
		t.Fatalf("expected 503 outage to wrap ErrBroadcastUnknown, got %v", err)
	}
}

type stubNotMinedChain struct {
	nodeapi.Chain
}

func (stubNotMinedChain) Proof(_ context.Context, _ string) (*transaction.MerklePath, uint32, error) {
	return nil, 0, nodeapi.ErrNotMined
}

type blockingWitness struct {
	canceled atomic.Bool
}

func (b *blockingWitness) HeaderAt(ctx context.Context, _ uint32) (*headers.Header, error) {
	<-ctx.Done()
	b.canceled.Store(true)
	return nil, ctx.Err()
}

func (b *blockingWitness) CurrentHeight(ctx context.Context) (uint32, error) {
	<-ctx.Done()
	b.canceled.Store(true)
	return 0, ctx.Err()
}

func (b *blockingWitness) IsValidRootForHeight(ctx context.Context, _ *chainhash.Hash, _ uint32) (bool, error) {
	<-ctx.Done()
	b.canceled.Store(true)
	return false, ctx.Err()
}

func TestBroadcaster404ProofAndFallbackClearsLastErr(t *testing.T) {
	ctx := context.Background()
	tx := makeDummyTx(t)
	txid := tx.TxID().String()

	// 1. HTTP 404 on GET /tx/{txid} must return (nil, 0, false, nil) rather than poisoning callers.
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv404.Close()
	b404, _, err := ParseBroadcaster("broadcaster:"+srv404.URL, BroadcasterOptions{Client: srv404.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if mp, h, found, pErr := b404.Proof(ctx, txid); pErr != nil || found || mp != nil || h != 0 {
		t.Fatalf("expected 404 Proof=(nil,0,false,nil), got (%v,%d,%v,%v)", mp, h, found, pErr)
	}

	// 2. Even if broadcaster returns 503 outage, ProofChecked clears lastErr when fallback Chain.Proof returns ErrNotMined.
	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv503.Close()
	b503, _, err := ParseBroadcaster("broadcaster:"+srv503.URL, BroadcasterOptions{Client: srv503.Client()})
	if err != nil {
		t.Fatal(err)
	}
	p := &Port{
		network:     "testnet",
		tracker:     &stubWitness{headers: map[uint32]*headers.Header{}, tip: 10},
		broadcaster: b503,
		nodeChain:   stubNotMinedChain{},
	}
	if mp, h, found, pErr := p.ProofChecked(ctx, txid); pErr != nil || found || mp != nil || h != 0 {
		t.Fatalf("expected ProofChecked to clear broadcaster 503 error on fallback ErrNotMined, got (%v,%d,%v,%v)", mp, h, found, pErr)
	}
}

func TestWitnessedTrackerEarlyQuorumCancelsSlowStraggler(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	w1 := &stubWitness{headers: make(map[uint32]*headers.Header), tip: 8}
	w2 := &stubWitness{headers: make(map[uint32]*headers.Header), tip: 8}
	slow := &blockingWitness{}

	var prev chainhash.Hash
	for h := uint32(0); h <= 8; h++ {
		mr := chainhash.DoubleHashH([]byte{byte(h), 0x99})
		hdr := mineStubHeader(h, prev, mr, 1_700_000_000+h*600)
		w1.headers[h] = hdr
		cp := *hdr
		w2.headers[h] = &cp
		prev = hdr.Hash
	}

	wt, err := NewWitnessedTracker("regtest", []NamedWitness{
		{Name: "w1", Origin: "https://w1.example", Kind: headers.WhatsOnChain, Source: w1},
		{Name: "w2", Origin: "https://w2.example", Kind: headers.Arcade, Source: w2},
		{Name: "slow", Origin: "https://slow.example", Kind: headers.BlockHeadersService, Source: slow},
	})
	if err != nil {
		t.Fatalf("NewWitnessedTracker: %v", err)
	}
	wt.quorum = 2
	wt.minDifficulty = 0

	t0 := time.Now()
	tip, err := wt.CurrentHeight(ctx)
	if err != nil || tip != 8 {
		t.Fatalf("expected early-quorum CurrentHeight=8, got %d err=%v", tip, err)
	}
	if time.Since(t0) > time.Second {
		t.Fatalf("early-quorum CurrentHeight stalled on slow witness: %v", time.Since(t0))
	}
	hdr, err := wt.HeaderAt(ctx, 5)
	if err != nil || hdr == nil || hdr.Height != 5 {
		t.Fatalf("expected early-quorum HeaderAt(5), got %v err=%v", hdr, err)
	}
}

func TestAcceptanceExposureAndClaimsConflictDetection(t *testing.T) {
	ctx := context.Background()
	exp := acceptance.NewExposure()
	claims := &payee.Claims{}
	pol := acceptance.Policy{
		ThresholdSats: 1000,
		Window:        acceptance.DefaultWindow,
		PayerLimit:    1000,
		TotalLimit:    1000,
	}

	v1 := pol.Decide(ctx, exp, acceptance.Request{Payer: "alice", Txid: "tx-1", Sats: 100})
	if v1.Decision != acceptance.Fast {
		t.Fatalf("expected Fast for tx-1, got %v", v1)
	}
	if claims.Refusal("tx-1", []string{"op:0"}) != payee.Accepted {
		t.Fatal("expected Accepted on fresh input")
	}
	claims.Take("tx-1", []string{"op:0"})

	if claims.Refusal("tx-2", []string{"op:0"}) != payee.Conflict {
		t.Fatal("expected payee.Conflict on double-spent input outpoint")
	}
	exp.Flag("alice", "double-spent: tx-2")
	if _, flagged := exp.Flagged("alice"); !flagged {
		t.Fatal("expected payer alice to be flagged after conflict")
	}
	exp.Release("tx-1")
	if _, total := exp.Unmined("", acceptance.DefaultWindow); total != 0 {
		t.Fatalf("expected unmined exposure=0 after Release, got %d", total)
	}
}

func TestBSVBroadcasterAcceptsSeenMultipleNodesViaStatusLookup(t *testing.T) {
	ctx := context.Background()
	tx := makeDummyTx(t)
	txid := tx.TxID().String()

	var postHits, getHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/tx" {
			postHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"txid":     txid,
				"txStatus": "SEEN_MULTIPLE_NODES",
			})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/tx/"+txid {
			getHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"txid":     txid,
				"txStatus": "SEEN_MULTIPLE_NODES",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	bcast, _, err := ParseBroadcaster("broadcaster:"+srv.URL, BroadcasterOptions{Client: srv.Client()})
	if err != nil {
		t.Fatalf("ParseBroadcaster: %v", err)
	}
	if err := bcast.Broadcast(ctx, tx); err != nil {
		t.Fatalf("expected SEEN_MULTIPLE_NODES to be accepted as broadcast success, got %v", err)
	}
	if postHits.Load() != 1 || getHits.Load() != 0 {
		t.Fatalf("expected single-RTT POST with 0 GET fallbacks for SEEN_MULTIPLE_NODES, got post=%d get=%d", postHits.Load(), getHits.Load())
	}
}

func TestBSVBroadcasterEmitsEFAndPrefersFastestEndpoint(t *testing.T) {
	ctx := context.Background()
	parent := makeDummyTx(t)
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:        parent.TxID(),
		SourceTxOutIndex:  0,
		SourceTransaction: parent,
		SequenceNumber:    transaction.DefaultSequenceNumber,
	})
	s, _ := script.NewFromHex("006a046e656b74")
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: s})
	txid := tx.TxID().String()
	wantEF, err := tx.EFHex()
	if err != nil {
		t.Fatalf("tx.EFHex: %v", err)
	}

	var slowHits, fastHits atomic.Int32
	var gotEF atomic.Bool
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowHits.Add(1)
		time.Sleep(60 * time.Millisecond)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["rawTx"] == wantEF {
			gotEF.Store(true)
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"txid": txid, "txStatus": "SEEN_MULTIPLE_NODES"})
	}))
	defer slowSrv.Close()

	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fastHits.Add(1)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["rawTx"] == wantEF {
			gotEF.Store(true)
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"txid": txid, "txStatus": "ACCEPTED_BY_NETWORK"})
	}))
	defer fastSrv.Close()

	bcast, _, err := ParseBroadcaster("broadcaster:"+slowSrv.URL+",broadcaster:"+fastSrv.URL, BroadcasterOptions{Client: slowSrv.Client()})
	if err != nil {
		t.Fatalf("ParseBroadcaster: %v", err)
	}
	// First two broadcasts measure both endpoints; subsequent broadcasts must prefer fastSrv.
	for range 6 {
		if err := bcast.Broadcast(ctx, tx); err != nil {
			t.Fatalf("Broadcast: %v", err)
		}
	}
	if !gotEF.Load() {
		t.Fatal("expected broadcaster to emit BRC-30 Extended Format (EF) hex")
	}
	if fastHits.Load() < 4 || slowHits.Load() > 2 {
		t.Fatalf("expected EWMA routing to prefer fast endpoint, got fast=%d slow=%d", fastHits.Load(), slowHits.Load())
	}
}

func TestBSVBroadcasterProofWithMempoolSkipsSecondEndpointAndDistinguishes404(t *testing.T) {
	ctx := context.Background()
	mempoolTxID := "1111111111111111111111111111111111111111111111111111111111111111"
	unknownTxID := "2222222222222222222222222222222222222222222222222222222222222222"

	var srv1Hits, srv2Hits atomic.Int32
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv1Hits.Add(1)
		if r.URL.Path == "/tx/"+mempoolTxID {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"txid": mempoolTxID, "txStatus": "SEEN_MULTIPLE_NODES"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv2Hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv2.Close()

	bcastIface, _, err := ParseBroadcaster("broadcaster:"+srv1.URL+",broadcaster:"+srv2.URL, BroadcasterOptions{Client: srv1.Client()})
	if err != nil {
		t.Fatalf("ParseBroadcaster: %v", err)
	}
	bcast, ok := bcastIface.(*BSVBroadcaster)
	if !ok {
		t.Fatalf("expected *BSVBroadcaster, got %T", bcastIface)
	}

	// Mempool tx: srv1 returns SEEN_MULTIPLE_NODES -> proofStateKnownUnmined immediately, srv2 NOT hit!
	mp, h, st, err := bcast.ProofWithMempool(ctx, mempoolTxID)
	if err != nil || mp != nil || h != 0 || st != proofStateKnownUnmined {
		t.Fatalf("expected mempool ProofWithMempool=(nil,0,knownUnmined,nil), got (%v,%d,%d,%v)", mp, h, st, err)
	}
	if srv1Hits.Load() != 1 || srv2Hits.Load() != 0 {
		t.Fatalf("expected short-circuit on authoritative mempool status (1/0), got %d/%d", srv1Hits.Load(), srv2Hits.Load())
	}

	// Unknown tx (HTTP 404 on all endpoints): proofStateUnknown so caller may fall back to WoC.
	mp, h, st, err = bcast.ProofWithMempool(ctx, unknownTxID)
	if err != nil || mp != nil || h != 0 || st != proofStateUnknown {
		t.Fatalf("expected 404 ProofWithMempool=(nil,0,unknown,nil), got (%v,%d,%d,%v)", mp, h, st, err)
	}
	if srv2Hits.Load() != 1 {
		t.Fatalf("expected 404 to query secondary endpoint too, got srv2Hits=%d", srv2Hits.Load())
	}
}
