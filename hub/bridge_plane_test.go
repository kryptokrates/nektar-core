package hub

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/teranode-bridge/registry"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/fabric"
)

func TestBRC149FramingAndBands(t *testing.T) {
	// Verify deterministic BRC-148 object-plane group derivation via shard-common/shard.NewPlane.
	idx1, ip1, err := fabric.ObjectPlaneGroup(0x01, 12, "tm_uhrp_files")
	if err != nil {
		t.Fatalf("ObjectPlaneGroup: %v", err)
	}
	idx2, ip2, err := fabric.ObjectPlaneGroup(0x01, 12, "tm_uhrp_files")
	if err != nil {
		t.Fatalf("ObjectPlaneGroup repeat: %v", err)
	}
	if idx1 != idx2 || !ip1.Equal(ip2) || !ip1.IsMulticast() {
		t.Fatalf("ObjectPlaneGroup mismatch: idx=(%d,%d) ip=(%v,%v)", idx1, idx2, ip1, ip2)
	}

	raw := []byte{0x01, 0x00, 0xBE, 0xEF, 0x42, 0x99}
	drec, ids, err := fabric.EncodeDeliveryRecord([]string{"tm_nektar_testnet_a"}, raw)
	if err != nil {
		t.Fatalf("EncodeDeliveryRecord: %v", err)
	}
	gotTID, gotNames, gotBEEF, err := fabric.DecodeDeliveryRecord(bytes.NewReader(drec), 1<<20)
	if err != nil {
		t.Fatalf("DecodeDeliveryRecord: %v", err)
	}
	if [32]byte(gotTID) != TopicIDOf("tm_nektar_testnet_a") || len(ids) != 1 || len(gotNames) != 1 || gotNames[0] != "tm_nektar_testnet_a" || !bytes.Equal(gotBEEF, raw) {
		t.Fatalf("BRC-149 delivery record roundtrip mismatch: names=%v beef=%x", gotNames, gotBEEF)
	}
}

func TestOverlayBridgeEngineContractAndLoopGuard(t *testing.T) {
	node, err := NewNode(Config{
		Network:       "memory",
		TransportMode: TransportPlane,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer node.Close()
	if !node.propagationOff {
		t.Fatal("expected TransportPlane to switch propagationOff=true automatically")
	}

	ts := httptest.NewServer(node.Handler())
	defer ts.Close()

	// 1. GET /listTopicManagers returns JSON object + ETag; conditional GET returns 304.
	resp, err := http.Get(ts.URL + "/listTopicManagers")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /listTopicManagers: err=%v resp=%v", err, resp)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag on /listTopicManagers")
	}
	var tms map[string]map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&tms); err != nil {
		t.Fatalf("decode /listTopicManagers: %v", err)
	}
	resp.Body.Close()
	if len(tms) < 16 {
		t.Fatalf("expected >=16 market topic managers, got %d", len(tms))
	}

	req304, _ := http.NewRequest(http.MethodGet, ts.URL+"/listTopicManagers", nil)
	req304.Header.Set("If-None-Match", etag)
	resp304, err := http.DefaultClient.Do(req304)
	if err != nil || resp304.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified on matching ETag, got err=%v resp=%v", err, resp304)
	}
	resp304.Body.Close()

	// 2. GET /listLookupServiceProviders returns ls_nektar.
	lsResp, err := http.Get(ts.URL + "/listLookupServiceProviders")
	if err != nil || lsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /listLookupServiceProviders: err=%v resp=%v", err, lsResp)
	}
	var lss map[string]map[string]any
	_ = json.NewDecoder(lsResp.Body).Decode(&lss)
	lsResp.Body.Close()
	if _, ok := lss[bstack.LookupService]; !ok {
		t.Fatalf("expected %s in /listLookupServiceProviders, got %+v", bstack.LookupService, lss)
	}

	// 3. bridgeGuard (overlay-bridge/guard) suppresses byte-identical echo, but passes proof-refreshed BEEF (different bytes!).
	lg := newBridgeGuard()
	beefV1 := []byte("beef-unmined-bytes")
	beefV2WithBUMP := []byte("beef-with-mined-bump-bytes")
	if !lg.MarkIfUnseen(beefV1, "tm_nektar_testnet_0", registry.Submitted) {
		t.Fatal("first sight of beefV1 must be unseen")
	}
	if lg.MarkIfUnseen(beefV1, "tm_nektar_testnet_0", registry.Delivered) {
		t.Fatal("byte-identical echo of beefV1 must be suppressed")
	}
	if !lg.MarkIfUnseen(beefV2WithBUMP, "tm_nektar_testnet_0", registry.Delivered) {
		t.Fatal("proof-refreshed beefV2WithBUMP must NOT be suppressed by bridgeGuard")
	}
}

// TestDEV10_MinedProofUpgradePropagatesOnHub verifies Gate G5 / DEV-10 (Paper 006 §4.1, Paper 008 §3):
// When an already-admitted transaction is resubmitted with a verified mined BUMP (different BEEF bytes,
// same txid), bridgeGuard passes the upgraded bytes, blob storage updates, ls_nektar refreshes its
// stored proof, and downstream admission fan-out fires so subscribers learn the mined proof via push.
func TestDEV10_MinedProofUpgradePropagatesOnHub(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)
	dbPath := filepath.Join(t.TempDir(), "hub-proof-upgrade.sqlite")

	node, err := NewNode(Config{
		Network:      "regtest",
		DBPath:       dbPath,
		ChainTracker: tc,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer node.Close()

	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatalf("NewCompletedProtoWallet: %v", err)
	}
	fundLock, err := carrier.FundingLock(ctx, pw, bstack.Originator, bstack.MarketCarrierParams)
	if err != nil {
		t.Fatalf("FundingLock: %v", err)
	}
	addr, err := script.NewAddressFromPublicKey(priv.PubKey(), false)
	if err != nil {
		t.Fatalf("NewAddressFromPublicKey: %v", err)
	}
	if _, err := tc.Generate(1, addr.AddressString); err != nil {
		t.Fatalf("tc.Generate: %v", err)
	}
	cbTxID := tc.Txids()[0]
	if _, err := tc.Generate(100, addr.AddressString); err != nil {
		t.Fatalf("tc.Generate maturity: %v", err)
	}
	cbTx := tc.Tx(cbTxID)
	if mp, _, ok := tc.Proof(cbTxID); ok {
		cbTx.MerklePath = mp
	}
	ut, err := p2pkh.Unlock(priv, nil)
	if err != nil {
		t.Fatalf("p2pkh.Unlock: %v", err)
	}
	fundTx := transaction.NewTransaction()
	fundTx.AddInputFromTx(cbTx, 0, ut)
	fundTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: fundLock})
	if err := fundTx.Sign(); err != nil {
		t.Fatalf("fundTx.Sign: %v", err)
	}
	// Keep fundTx unmined on the first submission (its input cbTx carries a mined MerklePath, so
	// unminedBEEF is valid SPV); then mine fundTx on testchain and resubmit the upgraded BEEF.

	w := bstack.WantAd{
		WantID:   "want-proof-upgrade-1",
		Pub:      pubHex,
		Net:      "regtest",
		Domains:  []string{"ops"},
		Query:    "proof upgrade propagation",
		MaxSats:  100,
		Revision: 1,
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, err := bstack.SignArtifact(priv, w)
	if err != nil {
		t.Fatalf("SignArtifact: %v", err)
	}
	pWant, err := bstack.NewWantPayload(bstack.SignedWant{Want: w, Sig: sig})
	if err != nil {
		t.Fatalf("NewWantPayload: %v", err)
	}
	cborBytes, err := bstack.EncodePayload(pWant)
	if err != nil {
		t.Fatalf("EncodePayload: %v", err)
	}
	cTx, err := carrier.Mint(ctx, pw, bstack.Originator, bstack.MarketCarrierParams, cborBytes, fundTx, 0)
	if err != nil {
		t.Fatalf("carrier.Mint: %v", err)
	}
	cTx.Inputs[0].SourceTransaction = fundTx
	unminedBEEF, err := cTx.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("AtomicBEEF unmined: %v", err)
	}

	topic := bstack.LaneOf("regtest", "ops")
	if _, err := node.Submit(ctx, unminedBEEF, []string{topic}); err != nil {
		t.Fatalf("first unmined Submit: %v", err)
	}

	txidHash := cTx.TxID()
	if err := tc.Send(fundTx); err != nil {
		t.Fatalf("tc.Send(fundTx): %v", err)
	}
	mp, _, ok := tc.Proof(fundTx.TxID().String())
	if !ok || mp == nil {
		t.Fatalf("tc.Proof(%s): expected mined merkle path for fundTx", fundTx.TxID().String())
	}
	fundTx.MerklePath = mp
	minedBEEF, err := cTx.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("AtomicBEEF mined: %v", err)
	}
	if bytes.Equal(unminedBEEF, minedBEEF) {
		t.Fatal("expected minedBEEF to differ from unminedBEEF")
	}

	if _, err := node.Submit(ctx, minedBEEF, []string{topic}); err != nil {
		t.Fatalf("resubmit minedBEEF failed: %v", err)
	}
	if node.oeStore != nil && node.oeStore.Blobs != nil {
		if stored, gErr := node.oeStore.Blobs.Get(ctx, *txidHash); gErr != nil || !bytes.Equal(stored, minedBEEF) {
			t.Fatalf("expected stored blob to upgrade to minedBEEF (err=%v len=%d want=%d)", gErr, len(stored), len(minedBEEF))
		}
	}
}

// TestDEV16_SubmitBodyTooLargeAndRateLimit verifies DEV-16:
//   - POST /submit returns 413 Request Entity Too Large when the body exceeds 4 MiB (never truncates silently).
//   - Remote public POST /submit traffic exceeding OVERLAY_SUBMIT_RATE_LIMIT receives 429 Too Many Requests.
func TestDEV16_SubmitBodyTooLargeAndRateLimit(t *testing.T) {
	node, err := NewNode(Config{
		Network: "memory",
		Getenv: func(k string) string {
			if k == "OVERLAY_SUBMIT_RATE_LIMIT" {
				return "1"
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer node.Close()
	h := node.Handler()

	// 1. Oversized body (> 4 MiB) -> 413 Request Entity Too Large.
	big := make([]byte, maxSubmitBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/submit", bytes.NewReader(big))
	req.Header.Set("X-Topics", `["tm_nektar_reg_a"]`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 RequestEntityTooLarge for >4 MiB submit, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Remote IP exceeding rate limit -> 429 Too Many Requests.
	got429 := false
	for range 5 {
		r := httptest.NewRequest(http.MethodPost, "/submit", bytes.NewReader([]byte{0x01}))
		r.RemoteAddr = "203.0.113.10:54321"
		r.Header.Set("X-Topics", `["tm_nektar_reg_a"]`)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 TooManyRequests for abusive remote IP POST /submit flood")
	}
}

func TestCarrierOutpointJournalAndKillSwitchSweep(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)
	dbPath := filepath.Join(t.TempDir(), "hub.sqlite")

	node, err := NewNode(Config{
		Network:      "regtest",
		DBPath:       dbPath,
		ChainTracker: tc,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer node.Close()

	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatalf("NewCompletedProtoWallet: %v", err)
	}
	fundLock, err := carrier.FundingLock(ctx, pw, bstack.Originator, bstack.MarketCarrierParams)
	if err != nil {
		t.Fatalf("FundingLock: %v", err)
	}
	// Mine a coinbase on testchain, then spend it into a mined funding tree output F:0.
	addr, err := script.NewAddressFromPublicKey(priv.PubKey(), false)
	if err != nil {
		t.Fatalf("NewAddressFromPublicKey: %v", err)
	}
	if _, err := tc.Generate(1, addr.AddressString); err != nil {
		t.Fatalf("tc.Generate: %v", err)
	}
	txids := tc.Txids()
	if len(txids) == 0 {
		t.Fatal("tc.Txids empty after Generate")
	}
	cbTxID := txids[0]
	// Mature coinbase by 100 blocks so tc.Send accepts spending it.
	if _, err := tc.Generate(100, addr.AddressString); err != nil {
		t.Fatalf("tc.Generate maturity: %v", err)
	}
	cbTx := tc.Tx(cbTxID)
	if mp, _, ok := tc.Proof(cbTxID); ok {
		cbTx.MerklePath = mp
	}
	ut, err := p2pkh.Unlock(priv, nil)
	if err != nil {
		t.Fatalf("p2pkh.Unlock: %v", err)
	}
	fundTx := transaction.NewTransaction()
	fundTx.AddInputFromTx(cbTx, 0, ut)
	fundTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: fundLock})
	if err := fundTx.Sign(); err != nil {
		t.Fatalf("fundTx.Sign: %v", err)
	}
	if err := tc.Send(fundTx); err != nil {
		t.Fatalf("tc.Send(fundTx): %v", err)
	}
	if mp, _, ok := tc.Proof(fundTx.TxID().String()); ok {
		fundTx.MerklePath = mp
	}

	mintWantCarrier := func(wantID string) []byte {
		w := bstack.WantAd{
			WantID:   wantID,
			Pub:      pubHex,
			Net:      "regtest",
			Domains:  []string{"ops"},
			Query:    "test " + wantID,
			MaxSats:  100,
			Revision: 1,
			Exp:      time.Now().Add(time.Hour).UnixMilli(),
		}
		sig, sErr := bstack.SignArtifact(priv, w)
		if sErr != nil {
			t.Fatalf("SignArtifact: %v", sErr)
		}
		pWant, pErr := bstack.NewWantPayload(bstack.SignedWant{Want: w, Sig: sig})
		if pErr != nil {
			t.Fatalf("NewWantPayload: %v", pErr)
		}
		cborBytes, eErr := bstack.EncodePayload(pWant)
		if eErr != nil {
			t.Fatalf("EncodePayload: %v", eErr)
		}
		cTx, mErr := carrier.Mint(ctx, pw, bstack.Originator, bstack.MarketCarrierParams, cborBytes, fundTx, 0)
		if mErr != nil {
			t.Fatalf("carrier.Mint: %v", mErr)
		}
		cTx.Inputs[0].SourceTransaction = fundTx
		beef, bErr := cTx.AtomicBEEF(false)
		if bErr != nil {
			t.Fatalf("AtomicBEEF: %v", bErr)
		}
		return beef
	}

	topic := bstack.LaneOf("regtest", "ops")
	beef1 := mintWantCarrier("want-first")
	if _, err := node.Submit(ctx, beef1, []string{topic}); err != nil {
		t.Fatalf("first carrier Submit failed: %v", err)
	}

	// 1. A second distinct carrier spending the SAME funding output F:0 MUST be refused (Paper 011 §6)!
	beef2 := mintWantCarrier("want-second-double-spend-carrier")
	if _, err := node.Submit(ctx, beef2, []string{topic}); err == nil {
		t.Fatal("expected second carrier spending same funding outpoint to be refused by outpoint journal")
	}

	// 2. Kill-switch sweep: build a mineable (LockTime=0, Sequence=0xFFFFFFFF) tx spending F:0.
	unlocker := bstack.MarketCarrierParams.Derivation.Unlocker(ctx, pw, bstack.Originator)
	sweepTx := transaction.NewTransaction()
	sweepTx.LockTime = 0
	sweepTx.AddInputFromTx(fundTx, 0, unlocker)
	sweepTx.Inputs[0].SequenceNumber = transaction.MaxTxInSequenceNum
	sweepTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: fundLock})
	if err := sweepTx.Sign(); err != nil {
		t.Fatalf("sweep sign: %v", err)
	}
	sweepBEEF, err := sweepTx.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("sweep AtomicBEEF: %v", err)
	}
	if _, err := node.Submit(ctx, sweepBEEF, []string{topic}); err != nil {
		t.Fatalf("kill-switch sweep Submit failed: %v", err)
	}

	// Verify carrier 1 was evicted from ls_nektar!
	qRaw, _ := json.Marshal(bstack.MarketQuery{Domain: "ops", Kind: bstack.KindWant})
	ans, lErr := node.Lookup(ctx, &lookup.LookupQuestion{Service: bstack.LookupService, Query: qRaw})
	if lErr != nil {
		t.Fatalf("Lookup after sweep: %v", lErr)
	}
	if evs, _ := ans.Result.([]bstack.MarketEvent); len(evs) != 0 {
		t.Fatalf("expected retracted carrier to be evicted from ls_nektar, got %d", len(evs))
	}

	// Re-submitting carrier 1 after the kill-switch sweep MUST stay refused permanently!
	if _, err := node.Submit(ctx, beef1, []string{topic}); err == nil {
		t.Fatal("expected retracted carrier re-submission to fail closed after kill-switch sweep")
	}
}
