package module

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/termsroute"

	"github.com/kryptokrates/nektar-core/bstack"
)

type noopMetrics struct{}

func (noopMetrics) Preset(string, map[string]string)           {}
func (noopMetrics) Inc(string, map[string]string, float64)     {}
func (noopMetrics) Observe(string, map[string]string, float64) {}
func (noopMetrics) Gauge(string, func() float64)               {}

type testHost struct{}

func (testHost) Metrics() bmodule.Metrics                                          { return noopMetrics{} }
func (testHost) Log(string, map[string]any)                                        {}
func (testHost) OutputBytes(context.Context, transaction.Outpoint) ([]byte, error) { return nil, nil }

type mockTracker struct{}

func (mockTracker) IsValidRootForHeight(context.Context, *chainhash.Hash, uint32) (bool, error) {
	return true, nil
}
func (mockTracker) CurrentHeight(context.Context) (uint32, error) { return 850000, nil }

func TestNektarModuleMountCarrierAdmitAndPricedClassGate(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()
	payeeKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	payeeHex := hex.EncodeToString(payeeKey.Serialize())
	hall := bstack.NewMarketHall("research")

	env := map[string]string{
		"NEKTAR_NETWORK":     "testnet",
		"NEKTAR_LANES":       "a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p",
		"NEKTAR_HALLS":       hall,
		"NEKTAR_STATE_DIR":   stateDir,
		"NEKTAR_LISTEN":      "127.0.0.1:19420",
		"NEKTAR_PRICES":      "history=25,export=50",
		"NEKTAR_PAYEE_KEY":   payeeHex,
		"NEKTAR_HEADERS_URL": "http://127.0.0.1:19999",
	}
	cfg, err := ParseConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	mounted, err := Mount(testHost{}, cfg, nil, nil, mockTracker{}, nil)
	if err != nil {
		t.Fatalf("Mount: %v", err)
	}
	defer mounted.Close()

	// Every mounted topic MUST obey strict BRC-87 ([a-z_] only, <= 50 chars).
	for tp := range mounted.Module.Topics {
		if err := bstack.CheckBRC87Topic(tp); err != nil {
			t.Fatalf("mounted topic %q violates BRC-87: %v", tp, err)
		}
	}
	if mounted.Front == nil {
		t.Fatal("expected termsroute.Front configured")
	}

	// Mint a real PushDrop carrier ([1, "nektar"], key "record", tag "nk\x02") carrying an nkw\x01 WantAd.
	buyerPriv, _ := ec.NewPrivateKey()
	buyerPub := hex.EncodeToString(buyerPriv.PubKey().Compressed())
	want := bstack.WantAd{
		WantID:   "w-mod-1",
		Pub:      buyerPub,
		Net:      "testnet",
		Domains:  []string{"finance"},
		Query:    "BRC-104 termsroute integration",
		MaxSats:  250,
		Revision: 1,
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, err := bstack.SignArtifact(buyerPriv, want)
	if err != nil {
		t.Fatal(err)
	}
	wp, err := bstack.NewWantPayload(bstack.SignedWant{Want: want, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	carrierTx, rawBEEF, err := buildTestMarketCarrierTx(ctx, buyerPriv, wp)
	if err != nil {
		t.Fatalf("buildTestMarketCarrierTx: %v", err)
	}
	beef, _, err := bstack.ParseCarrierBEEF(rawBEEF)
	if err != nil {
		t.Fatalf("ParseCarrierBEEF: %v", err)
	}

	lane := bstack.LaneOf("testnet", "finance")
	tm := mounted.Module.Topics[lane]
	if tm == nil {
		t.Fatalf("missing topic manager for %s", lane)
	}
	txid := carrierTx.TxID()
	inst, err := tm.IdentifyAdmissibleOutputs(ctx, beef, txid, nil)
	if err != nil || len(inst.OutputsToAdmit) != 1 {
		t.Fatalf("IdentifyAdmissibleOutputs: inst=%+v err=%v", inst, err)
	}
	vout := inst.OutputsToAdmit[0]
	if err := mounted.LS.OutputAdmittedByTopic(ctx, &bmodule.OutputAdmittedByTopic{
		Mode:          bmodule.AdmitLockingScript,
		Outpoint:      transaction.Outpoint{Txid: *txid, Index: vout},
		Topic:         lane,
		LockingScript: carrierTx.Outputs[vout].LockingScript,
		AtomicBEEF:    rawBEEF,
	}); err != nil {
		t.Fatalf("OutputAdmittedByTopic: %v", err)
	}

	// 1. Free "live" lookup succeeds on engine /lookup.
	liveQ, _ := json.Marshal(bstack.MarketQuery{Domain: "finance", Kind: bstack.KindWant})
	ans, err := mounted.LS.Lookup(ctx, &lookup.LookupQuestion{Service: bstack.LookupService, Query: liveQ})
	if err != nil || ans == nil {
		t.Fatalf("free live Lookup failed: %v", err)
	}

	// 2. Priced "history" lookup on unauthenticated engine /lookup MUST refuse naming the terms route!
	histQ, _ := json.Marshal(bstack.MarketQuery{SinceSeq: 0, SinceMs: 1})
	if _, err := mounted.LS.Lookup(ctx, &lookup.LookupQuestion{Service: bstack.LookupService, Query: histQ}); err == nil || !strings.Contains(err.Error(), "/ls_nektar/terms") {
		t.Fatalf("expected priced history Lookup on engine to refuse naming /ls_nektar/terms, got %v", err)
	}

	// 3. RouteAnswerer (invoked by termsroute.Front after BRC-104/105 payment acceptance) answers "history" cleanly!
	ra := RouteAnswerer{LS: mounted.LS}
	cls, err := ra.Classify(ctx, termsroute.Question{Service: bstack.LookupService, Query: histQ})
	if err != nil || cls != bstack.LookupClassHistory {
		t.Fatalf("RouteAnswerer.Classify: cls=%q err=%v", cls, err)
	}
	paidAns, err := ra.Answer(ctx, termsroute.Question{Service: bstack.LookupService, Query: histQ})
	if err != nil || paidAns == nil {
		t.Fatalf("RouteAnswerer.Answer failed: %v", err)
	}
}

func buildTestMarketCarrierTx(ctx context.Context, priv *ec.PrivateKey, p bstack.MarketPayload) (*transaction.Transaction, []byte, error) {
	payloadBytes, err := bstack.EncodePayload(p)
	if err != nil {
		return nil, nil, err
	}
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: priv,
	})
	if err != nil {
		return nil, nil, err
	}
	w := &bwallet.Embedded{ProtoWallet: pw}
	fundLock, err := carrier.FundingLock(ctx, w, bstack.Originator, bstack.MarketCarrierParams)
	if err != nil {
		return nil, nil, err
	}
	fundTx := transaction.NewTransaction()
	var anchorHash chainhash.Hash
	_, _ = rand.Read(anchorHash[:])
	emptyUnlock := &script.Script{}
	_ = emptyUnlock.AppendOpcodes(script.OpTRUE)
	fundTx.AddInput(&transaction.TransactionInput{
		SourceTXID:       &anchorHash,
		SourceTxOutIndex: 0,
		UnlockingScript:  emptyUnlock,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	})
	fundTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      1,
		LockingScript: fundLock,
	})
	ftxid := fundTx.TxID()
	isTx := true
	sibling := *ftxid
	sibling[0] ^= 0xff
	fundTx.MerklePath = &transaction.MerklePath{
		BlockHeight: 1,
		Path: [][]*transaction.PathElement{{{
			Offset: 0,
			Hash:   ftxid,
			Txid:   &isTx,
		}, {
			Offset: 1,
			Hash:   &sibling,
		}}},
	}
	carrierTx, err := carrier.Mint(ctx, w, bstack.Originator, bstack.MarketCarrierParams, payloadBytes, fundTx, 0)
	if err != nil {
		return nil, nil, err
	}
	carrierTx.Inputs[0].SourceTransaction = fundTx
	beef, err := carrierTx.AtomicBEEF(false)
	if err != nil {
		return nil, nil, err
	}
	return carrierTx, beef, nil
}
