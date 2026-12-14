package bstack

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/module"
)

func TestMarketOverlayModuleAdmitLookupAndRetirement(t *testing.T) {
	ctx := context.Background()
	var events []MarketEvent
	factory := NewMarketModuleWithLanes("regtest", nil, func(ev MarketEvent) {
		events = append(events, ev)
	})
	mod, err := factory(nil)
	if err != nil {
		t.Fatalf("NewMarketModuleWithLanes: %v", err)
	}
	if len(mod.Topics) != 16 {
		t.Fatalf("expected 16 BRC-87 shard topics, got %d", len(mod.Topics))
	}
	for tp := range mod.Topics {
		if err := CheckBRC87Topic(tp); err != nil {
			t.Fatalf("topic %q violates BRC-87: %v", tp, err)
		}
	}

	buyerKey, _ := ec.NewPrivateKey()
	buyerPub := hex.EncodeToString(buyerKey.PubKey().Compressed())
	want := WantAd{
		WantID:   "want-001",
		Pub:      buyerPub,
		Net:      "regtest",
		Domains:  []string{"finance"},
		Query:    "Q3 BSV Teranode throughput",
		MaxSats:  500,
		Revision: 1,
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, err := SignArtifact(buyerKey, want)
	if err != nil {
		t.Fatal(err)
	}
	payloadWant, err := NewWantPayload(SignedWant{Want: want, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Inputless 0-input OP_RETURN MUST be refused!
	cborBytes, _ := EncodePayload(payloadWant)
	opRet := &script.Script{}
	_ = opRet.AppendOpcodes(script.OpFALSE, script.OpRETURN)
	_ = opRet.AppendPushData(cborBytes)
	badTx := transaction.NewTransaction()
	badTx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: opRet})
	badBeef := transaction.NewBeef()
	_, _ = badBeef.MergeTransaction(badTx)
	lane := LaneOf("regtest", "finance")
	tm := mod.Topics[lane]
	if tm == nil {
		t.Fatalf("missing topic manager for lane %s", lane)
	}
	if _, err := tm.IdentifyAdmissibleOutputs(ctx, badBeef, badTx.TxID(), nil); err == nil {
		t.Fatal("expected 0-input OP_RETURN transaction to be refused")
	}

	// 2. Canonical PushDrop carrier ([1, "nektar"], key "record", tag "nk\x02") is admitted!
	carrierTx, rawBEEF, err := BuildMarketCarrierTx(ctx, buyerKey, payloadWant, nil, 0)
	if err != nil {
		t.Fatalf("BuildMarketCarrierTx: %v", err)
	}
	beef, _, err := ParseCarrierBEEF(rawBEEF)
	if err != nil {
		t.Fatalf("ParseCarrierBEEF: %v", err)
	}
	txid := carrierTx.TxID()
	inst, err := tm.IdentifyAdmissibleOutputs(ctx, beef, txid, nil)
	if err != nil {
		t.Fatalf("IdentifyAdmissibleOutputs: %v", err)
	}
	if len(inst.OutputsToAdmit) != 1 {
		t.Fatalf("expected 1 output admitted on %s, got %+v", lane, inst.OutputsToAdmit)
	}
	vout := inst.OutputsToAdmit[0]

	// Wrong lane must refuse admission!
	wrongLane := LaneOf("regtest", "dir")
	if wrongLane == lane {
		wrongLane = LaneOf("regtest", "other-domain-xyz")
	}
	wrongInst, _ := mod.Topics[wrongLane].IdentifyAdmissibleOutputs(ctx, beef, txid, nil)
	if len(wrongInst.OutputsToAdmit) != 0 {
		t.Fatalf("expected wrong lane %s to admit 0 outputs, got %+v", wrongLane, wrongInst.OutputsToAdmit)
	}

	// 3. Admit into ls_nektar and verify Lookup!
	lsvc := mod.Lookups[LookupService]
	op := transaction.Outpoint{Txid: *txid, Index: vout}
	if err := lsvc.OutputAdmittedByTopic(ctx, &module.OutputAdmittedByTopic{
		Mode:          module.AdmitLockingScript,
		Outpoint:      op,
		Topic:         lane,
		LockingScript: carrierTx.Outputs[vout].LockingScript,
		AtomicBEEF:    rawBEEF,
	}); err != nil {
		t.Fatalf("OutputAdmittedByTopic: %v", err)
	}
	if len(events) != 1 || events[0].Payload.Kind != KindWant {
		t.Fatalf("expected 1 live admission event, got %+v", events)
	}
	qBytes, _ := json.Marshal(MarketQuery{Domain: "finance", Kind: KindWant})
	ans, err := lsvc.Lookup(ctx, &lookup.LookupQuestion{Service: LookupService, Query: qBytes})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	gotEvents, ok := ans.Result.([]MarketEvent)
	if !ok || len(gotEvents) != 1 {
		t.Fatalf("expected 1 lookup result, got %#v", ans.Result)
	}

	// 4. nkr\x01 RetirementAd from original author retires want-001!
	ret := RetirementAd{
		TargetID: "want-001",
		Target:   string(KindWant),
		Pub:      buyerPub,
		Net:      "regtest",
		Domains:  []string{"finance"},
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	rSig, err := SignArtifact(buyerKey, ret)
	if err != nil {
		t.Fatal(err)
	}
	rPayload, err := NewRetirementPayload(SignedRetirement{Retirement: ret, Sig: rSig})
	if err != nil {
		t.Fatal(err)
	}
	retTx, retBEEF, err := BuildMarketCarrierTx(ctx, buyerKey, rPayload, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	retParsedBeef, _, err := ParseCarrierBEEF(retBEEF)
	if err != nil {
		t.Fatal(err)
	}
	retInst, err := tm.IdentifyAdmissibleOutputs(ctx, retParsedBeef, retTx.TxID(), nil)
	if err != nil || len(retInst.OutputsToAdmit) != 1 {
		t.Fatalf("retirement IdentifyAdmissibleOutputs: inst=%+v err=%v", retInst, err)
	}
	rv := retInst.OutputsToAdmit[0]
	if err := lsvc.OutputAdmittedByTopic(ctx, &module.OutputAdmittedByTopic{
		Mode:          module.AdmitLockingScript,
		Outpoint:      transaction.Outpoint{Txid: *retTx.TxID(), Index: rv},
		Topic:         lane,
		LockingScript: retTx.Outputs[rv].LockingScript,
		AtomicBEEF:    retBEEF,
	}); err != nil {
		t.Fatal(err)
	}
	ansAfter, _ := lsvc.Lookup(ctx, &lookup.LookupQuestion{Service: LookupService, Query: qBytes})
	if len(ansAfter.Result.([]MarketEvent)) != 0 {
		t.Fatalf("expected want-001 retired, got %+v", ansAfter.Result)
	}
}

func TestVerifyMarketCarrierRejectsMineableLocktimeAndSequence(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	buyerKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	buyerPub := hex.EncodeToString(buyerKey.PubKey().Compressed())
	want := WantAd{
		WantID:   "want-unmineable-check",
		Pub:      buyerPub,
		Net:      "regtest",
		Domains:  []string{"finance"},
		Query:    "Paper 011 Step 5 check",
		MaxSats:  100,
		Revision: 1,
		Exp:      now.Add(time.Hour).UnixMilli(),
	}
	sig, err := SignArtifact(buyerKey, want)
	if err != nil {
		t.Fatal(err)
	}
	payloadWant, err := NewWantPayload(SignedWant{Want: want, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	carrierTx, _, err := BuildMarketCarrierTx(ctx, buyerKey, payloadWant, nil, 0)
	if err != nil {
		t.Fatalf("BuildMarketCarrierTx: %v", err)
	}
	lane := LaneOf("regtest", "finance")
	if _, _, err := VerifyMarketCarrier(carrierTx, "regtest", lane, now); err != nil {
		t.Fatalf("valid carrier rejected: %v", err)
	}

	// Paper 011 Step 5: a carrier with LockTime == 0 is mineable and MUST be rejected locally.
	badLock := *carrierTx
	badLock.LockTime = 0
	if _, _, err := VerifyMarketCarrier(&badLock, "regtest", lane, now); err == nil {
		t.Fatal("expected VerifyMarketCarrier to reject carrier with LockTime=0")
	}

	// Paper 011 Step 5: a carrier whose input sequence is final (0xffffffff) ignores nLockTime and MUST be rejected.
	badSeq := *carrierTx
	badSeq.Inputs = make([]*transaction.TransactionInput, len(carrierTx.Inputs))
	for i, in := range carrierTx.Inputs {
		cp := *in
		cp.SequenceNumber = transaction.MaxTxInSequenceNum
		badSeq.Inputs[i] = &cp
	}
	if _, _, err := VerifyMarketCarrier(&badSeq, "regtest", lane, now); err == nil {
		t.Fatal("expected VerifyMarketCarrier to reject carrier with final input sequence 0xffffffff")
	}
}

// TestDEV11_ClassifyMarketQueryStrictAndAfterSeqHistory verifies Gate G6 / DEV-11 (Paper 012 §4.3):
//   - Unknown query fields fail closed instead of silently falling into the free "live" class.
//   - Trailing JSON garbage fails closed.
//   - `afterSeq > 0` classifies as `history` (closing the free-class bypass alias for `sinceSeq`).
func TestDEV11_ClassifyMarketQueryStrictAndAfterSeqHistory(t *testing.T) {
	if cls, _, err := ClassifyMarketQuery(json.RawMessage(`{"unknownField":1}`)); err == nil {
		t.Fatalf("expected unknownField to fail closed, got class=%q", cls)
	}
	if cls, _, err := ClassifyMarketQuery(json.RawMessage(`{"domain":"ops"}{"extra":true}`)); err == nil {
		t.Fatalf("expected trailing JSON token to fail closed, got class=%q", cls)
	}
	cls, q, err := ClassifyMarketQuery(json.RawMessage(`{"afterSeq":10,"limit":50}`))
	if err != nil {
		t.Fatalf("ClassifyMarketQuery(afterSeq) failed: %v", err)
	}
	if cls != LookupClassHistory || q.AfterSeq != 10 {
		t.Fatalf("expected afterSeq=10 to classify as %q, got %q (%+v)", LookupClassHistory, cls, q)
	}
	liveCls, _, err := ClassifyMarketQuery(json.RawMessage(`{"domain":"ops","limit":50}`))
	if err != nil || liveCls != LookupClassLive {
		t.Fatalf("expected {domain:ops,limit:50} to classify as %q, got %q err=%v", LookupClassLive, liveCls, err)
	}
}
