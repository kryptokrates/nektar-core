package bstack

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/module"
)

func FuzzVerifyMarketCarrierBEEF(f *testing.F) {
	f.Add([]byte{0x01, 0x00, 0x00, 0x00})
	f.Add([]byte("nko\x01\xa0"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16384 {
			return
		}
		if p, err := DecodePayload(data); err == nil {
			_ = ValidateMarketPayload(p, "regtest", "", time.Now())
		}
		_, _, _ = ParseCarrierBEEF(data)
	})
}

func FuzzCheckBRC87TopicAndHall(f *testing.F) {
	f.Add("tm_nektar_main_a")
	f.Add("tm_nektar_test_p")
	f.Add("BAD-TOPIC!")
	f.Add("dom_ops")
	f.Fuzz(func(t *testing.T, topic string) {
		if len(topic) > 256 {
			return
		}
		_ = CheckBRC87Topic(topic)
		_, _, _ = ClassifyMarketQuery([]byte(topic))
	})
}

func TestRetirementRejectsUnauthorizedAttackerKey(t *testing.T) {
	ctx := context.Background()
	factory := NewMarketModuleWithLanes("regtest", nil, nil)
	mod, err := factory(nil)
	if err != nil {
		t.Fatalf("NewMarketModuleWithLanes: %v", err)
	}
	ls := mod.Lookups[LookupService].(*MarketLookupService)

	ownerKey, _ := ec.NewPrivateKey()
	ownerPub := hex.EncodeToString(ownerKey.PubKey().Compressed())
	attackerKey, _ := ec.NewPrivateKey()
	attackerPub := hex.EncodeToString(attackerKey.PubKey().Compressed())

	want := WantAd{
		WantID:   "want-auth-retire-1",
		Pub:      ownerPub,
		Net:      "regtest",
		Domains:  []string{"ops"},
		Query:    "auth retire test",
		MaxSats:  100,
		Revision: 1,
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, err := SignArtifact(ownerKey, want)
	if err != nil {
		t.Fatal(err)
	}
	pw, err := NewWantPayload(SignedWant{Want: want, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	txWant, rawWant, err := BuildMarketCarrierTx(ctx, ownerKey, pw, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	beefWant, _, err := ParseCarrierBEEF(rawWant)
	if err != nil {
		t.Fatal(err)
	}
	lane := LaneOf("regtest", "ops")
	instWant, err := mod.Topics[lane].IdentifyAdmissibleOutputs(ctx, beefWant, txWant.TxID(), nil)
	if err != nil || len(instWant.OutputsToAdmit) != 1 {
		t.Fatalf("want admit: inst=%+v err=%v", instWant, err)
	}
	wv := instWant.OutputsToAdmit[0]
	if err := ls.OutputAdmittedByTopic(ctx, &module.OutputAdmittedByTopic{
		Mode:          module.AdmitLockingScript,
		Outpoint:      transaction.Outpoint{Txid: *txWant.TxID(), Index: wv},
		Topic:         lane,
		LockingScript: txWant.Outputs[wv].LockingScript,
		AtomicBEEF:    rawWant,
	}); err != nil {
		t.Fatalf("admit want: %v", err)
	}

	ret := RetirementAd{
		TargetID: want.WantID,
		Target:   string(KindWant),
		Pub:      attackerPub,
		Net:      "regtest",
		Domains:  []string{"ops"},
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	attSig, err := SignArtifact(attackerKey, ret)
	if err != nil {
		t.Fatal(err)
	}
	pRet, err := NewRetirementPayload(SignedRetirement{Retirement: ret, Sig: attSig})
	if err != nil {
		t.Fatal(err)
	}
	txRet, rawRet, err := BuildMarketCarrierTx(ctx, attackerKey, pRet, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	beefRet, _, err := ParseCarrierBEEF(rawRet)
	if err != nil {
		t.Fatal(err)
	}
	instRet, err := mod.Topics[lane].IdentifyAdmissibleOutputs(ctx, beefRet, txRet.TxID(), nil)
	if err == nil && len(instRet.OutputsToAdmit) == 1 {
		rv := instRet.OutputsToAdmit[0]
		_ = ls.OutputAdmittedByTopic(ctx, &module.OutputAdmittedByTopic{
			Mode:          module.AdmitLockingScript,
			Outpoint:      transaction.Outpoint{Txid: *txRet.TxID(), Index: rv},
			Topic:         lane,
			LockingScript: txRet.Outputs[rv].LockingScript,
			AtomicBEEF:    rawRet,
		})
	}

	ls.mu.RLock()
	_, stillActive := ls.byWantID[want.WantID]
	ls.mu.RUnlock()
	if !stillActive {
		t.Fatalf("SECURITY BUG: attacker key retired owner's WantAd %s", want.WantID)
	}
}
