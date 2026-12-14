package bstack

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	bmodule "github.com/lightwebinc/bcommon/module"
	fingermod "github.com/lightwebinc/bfinger/module"
)

func TestBfingerProducerCreateUpdateAndUpstreamModuleLookup(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	wal := &bwallet.Embedded{ProtoWallet: pw}

	mounted, err := fingermod.Mount(noopModuleHost{}, []string{fingermod.Topic})
	if err != nil {
		t.Fatalf("fingermod.Mount: %v", err)
	}

	heldBEEF := make(map[string][]byte)
	admitToFinger := func(ctx context.Context, topic string, rawBEEF []byte) error {
		_, tx, _, pErr := transaction.ParseBeef(rawBEEF)
		if pErr != nil {
			b, h, aErr := transaction.NewBeefFromAtomicBytes(rawBEEF)
			if aErr != nil {
				return pErr
			}
			tx = b.FindTransactionByHash(h)
		}
		var prevCoins []uint32
		for idx, in := range tx.Inputs {
			if in == nil || in.SourceTXID == nil {
				continue
			}
			op := transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}
			if _, ok := heldBEEF[op.String()]; ok {
				prevCoins = append(prevCoins, uint32(idx))
				_ = mounted.LS.OutputSpent(ctx, &bmodule.OutputSpent{
					Outpoint:     op,
					Topic:        topic,
					Mode:         bmodule.SpendTxid,
					SpendingTxid: tx.TxID(),
				})
			}
		}
		admitted := mounted.TM.Admit(rawBEEF, prevCoins)
		if len(admitted.OutputsToAdmit) == 0 {
			t.Fatalf("tm_finger refused tx %s (inputs=%d prevCoins=%v)", tx.TxID(), len(tx.Inputs), prevCoins)
		}
		for _, vout := range admitted.OutputsToAdmit {
			op := transaction.Outpoint{Txid: *tx.TxID(), Index: vout}
			heldBEEF[op.String()] = rawBEEF
			if aErr := mounted.LS.OutputAdmittedByTopic(ctx, &bmodule.OutputAdmittedByTopic{
				Outpoint:   op,
				Topic:      topic,
				Mode:       bmodule.AdmitWholeTx,
				AtomicBEEF: rawBEEF,
			}); aErr != nil {
				return aErr
			}
		}
		return nil
	}

	var height uint32 = 100
	fundTree := func(_ context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
		tx := transaction.NewTransaction()
		height++
		var genesisHash chainhash.Hash
		genesisHash[0] = byte(height)
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:       &genesisHash,
			SourceTxOutIndex: 0,
			SequenceNumber:   transaction.MaxTxInSequenceNum,
			UnlockingScript:  &script.Script{script.OpTRUE},
		})
		for _, out := range BuildCarrierTreeOutputs(fundLock, count, DefaultBfingerFundSats) {
			tx.AddOutput(out)
		}
		mp := fakeMineTx(tx, height)
		return tx, mp, height, nil
	}
	settleToken := func(_ context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
		height++
		mp := fakeMineTx(tx, height)
		return mp, height, nil
	}

	prod, err := NewBfingerProducer(BfingerProducerConfig{
		IdentityPubHex: pubHex,
		Wallet:         wal,
		FundTree:       fundTree,
		SettleToken:    settleToken,
		PublishTopic:   admitToFinger,
	})
	if err != nil {
		t.Fatalf("NewBfingerProducer: %v", err)
	}

	// 1. Publish initial create transition (seq=1)
	r1, err := prod.PublishProfile(ctx, map[string]string{
		"handle":     "alice@nektar.run",
		"messagebox": "nektar_nektar7319",
		"publicUrl":  "https://alice.nektar.run",
		"status":     "online",
	})
	if err != nil {
		t.Fatalf("PublishProfile(seq=1): %v", err)
	}
	if r1.Seq != 1 || r1.Kind != BfingerKindCreate {
		t.Fatalf("unexpected seq=1 result: %+v", r1)
	}

	// 2. Publish update transition (seq=2) spending O_1 and revealing w_1!
	r2, err := prod.PublishProfile(ctx, map[string]string{
		"handle":     "alice@nektar.run",
		"messagebox": "nektar_nektar7319",
		"publicUrl":  "https://alice-v2.nektar.run",
		"status":     "selling-capsules",
	})
	if err != nil {
		t.Fatalf("PublishProfile(seq=2): %v", err)
	}
	if r2.Seq != 2 || r2.Kind != BfingerKindUpdate {
		t.Fatalf("unexpected seq=2 result: %+v", r2)
	}

	// 3. Query upstream ls_finger and verify the joined answer end-to-end!
	qBytes, _ := json.Marshal(map[string]string{"identityKey": pubHex})
	ans, err := mounted.LS.Lookup(ctx, &lookup.LookupQuestion{
		Service: fingermod.LookupName,
		Query:   qBytes,
	})
	if err != nil {
		t.Fatalf("ls_finger Lookup: %v", err)
	}
	if len(ans.Formulas) != 3 {
		t.Fatalf("expected 3 formulas (token + current carrier + prev carrier) after seq=2 update, got %d", len(ans.Formulas))
	}
	var rawBEEFs [][]byte
	for _, fm := range ans.Formulas {
		rawBEEFs = append(rawBEEFs, heldBEEF[fm.Outpoint.String()])
	}
	ver, err := VerifyBfingerLookupOutputs(pubHex, rawBEEFs)
	if err != nil {
		t.Fatalf("VerifyBfingerLookupOutputs: %v", err)
	}
	if ver.Seq != 2 || !ver.Mined || ver.Fields["publicUrl"] != "https://alice-v2.nektar.run" || ver.Fields["status"] != "selling-capsules" {
		t.Fatalf("unexpected verified profile: %+v", ver)
	}
}

func TestBfingerProducerUnminedSeq2AndRestartPreservesBEEFAncestry(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	wal := &bwallet.Embedded{ProtoWallet: pw}

	var height uint32 = 978065
	var fundTree CarrierFundFunc = func(_ context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
		tx := transaction.NewTransaction()
		height++
		var genesisHash chainhash.Hash
		genesisHash[0] = byte(height)
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:       &genesisHash,
			SourceTxOutIndex: 0,
			SequenceNumber:   transaction.MaxTxInSequenceNum,
			UnlockingScript:  &script.Script{script.OpTRUE},
		})
		for _, out := range BuildCarrierTreeOutputs(fundLock, count, DefaultBfingerFundSats) {
			tx.AddOutput(out)
		}
		mp := fakeMineTx(tx, height)
		return tx, mp, height, nil
	}
	// Real Mainnet SettleToken broadcasts 0-conf (returns nil MerklePath until mined).
	unminedSettle := func(_ context.Context, _ *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
		return nil, 0, nil
	}

	var savedState PersistedBfingerState
	var savedPostage PersistedCarrierTrees
	var hasPostage bool
	newProd := func(resolve func(context.Context, *transaction.Transaction) error) *BfingerProducer {
		p, pErr := NewBfingerProducer(BfingerProducerConfig{
			IdentityPubHex: pubHex,
			Wallet:         wal,
			FundTree:       fundTree,
			SettleToken:    unminedSettle,
			ResolvePrevTx:  resolve,
			LoadState:      func() (PersistedBfingerState, bool) { return savedState, savedState.Seq > 0 },
			SaveState:      func(st PersistedBfingerState) error { savedState = st; return nil },
			LoadPostage:    func() (PersistedCarrierTrees, bool) { return savedPostage, hasPostage },
			SavePostage:    func(pt PersistedCarrierTrees) error { savedPostage = pt; hasPostage = true; return nil },
		})
		if pErr != nil {
			t.Fatalf("NewBfingerProducer: %v", pErr)
		}
		return p
	}

	// 1. seq=1 (unmined 0-conf) persists PrevTokenBEEFHex.
	p1 := newProd(nil)
	r1, err := p1.PublishProfile(ctx, map[string]string{"handle": "bob@nektar.run", "status": "v1"})
	if err != nil || r1.Seq != 1 || savedState.PrevTokenBEEFHex == "" {
		t.Fatalf("seq=1 failed or missing PrevTokenBEEFHex: err=%v r1=%+v", err, r1)
	}

	// 2. Restart producer and publish seq=2 (still 0-conf) — must preserve BEEF ancestry without error.
	p2 := newProd(nil)
	r2, err := p2.PublishProfile(ctx, map[string]string{"handle": "bob@nektar.run", "status": "v2"})
	if err != nil || r2.Seq != 2 || len(r2.TokenBEEF) == 0 {
		t.Fatalf("seq=2 after restart failed: err=%v r2=%+v", err, r2)
	}

	// 3. Simulate legacy node state with PrevTokenBEEFHex stripped (only PrevTokenRawHex) hydrated via ResolvePrevTx.
	savedState.PrevTokenBEEFHex = ""
	p3 := newProd(func(_ context.Context, prevTx *transaction.Transaction) error {
		height++
		prevTx.MerklePath = fakeMineTx(prevTx, height)
		return nil
	})
	r3, err := p3.PublishProfile(ctx, map[string]string{"handle": "bob@nektar.run", "status": "v3"})
	if err != nil || r3.Seq != 3 || len(r3.TokenBEEF) == 0 {
		t.Fatalf("seq=3 legacy upgrade failed: err=%v r3=%+v", err, r3)
	}
}
