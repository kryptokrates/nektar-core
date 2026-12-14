package bstack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/funding"
)

func TestLookupSinceSeqSortsAscendingBeforeLimit(t *testing.T) {
	ls := NewMarketLookupService(nil, nil)
	nowMs := time.Now().UnixMilli()
	ls.mu.Lock()
	for i := int64(1); i <= 30; i++ {
		var h chainhash.Hash
		h[0] = byte(i)
		op := transaction.Outpoint{Txid: h, Index: 0}
		ls.records[op.String()] = indexedRecord{
			seq:        i,
			outpoint:   op,
			topic:      LaneOf("regtest", "ops"),
			payload:    MarketPayload{Kind: KindWant, Body: json.RawMessage(`{}`)},
			admittedAt: nowMs,
			wantID:     fmt.Sprintf("w-%d", i),
			exp:        nowMs + 60_000,
		}
	}
	ls.mu.Unlock()

	qBytes, _ := json.Marshal(MarketQuery{SinceSeq: 5, Limit: 5})
	for trial := range 20 {
		ans, err := ls.Lookup(context.Background(), &lookup.LookupQuestion{
			Service: LookupService,
			Query:   qBytes,
		})
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		evs, ok := ans.Result.([]MarketEvent)
		if !ok || len(evs) != 5 {
			t.Fatalf("expected 5 events, got %T len=%d", ans.Result, len(evs))
		}
		for idx, wantSeq := range []int64{6, 7, 8, 9, 10} {
			if evs[idx].Seq != wantSeq {
				t.Fatalf("trial %d idx %d: expected seq %d, got %d", trial, idx, wantSeq, evs[idx].Seq)
			}
		}
	}
}

type failingGroupStore struct {
	failSave bool
}

func (f *failingGroupStore) LoadBorgGroups() ([]*BorgGroup, error) { return nil, nil }
func (f *failingGroupStore) SaveBorgGroup(*BorgGroup) error {
	if f.failSave {
		return errors.New("disk full")
	}
	return nil
}

func TestGroupRegistryPersistFailureDoesNotMutateInMemory(t *testing.T) {
	st := &failingGroupStore{}
	reg := NewGroupRegistry()
	if err := reg.SetPersistence(st); err != nil {
		t.Fatalf("SetPersistence: %v", err)
	}
	if _, err := reg.CreateGroup("g1", "team", "owner-pub"); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	st.failSave = true
	if err := reg.AddMember("g1", "alice-pub", "reader"); err == nil {
		t.Fatal("expected AddMember error when SaveBorgGroup fails")
	}
	g, ok := reg.GetGroup("g1")
	if !ok {
		t.Fatal("expected group g1")
	}
	if _, exists := g.Members["alice-pub"]; exists {
		t.Fatal("AddMember mutated in-memory Members despite SaveBorgGroup failure")
	}
	if _, err := reg.RevokeMember("g1", "owner-pub"); err == nil {
		t.Fatal("expected RevokeMember error when SaveBorgGroup fails")
	}
	g2, _ := reg.GetGroup("g1")
	if g2.CurrentEpoch != 1 {
		t.Fatalf("RevokeMember mutated in-memory CurrentEpoch to %d despite SaveBorgGroup failure", g2.CurrentEpoch)
	}
	if _, exists := g2.Members["owner-pub"]; !exists {
		t.Fatal("RevokeMember removed owner-pub in memory despite SaveBorgGroup failure")
	}
	if len(g2.Revoked) != 0 {
		t.Fatalf("RevokeMember populated Revoked in memory despite SaveBorgGroup failure: %+v", g2.Revoked)
	}
}

func TestFileObjectStoreTracksUsedBytesQuota(t *testing.T) {
	fs, err := NewFileObjectStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileObjectStore: %v", err)
	}
	fs.maxBytes = 100

	b1 := make([]byte, 60)
	b1[0] = 1
	h1 := sha256.Sum256(b1)
	if err := fs.PutObject(h1, b1); err != nil {
		t.Fatalf("PutObject(b1): %v", err)
	}
	if fs.usedBytes != 60 {
		t.Fatalf("expected usedBytes=60, got %d", fs.usedBytes)
	}
	// Duplicate put must be idempotent and not double-count usedBytes.
	if err := fs.PutObject(h1, b1); err != nil {
		t.Fatalf("PutObject(dup b1): %v", err)
	}
	if fs.usedBytes != 60 {
		t.Fatalf("expected usedBytes=60 after duplicate put, got %d", fs.usedBytes)
	}
	b2 := make([]byte, 50)
	b2[0] = 2
	h2 := sha256.Sum256(b2)
	if err := fs.PutObject(h2, b2); err == nil {
		t.Fatal("expected quota exceeded error on 60+50 > 100")
	}
	if fs.usedBytes != 60 {
		t.Fatalf("expected usedBytes unchanged at 60 after rejected put, got %d", fs.usedBytes)
	}
}

func TestCarrierPostageClampsDownsizedTreeAndNeverSpendsChangeOutput(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatalf("NewCompletedProtoWallet: %v", err)
	}
	idPubHex := hex.EncodeToString(priv.PubKey().Compressed())

	// Different locking script representing a trailing P2PKH change output.
	changeLock := script.Script([]byte{script.OpDUP, script.OpHASH160, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, script.OpEQUALVERIFY, script.OpCHECKSIG})

	makeMinedTree := func(fundLock *script.Script, lockTime uint32, slots int) (*transaction.Transaction, *transaction.MerklePath, uint32) {
		parent := transaction.NewTransaction()
		parent.LockTime = lockTime
		parent.AddOutput(&transaction.TransactionOutput{Satoshis: 5000, LockingScript: &changeLock})
		tTrue := true
		parentMP := transaction.NewMerklePath(90+lockTime, [][]*transaction.PathElement{{{Offset: 0, Hash: parent.TxID(), Txid: &tTrue}}})
		parent.MerklePath = parentMP

		tx := transaction.NewTransaction()
		tx.LockTime = lockTime
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:        parent.TxID(),
			SourceTxOutIndex:  0,
			SourceTransaction: parent,
		})
		for range slots {
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fundLock})
		}
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 999, LockingScript: &changeLock})
		mp := transaction.NewMerklePath(100+lockTime, [][]*transaction.PathElement{{{Offset: 0, Hash: tx.TxID(), Txid: &tTrue}}})
		tx.MerklePath = mp
		return tx, mp, 100 + lockTime
	}

	var fundCalls int
	var persisted PersistedCarrierTrees
	p := NewCarrierPostage(CarrierPostageConfig{
		IdentityPubHex: idPubHex,
		Params:         MarketCarrierParams,
		Topic:          "tm_nektar",
		Width:          64,
		Ahead:          16,
		Fund: func(_ context.Context, fundLock *script.Script, _ int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			fundCalls++
			// Simulate low-balance downsize: caller requested 64, we mint only 4 carrier outputs + 1 trailing change output.
			tx, mp, h := makeMinedTree(fundLock, uint32(fundCalls), 4)
			return tx, mp, h, nil
		},
		SaveState: func(st PersistedCarrierTrees) error {
			persisted = st
			return nil
		},
	})
	defer p.Close(ctx)

	fundLock, err := DeriveCarrierFundingLock(ctx, pw, MarketCarrierParams)
	if err != nil {
		t.Fatalf("DeriveCarrierFundingLock: %v", err)
	}

	// Spend 5 slots: slots 0..3 must come from tree #1, and slot #5 must rotate to tree #2 (never vout 4 change!).
	for i := range 5 {
		tx, vout, err := p.SpendSlot(ctx, pw)
		if err != nil {
			t.Fatalf("SpendSlot #%d: %v", i, err)
		}
		if vout >= 4 {
			t.Fatalf("SpendSlot #%d returned vout=%d (attempted to spend trailing change output!)", i, vout)
		}
		if !bytes.Equal(*tx.Outputs[vout].LockingScript, *fundLock) {
			t.Fatalf("SpendSlot #%d returned non-carrier locking script", i)
		}
	}
	if fundCalls < 2 {
		t.Fatalf("expected rotation to second funding tree after 4 slots, got fundCalls=%d", fundCalls)
	}

	// Also verify self-healing of an already-corrupted persisted tree (Count=64, Next=5 on a 4-slot tx).
	corrupt := persisted
	corrupt.Current = &funding.Tree{
		IdentityKeyHex: idPubHex,
		Txid:           persisted.Current.Txid,
		RawHex:         persisted.Current.RawHex,
		BumpHex:        persisted.Current.BumpHex,
		Height:         persisted.Current.Height,
		Count:          64,
		Next:           5,
	}
	p2 := NewCarrierPostage(CarrierPostageConfig{
		IdentityPubHex: idPubHex,
		Params:         MarketCarrierParams,
		Topic:          "tm_nektar",
		Width:          64,
		Ahead:          16,
		Fund: func(_ context.Context, fundLock *script.Script, _ int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			tx, mp, h := makeMinedTree(fundLock, 999, 4)
			return tx, mp, h, nil
		},
		LoadState: func() (PersistedCarrierTrees, bool) { return corrupt, true },
	})
	defer p2.Close(ctx)

	tx, vout, err := p2.SpendSlot(ctx, pw)
	if err != nil {
		t.Fatalf("self-heal SpendSlot failed: %v", err)
	}
	if vout != 0 || !bytes.Equal(*tx.Outputs[vout].LockingScript, *fundLock) {
		t.Fatalf("self-heal SpendSlot returned unexpected tx=%s vout=%d", tx.TxID(), vout)
	}
}
