package bstack

import (
	"context"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/boxrec"
)

func TestBboxProvenRootOnlyAndChirpLargePayload(t *testing.T) {
	// Build a 3-deep transaction chain: grandparent -> parent -> minedFundTx -> carrierTx.
	// Before stripMinedFundAncestors, carrierTx.AtomicBEEF(false) drags in grandparent + parent
	// (causing LightBSV bbox boxrec.Admit to refuse with "not exactly the carrier and its proven funding tree").
	opTrue, _ := script.NewFromHex("51")
	gp := transaction.NewTransaction()
	gp.AddOutput(&transaction.TransactionOutput{Satoshis: 5000, LockingScript: opTrue})

	parent := transaction.NewTransaction()
	parent.AddInput(&transaction.TransactionInput{
		SourceTXID:        gp.TxID(),
		SourceTxOutIndex:  0,
		SourceTransaction: gp,
		UnlockingScript:   opTrue,
	})
	parent.AddOutput(&transaction.TransactionOutput{Satoshis: 4500, LockingScript: opTrue})

	fundTx := transaction.NewTransaction()
	fundTx.AddInput(&transaction.TransactionInput{
		SourceTXID:        parent.TxID(),
		SourceTxOutIndex:  0,
		SourceTransaction: parent,
		UnlockingScript:   opTrue,
	})
	fundTx.AddOutput(&transaction.TransactionOutput{Satoshis: 4000, LockingScript: opTrue})
	// Attach a minimal 1-leaf BUMP marking fundTx as mined at height 900001.
	txHash := *fundTx.TxID()
	var sibling chainhash.Hash
	sibling[0] = 0xAB
	txidFlag := true
	fundTx.MerklePath = &transaction.MerklePath{
		BlockHeight: 900001,
		Path: [][]*transaction.PathElement{
			{
				{Offset: 0, Hash: &txHash, Txid: &txidFlag},
				{Offset: 1, Hash: &sibling},
			},
		},
	}

	stripped := stripMinedFundAncestors(fundTx)
	if stripped == nil || stripped.MerklePath == nil {
		t.Fatal("stripped fundTx must retain its MerklePath")
	}
	if stripped.Inputs[0].SourceTransaction != nil {
		t.Fatal("stripped fundTx must clear ancestor SourceTransaction pointers")
	}
	// Original fundTx must remain untouched.
	if fundTx.Inputs[0].SourceTransaction == nil {
		t.Fatal("original fundTx must not be mutated")
	}

	carrierTx := transaction.NewTransaction()
	carrierTx.AddInput(&transaction.TransactionInput{
		SourceTXID:        stripped.TxID(),
		SourceTxOutIndex:  0,
		SourceTransaction: stripped,
		UnlockingScript:   opTrue,
	})
	carrierTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: opTrue})

	rawBEEF, err := carrierTx.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("carrierTx.AtomicBEEF: %v", err)
	}
	parsed, err := transaction.NewBeefFromBytes(rawBEEF)
	if err != nil {
		t.Fatalf("NewBeefFromBytes: %v", err)
	}
	if len(parsed.BUMPs) != 1 || len(parsed.Transactions) != 2 {
		t.Fatalf("strict bbox Rule 2 requires 1 BUMP + 2 txs, got %d BUMPs and %d txs", len(parsed.BUMPs), len(parsed.Transactions))
	}
}

func makeDummyMinedMerklePath(txid *chainhash.Hash, height uint32) *transaction.MerklePath {
	h := *txid
	var sibling chainhash.Hash
	sibling[0] = 0x5A
	txidFlag := true
	return &transaction.MerklePath{
		BlockHeight: height,
		Path: [][]*transaction.PathElement{{
			{Offset: 0, Hash: &h, Txid: &txidFlag},
			{Offset: 1, Hash: &sibling},
		}},
	}
}

func TestCarrierPostageRolloverPreservesActiveMinedTreeAndPromotesHeld(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := priv.PubKey().ToDERHex()
	wIfc, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatal(err)
	}

	var fundCalls int
	var fundedTxs []*transaction.Transaction
	cp := NewCarrierPostage(CarrierPostageConfig{
		IdentityPubHex: pubHex,
		Params:         boxrec.Params(),
		Topic:          "tm_bbox_test",
		Width:          4,
		OutputSats:     1,
		Ahead:          2,
		Fund: func(_ context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			fundCalls++
			opTrue, _ := script.NewFromHex("51")
			var cbHash chainhash.Hash
			cbHash[0] = byte(fundCalls)
			cbUnlock := script.Script([]byte{0x04, 0x01, 0x00, 0x00, 0x00, byte(fundCalls)})
			parent := transaction.NewTransaction()
			parent.AddInput(&transaction.TransactionInput{
				SourceTXID:       &cbHash,
				SourceTxOutIndex: 0xffffffff,
				UnlockingScript:  &cbUnlock,
				SequenceNumber:   transaction.DefaultSequenceNumber,
			})
			parent.AddOutput(&transaction.TransactionOutput{Satoshis: 10_000, LockingScript: opTrue})
			parent.MerklePath = makeDummyMinedMerklePath(parent.TxID(), 900000+uint32(fundCalls))
			tx := transaction.NewTransaction()
			tx.AddInput(&transaction.TransactionInput{
				SourceTXID:        parent.TxID(),
				SourceTxOutIndex:  0,
				SourceTransaction: parent,
				UnlockingScript:   opTrue,
			})
			for range count {
				tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fundLock})
			}
			// Make each tx unique by adding a distinct OP_RETURN marker.
			marker, _ := script.NewFromHex("006a01" + string([]byte{'0' + byte(fundCalls), '1'}))
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: marker})
			fundedTxs = append(fundedTxs, tx)
			if fundCalls == 1 {
				// First tree is immediately mined (simulating active proven tree).
				return tx, makeDummyMinedMerklePath(tx.TxID(), 900100), 900100, nil
			}
			// Second tree is broadcast 0-conf (held until mined).
			return tx, nil, 0, nil
		},
		VerifyRoot: func(context.Context, *chainhash.Hash, uint32) bool { return true },
	})

	// 1. Fund initial mined tree (4 slots).
	if slots, ok := cp.EnsureMinProvenSlots(ctx, wIfc, 2); !ok || slots < 2 {
		t.Fatalf("EnsureMinProvenSlots initial: slots=%d ok=%v", slots, ok)
	}
	if !cp.HasProvenSlot(ctx) || !cp.HasReadySlot(ctx) {
		t.Fatal("expected initial mined tree to be both proven and ready")
	}
	tx1ID := fundedTxs[0].TxID().String()

	// 2. Consume 2 slots -> 2 remaining; calling EnsureMinProvenSlots(3) triggers background pre-warm
	// of an unmined replacement tree. CRITICAL: active mined cur MUST NOT be overwritten!
	cp.mu.Lock()
	cp.state.cur.Next = 2
	cp.mu.Unlock()

	if slots, ok := cp.EnsureMinProvenSlots(ctx, wIfc, 3); ok || slots != 2 {
		t.Fatalf("EnsureMinProvenSlots pre-warm: expected ok=false slots=2 while replacement is unmined, got ok=%v slots=%d", ok, slots)
	}
	if fundCalls != 2 {
		t.Fatalf("expected 2 fund calls (initial + pre-warm), got %d", fundCalls)
	}
	cp.mu.Lock()
	curAfterPrewarm := cp.state.cur.Txid
	heldCount := len(cp.trees.Held())
	cp.mu.Unlock()
	if curAfterPrewarm != tx1ID {
		t.Fatalf("active mined tree %s was overwritten by %s!", tx1ID, curAfterPrewarm)
	}
	if heldCount != 1 {
		t.Fatalf("expected 1 held unmined pre-warm tree, got %d", heldCount)
	}
	if !cp.HasProvenSlot(ctx) {
		t.Fatal("expected active mined tree to remain proven after pre-warm")
	}

	// 3. Notify OnTxMined for the held tree -> held tree acquires BUMP.
	tx2 := fundedTxs[1]
	cp.OnTxMined(tx2.TxID().String(), 900101, makeDummyMinedMerklePath(tx2.TxID(), 900101))

	// 4. Exhaust cur -> HasProvenSlot MUST promote the proven held tree with zero extra funding!
	cp.mu.Lock()
	cp.state.cur.Next = cp.state.cur.Count
	cp.mu.Unlock()

	if !cp.HasProvenSlot(ctx) {
		t.Fatal("expected HasProvenSlot to promote proven held tree once cur exhausted")
	}
	cp.mu.Lock()
	promotedID := cp.state.cur.Txid
	cp.mu.Unlock()
	if promotedID != tx2.TxID().String() {
		t.Fatalf("expected promoted cur to be %s, got %s", tx2.TxID().String(), promotedID)
	}
	if fundCalls != 2 {
		t.Fatalf("expected no extra fund call during promotion, got %d", fundCalls)
	}
}
