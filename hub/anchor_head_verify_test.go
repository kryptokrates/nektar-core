package hub

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
)

func TestVerifyHubAnchorHeadAd(t *testing.T) {
	ctx := context.Background()
	ownerPub := "02" + strings.Repeat("11", 32)
	ownerPubBytes, _ := hex.DecodeString(ownerPub)
	rBytes := core.SHA256([]byte("r0"))
	rpBytes := core.ChainRp(core.Zero32Bytes(), rBytes, 1)
	mmrBytes := core.SHA256([]byte("mmr0"))
	qBytes := core.ChainStateQ(core.Zero32Bytes(), rBytes, core.Zero32Bytes(), mmrBytes)

	lock, err := contracts.EncodeAnchorLockingScript(contracts.AnchorState{
		Shard:     "shard-01",
		OwnerPub:  ownerPub,
		OwnerPKH:  core.Hash160(ownerPubBytes),
		N:         0,
		Size:      1,
		R:         rBytes,
		Rp:        rpBytes,
		StateHash: qBytes,
		MmrRoot:   mmrBytes,
		Tag:       core.TagRPrime,
		Metanet:   true,
	})
	if err != nil {
		t.Fatalf("EncodeAnchorLockingScript: %v", err)
	}
	parentTx := transaction.NewTransaction()
	cbPrev, _ := chainhash.NewHashFromHex(strings.Repeat("33", 32))
	parentTx.AddInput(&transaction.TransactionInput{
		SourceTXID:       cbPrev,
		SourceTxOutIndex: 0,
		UnlockingScript:  &script.Script{0x51},
		SequenceNumber:   transaction.DefaultSequenceNumber,
	})
	parentTx.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: &script.Script{0x51}})
	isTx := true
	parentTx.MerklePath = transaction.NewMerklePath(1, [][]*transaction.PathElement{
		{{Offset: 0, Hash: parentTx.TxID(), Txid: &isTx}},
	})
	tx := transaction.NewTransaction()
	prevH := parentTx.TxID()
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:        prevH,
		SourceTxOutIndex:  0,
		SourceTransaction: parentTx,
		UnlockingScript:   &script.Script{0x51},
		SequenceNumber:    transaction.DefaultSequenceNumber,
	})
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: lock})
	beef, err := tx.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("AtomicBEEF: %v", err)
	}

	valid := bstack.AnchorHeadAd{
		ShardTag:   hex.EncodeToString(core.SHA256([]byte("shard-01"))),
		Net:        "memory",
		BatchN:     0,
		AnchorTxID: tx.TxID().String(),
		StateHash:  hex.EncodeToString(qBytes),
		MmrRoot:    hex.EncodeToString(mmrBytes),
		AnchorBEEF: beef,
	}
	if err := verifyHubAnchorHeadAd(ctx, valid, "memory", nil); err != nil {
		t.Fatalf("expected valid memory-mode anchor_head ad to pass, got %v", err)
	}

	// Missing BEEF must fail closed.
	noBeef := valid
	noBeef.AnchorBEEF = nil
	if err := verifyHubAnchorHeadAd(ctx, noBeef, "memory", nil); err == nil {
		t.Fatal("expected missing anchorBeef to fail closed")
	}

	// Mismatched txid, batchN, stateHash, mmrRoot must fail closed.
	badTx := valid
	badTx.AnchorTxID = strings.Repeat("aa", 32)
	if err := verifyHubAnchorHeadAd(ctx, badTx, "memory", nil); err == nil {
		t.Fatal("expected mismatched anchorTxid to fail closed")
	}
	badBatch := valid
	badBatch.BatchN = 1
	if err := verifyHubAnchorHeadAd(ctx, badBatch, "memory", nil); err == nil {
		t.Fatal("expected mismatched batchN to fail closed")
	}
	badQ := valid
	badQ.StateHash = strings.Repeat("bb", 32)
	if err := verifyHubAnchorHeadAd(ctx, badQ, "memory", nil); err == nil {
		t.Fatal("expected mismatched stateHash to fail closed")
	}
	badMMR := valid
	badMMR.MmrRoot = strings.Repeat("cc", 32)
	if err := verifyHubAnchorHeadAd(ctx, badMMR, "memory", nil); err == nil {
		t.Fatal("expected mismatched mmrRoot to fail closed")
	}

	// Live mainnet/testnet without a header tracker must fail closed.
	if err := verifyHubAnchorHeadAd(ctx, valid, "main", nil); err == nil {
		t.Fatal("expected live main anchor_head without tracker to fail closed")
	}
}
