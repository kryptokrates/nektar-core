package bstack

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

type fixedRootTracker struct {
	roots map[uint32]chainhash.Hash
	tip   uint32
}

func (f *fixedRootTracker) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, nil
	}
	want, ok := f.roots[height]
	return ok && want == *root, nil
}

func (f *fixedRootTracker) CurrentHeight(_ context.Context) (uint32, error) {
	return f.tip, nil
}

func TestSendAndReceiveBeefcatStreamRoundtrip(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())

	tracker := &fixedRootTracker{roots: map[uint32]chainhash.Hash{}, tip: 100}

	postage := NewCarrierPostage(CarrierPostageConfig{
		IdentityPubHex: pubHex,
		Params:         BeefcatCarrierParams,
		Width:          8,
		OutputSats:     1,
		Fund: func(_ context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			tx := transaction.NewTransaction()
			cbUnlock := script.Script{0x04, 0x64, 0x00, 0x00, 0x00, 0x11, 0x22}
			tx.AddInput(&transaction.TransactionInput{
				SourceTXID:       &chainhash.Hash{},
				SourceTxOutIndex: 0xffffffff,
				UnlockingScript:  &cbUnlock,
				SequenceNumber:   transaction.DefaultSequenceNumber,
			})
			for range count {
				tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fundLock})
			}
			txid := tx.TxID()
			isTx := true
			mp := transaction.NewMerklePath(100, [][]*transaction.PathElement{
				{{Offset: 0, Hash: txid, Txid: &isTx}},
			})
			tx.MerklePath = mp
			tracker.roots[100] = *txid
			return tx, mp, 100, nil
		},
	})

	input := bytes.Repeat([]byte("nektar-lightbsv-beefcat-verified-stream-chunk!"), 120) // ~5.5 KiB -> 3 frames at 2 KiB
	var wireBuf bytes.Buffer
	sentSum, err := SendBeefcatStream(ctx, bytes.NewReader(input), &wireBuf, SendBeefcatOptions{
		Wallet:         pw,
		IdentityPubHex: pubHex,
		Postage:        postage,
		ChunkBytes:     2048,
	})
	if err != nil {
		t.Fatalf("SendBeefcatStream: %v", err)
	}
	if sentSum.Carriers != 3 || sentSum.Bytes != int64(len(input)) {
		t.Fatalf("unexpected send summary: %+v", sentSum)
	}

	var decoded bytes.Buffer
	recvSum, err := ReceiveBeefcatStream(ctx, bytes.NewReader(wireBuf.Bytes()), &decoded, "regtest", tracker, []string{pubHex})
	if err != nil {
		t.Fatalf("ReceiveBeefcatStream: %v", err)
	}
	if !bytes.Equal(decoded.Bytes(), input) {
		t.Fatalf("decoded payload mismatch: got %d bytes, want %d", decoded.Len(), len(input))
	}
	if !recvSum.Pinned || recvSum.Carriers != 3 || recvSum.SenderPubHex != pubHex {
		t.Fatalf("unexpected recv summary: %+v", recvSum)
	}
}
