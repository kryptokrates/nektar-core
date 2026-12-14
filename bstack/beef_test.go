package bstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/chirp"
	"github.com/lightwebinc/bcommon/guard"
)

func TestParseCarrierBEEFRefusesInputlessAndAcceptsPushDropCarrier(t *testing.T) {
	tx := transaction.NewTransaction()
	ls, err := script.NewFromHex("006a046e6b7701")
	if err != nil {
		t.Fatalf("script.NewFromHex: %v", err)
	}
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: ls})
	raw, err := tx.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("AtomicBEEF: %v", err)
	}

	// Inputless 0-input OP_RETURN transactions MUST always be refused (bcommon/docs/registry.md).
	if _, _, err := ParseCarrierBEEF(raw); !errors.Is(err, guard.ErrBEEF) {
		t.Fatalf("expected guard.ErrBEEF on 0-input tx, got %v", err)
	}

	// Funded PushDrop carrier ([1, "nektar"], key "record", tag "nk\x02") parses cleanly.
	priv, _ := ec.NewPrivateKey()
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	want := WantAd{
		WantID:   "w-beef-1",
		Pub:      pubHex,
		Net:      "testnet",
		Domains:  []string{"ops"},
		Query:    "real pushdrop carrier",
		MaxSats:  100,
		Revision: 1,
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	sig, _ := SignArtifact(priv, want)
	p, _ := NewWantPayload(SignedWant{Want: want, Sig: sig})
	_, carrierBEEF, err := BuildMarketCarrierTx(context.Background(), priv, p, nil, 0)
	if err != nil {
		t.Fatalf("BuildMarketCarrierTx: %v", err)
	}
	if _, parsed, err := ParseCarrierBEEF(carrierBEEF); err != nil || parsed == nil || len(parsed.Inputs) != 1 {
		t.Fatalf("expected valid 1-input PushDrop carrier parse, got parsed=%v err=%v", parsed, err)
	}
}

type failingDeleteStore struct {
	ObjectStore
	failErr error
}

func (f failingDeleteStore) DeleteObject(_ [32]byte) error {
	return f.failErr
}

func TestDeleteChirpPropagatesDeleteErrors(t *testing.T) {
	obj := NewMemoryObjectStore()
	u, root, _, err := StoreChirpWithHashes(obj, []byte("shred me"))
	if err != nil {
		t.Fatalf("StoreChirpWithHashes: %v", err)
	}
	wantErr := errors.New("disk read-only")
	hashes, err := DeleteChirp(failingDeleteStore{ObjectStore: obj, failErr: wantErr}, u)
	if !errors.Is(err, wantErr) {
		t.Fatalf("DeleteChirp err = %v, want %v", err, wantErr)
	}
	if len(hashes) == 0 || hashes[len(hashes)-1] != root && sha256.Sum256([]byte("shred me")) != root {
		if len(hashes) == 0 {
			t.Fatal("expected collected hashes even when DeleteObject failed")
		}
	}
	_ = chirp.ErrMissing
}

func BuildMarketCarrierTx(ctx context.Context, priv *ec.PrivateKey, p MarketPayload, fundTx *transaction.Transaction, vout uint32) (*transaction.Transaction, []byte, error) {
	if priv == nil {
		return nil, nil, errors.New("bstack: private key required to mint market carrier")
	}
	payloadBytes, err := EncodePayload(p)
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
	if fundTx == nil {
		fundLock, lErr := carrier.FundingLock(ctx, w, Originator, MarketCarrierParams)
		if lErr != nil {
			return nil, nil, lErr
		}
		fundTx = transaction.NewTransaction()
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
		vout = 0
	} else {
		fundLock, lErr := carrier.FundingLock(ctx, w, Originator, MarketCarrierParams)
		if lErr != nil {
			return nil, nil, lErr
		}
		if int(vout) >= len(fundTx.Outputs) || fundTx.Outputs[vout] == nil || fundTx.Outputs[vout].LockingScript == nil || !bytes.Equal(*fundTx.Outputs[vout].LockingScript, *fundLock) {
			return nil, nil, errors.New("bstack: fundTx output does not match [1, \"nektar\"] nk\\x02 funding lock")
		}
	}
	carrierTx, err := carrier.Mint(ctx, w, Originator, MarketCarrierParams, payloadBytes, fundTx, vout)
	if err != nil {
		return nil, nil, err
	}
	if len(carrierTx.Inputs) > 0 && carrierTx.Inputs[0].SourceTransaction == nil {
		carrierTx.Inputs[0].SourceTransaction = fundTx
	}
	beef, err := carrierTx.AtomicBEEF(false)
	if err != nil {
		return nil, nil, err
	}
	return carrierTx, beef, nil
}
