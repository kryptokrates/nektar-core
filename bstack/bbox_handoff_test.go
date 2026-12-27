package bstack_test

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/lightwebinc/bcommon/boxrec"
)

func TestBboxHandoffSealOpenAndPaymentCommitmentParity(t *testing.T) {
	ctx := context.Background()
	alicePriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	aliceWallet, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: alicePriv,
	})
	if err != nil {
		t.Fatal(err)
	}
	alicePub := hex.EncodeToString(alicePriv.PubKey().Compressed())

	bobPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	bobWallet, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: bobPriv,
	})
	if err != nil {
		t.Fatal(err)
	}
	bobPub := hex.EncodeToString(bobPriv.PubKey().Compressed())

	// Build a real unbroadcast BRC-29 payment transaction to embed inside the bbox envelope.
	parentTx := transaction.NewTransaction()
	lockTrue := script.Script{script.OpTRUE}
	parentTx.Inputs = append(parentTx.Inputs, &transaction.TransactionInput{
		SourceTXID:       &chainhash.Hash{1},
		SourceTxOutIndex: 0,
		UnlockingScript:  &lockTrue,
	})
	parentTx.AddOutput(&transaction.TransactionOutput{Satoshis: 5_000, LockingScript: &lockTrue})
	parentID := parentTx.TxID()
	parentTx.MerklePath = &transaction.MerklePath{
		BlockHeight: 1,
		Path:        [][]*transaction.PathElement{{{Offset: 0, Hash: parentID}}},
	}
	payTx := transaction.NewTransaction()
	payTx.Inputs = append(payTx.Inputs, &transaction.TransactionInput{
		SourceTXID:        parentID,
		SourceTxOutIndex:  0,
		SourceTransaction: parentTx,
		UnlockingScript:   &lockTrue,
	})
	payTx.AddOutput(&transaction.TransactionOutput{Satoshis: 750, LockingScript: &lockTrue})
	payBEEF, err := payTx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}

	fakePacket := []byte(`{"format":"nektar-memory-packet","header":{"originRepo":"nektar"}}`)
	_, envCBOR, sealedPayload, err := bstack.SealBboxHandoffEnvelope(ctx, aliceWallet, bstack.SealBboxHandoffInput{
		Office:       "nektar",
		FromPub:      alicePub,
		ToPub:        bobPub,
		SenderHandle: "alice@example.com",
		Kind:         bstack.BboxHandoffKindMemoryPacket,
		Space:        "nektar",
		Title:        "Verified Subgraph Slice",
		PriceSats:    750,
		PacketBytes:  fakePacket,
		Pay: &bstack.BboxPaymentSpec{
			AtomicBEEF:       payBEEF,
			DerivationPrefix: "cHJlZml4",
			Outputs: []boxrec.PaymentOutput{{
				OutputIndex:      0,
				DerivationSuffix: "c3VmZml4",
				Satoshis:         750,
			}},
		},
	})
	if err != nil {
		t.Fatalf("SealBboxHandoffEnvelope: %v", err)
	}

	// Verify ComputeBboxPaymentCommitment matches memrepo.EncodePaymentCommitment byte-for-byte!
	saltBytes, err := hex.DecodeString(sealedPayload.PaymentSaltHex)
	if err != nil || len(saltBytes) != 32 {
		t.Fatalf("expected 32-byte salt, got %q err=%v", sealedPayload.PaymentSaltHex, err)
	}
	wantCommit := memrepo.EncodePaymentCommitment(payTx.TxID().String(), saltBytes)
	if sealedPayload.PaymentCommitment != wantCommit {
		t.Fatalf("PaymentCommitment mismatch: got %s, want %s", sealedPayload.PaymentCommitment, wantCommit)
	}

	// Bob opens the sealed envelope and recovers both the MemoryPacket and the unbroadcast 750-sat payment!
	opened, err := bstack.OpenBboxHandoffEnvelope(ctx, bobWallet, envCBOR)
	if err != nil {
		t.Fatalf("OpenBboxHandoffEnvelope: %v", err)
	}
	if opened.FromPubHex != alicePub || opened.ToPubHex != bobPub {
		t.Fatalf("unexpected envelope keys: %+v", opened)
	}
	if string(opened.PacketBytes) != string(fakePacket) {
		t.Fatalf("unexpected packet bytes: %s", string(opened.PacketBytes))
	}
	if opened.PaidSats != 750 || opened.PaymentTxID != payTx.TxID().String() {
		t.Fatalf("expected 750-sat embedded payment %s, got sats=%d txid=%s", payTx.TxID().String(), opened.PaidSats, opened.PaymentTxID)
	}
}
