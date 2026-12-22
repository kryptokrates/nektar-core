package bstack

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bbox/boxrec"
	"github.com/lightwebinc/bcommon/carrier"
)

func makeTestProtoWallet(t *testing.T) (*sdkwallet.CompletedProtoWallet, string) {
	t.Helper()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatalf("NewCompletedProtoWallet: %v", err)
	}
	return pw, hex.EncodeToString(priv.PubKey().Compressed())
}

func makeCarrierFundingTx(t *testing.T, ctx context.Context, w sdkwallet.Interface) *transaction.Transaction {
	t.Helper()
	lock, err := carrier.FundingLock(ctx, w, Originator, boxrec.Params())
	if err != nil {
		t.Fatalf("FundingLock: %v", err)
	}
	tx := transaction.NewTransaction()
	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	cbHash, _ := chainhash.NewHash(nonce[:])
	cbUnlock := script.Script{0x51}
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:       cbHash,
		SourceTxOutIndex: 0xffffffff,
		UnlockingScript:  &cbUnlock,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	})
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: lock})
	isTxid := true
	tx.MerklePath = transaction.NewMerklePath(1, [][]*transaction.PathElement{
		{{Offset: 0, Hash: tx.TxID(), Txid: &isTxid}},
	})
	return tx
}

func TestBboxRelaySecretRoundTripAndReceiptExtraReveal(t *testing.T) {
	ctx := context.Background()
	aliceW, alicePub := makeTestProtoWallet(t)
	bobW, bobPub := makeTestProtoWallet(t)
	office := NewBboxOffice("nektar")

	var secret [32]byte
	_, _ = rand.Read(secret[:])
	secretHex := hex.EncodeToString(secret[:])

	// 1. Seal a native bbox envelope carrying RelaySecretHex inside encrypted BRC-78 boxrec.Plaintext.
	aad := BboxAAD(office, alicePub, bobPub, "relay-1", "sync")
	plainMsg := []byte("encrypted-sync-notice")
	envObj, envCBOR, err := SealNativeBboxEnvelopeWithRelaySecret(
		ctx, aliceW, office, "sync", alicePub, bobPub,
		aad, plainMsg, secretHex, 1700000000, 1700003600,
	)
	if err != nil {
		t.Fatalf("SealNativeBboxEnvelopeWithRelaySecret: %v", err)
	}

	// Mint actual bbe\x01 carrier from Alice's funding tree.
	aliceFund := makeCarrierFundingTx(t, ctx, aliceW)
	envTx, err := carrier.Mint(ctx, aliceW, Originator, boxrec.Params(), envCBOR, aliceFund, 0)
	if err != nil {
		t.Fatalf("carrier.Mint envelope: %v", err)
	}
	envTxID := envTx.TxID().String()
	envCommit := carrier.Commitment(envTx)

	// DecodeVerifiedBboxCarrier classifies as bbe\x01 envelope (no plaintext secret leaked in cleartext!).
	_, verEnv, verRcpt, err := DecodeVerifiedBboxCarrier(envTx)
	if err != nil || verEnv == nil || verRcpt != nil {
		t.Fatalf("DecodeVerifiedBboxCarrier(envTx): env=%v rcpt=%v err=%v", verEnv, verRcpt, err)
	}

	// 2. Bob decrypts envelope and recovers RelaySecretHex.
	openedPlain, gotRelaySec, hasSec, err := OpenNativeBboxContentWithRelaySecret(
		ctx, bobW, office, "sync", alicePub, bobPub,
		1700000000, 1700003600, aad, envObj.Content,
	)
	if err != nil || !hasSec {
		t.Fatalf("OpenNativeBboxContentWithRelaySecret: hasSec=%v err=%v", hasSec, err)
	}
	if string(openedPlain) != string(plainMsg) || gotRelaySec != secret {
		t.Fatalf("recovered payload/secret mismatch: plain=%q sec=%x want=%x", string(openedPlain), gotRelaySec, secret)
	}

	// 3. Bob mints a standard bbr\x01 receipt carrier echoing secret in Receipt.Extra[5]
	// and verify boxrec.Params().ValidatePayload + ExtractRelaySecretsFromReceiptBEEF both accept it!
	bobFund := makeCarrierFundingTx(t, ctx, bobW)
	rcptBEEF, _, err := MintNativeBboxReceiptWithSecrets(
		ctx, bobW, office, bobPub,
		[]string{envTxID},
		map[string][32]byte{envTxID: secret},
		1700000100, bobFund, 0,
	)
	if err != nil {
		t.Fatalf("MintNativeBboxReceiptWithSecrets: %v", err)
	}

	rcpt, secrets, err := ExtractRelaySecretsFromReceiptBEEF(rcptBEEF)
	if err != nil {
		t.Fatalf("ExtractRelaySecretsFromReceiptBEEF: %v", err)
	}
	if rcpt.Office != office {
		t.Fatalf("rcpt.Office=%q != %q", rcpt.Office, office)
	}
	gotSec, ok := secrets[envCommit]
	if !ok || gotSec != secret {
		t.Fatalf("revealed secret mismatch: ok=%v got=%x want=%x", ok, gotSec, secret)
	}
}
