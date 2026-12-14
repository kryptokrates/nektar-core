package wallet

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
)

func TestEngineFastCrypto_BitForBitEquivalenceWithProtoWallet(t *testing.T) {
	ctx := context.Background()
	eng, err := OpenContext(ctx, Config{
		Dir:           t.TempDir(),
		InMemoryStore: true,
	})
	if err != nil {
		t.Fatalf("OpenContext: %v", err)
	}
	defer func() { _ = eng.Close() }()

	peerPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	var pre, suf [16]byte
	_, _ = rand.Read(pre[:])
	_, _ = rand.Read(suf[:])
	brc29KeyID := bwallet.PaymentKeyID(
		base64.StdEncoding.EncodeToString(pre[:]),
		base64.StdEncoding.EncodeToString(suf[:]),
	)

	protocols := []struct {
		proto sdkwallet.Protocol
		keyID string
	}{
		{eng.cfg.Profile.FundProtocol, eng.cfg.Profile.FundKeyID},
		{bwallet.PaymentProtocol, brc29KeyID},
		{sdkwallet.Protocol{SecurityLevel: 2, Protocol: "nektar capsule key"}, "offer-key-001"},
		{sdkwallet.Protocol{SecurityLevel: 0, Protocol: "public announce"}, "k1"},
	}
	counterparties := []sdkwallet.Counterparty{
		{},
		{Type: sdkwallet.CounterpartyTypeSelf},
		{Type: sdkwallet.CounterpartyTypeAnyone},
		{Type: sdkwallet.CounterpartyTypeOther, Counterparty: peerPriv.PubKey()},
	}

	// 1. IdentityKey fast-path.
	gotID, err := eng.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{IdentityKey: true}, "test")
	if err != nil {
		t.Fatalf("IdentityKey GetPublicKey: %v", err)
	}
	wantID, err := eng.ProtoWallet.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{IdentityKey: true}, "test")
	if err != nil {
		t.Fatalf("ProtoWallet IdentityKey: %v", err)
	}
	if !bytes.Equal(gotID.PublicKey.Compressed(), wantID.PublicKey.Compressed()) {
		t.Fatalf("IdentityKey mismatch")
	}

	// 2. GetPublicKey, CreateSignature, Encrypt & Decrypt across all protocols and counterparties.
	var digest [32]byte
	_, _ = rand.Read(digest[:])
	msg := []byte("strict lightbsv capsule secret payload")

	for _, tc := range protocols {
		for _, cp := range counterparties {
			for _, forSelf := range []bool{false, true} {
				fs := forSelf
				args := sdkwallet.GetPublicKeyArgs{
					EncryptionArgs: sdkwallet.EncryptionArgs{
						ProtocolID:   tc.proto,
						KeyID:        tc.keyID,
						Counterparty: cp,
					},
					ForSelf: &fs,
				}
				gotPub, err1 := eng.GetPublicKey(ctx, args, "test")
				wantPub, err2 := eng.ProtoWallet.GetPublicKey(ctx, args, "test")
				if (err1 != nil) != (err2 != nil) {
					t.Fatalf("GetPublicKey err mismatch (%v/%v): got=%v want=%v", tc.proto, cp.Type, err1, err2)
				}
				if err1 == nil && !bytes.Equal(gotPub.PublicKey.Compressed(), wantPub.PublicKey.Compressed()) {
					t.Fatalf("GetPublicKey pub mismatch (%v/%s/cp=%d/forSelf=%v):\n got=%x\nwant=%x",
						tc.proto, tc.keyID, cp.Type, forSelf, gotPub.PublicKey.Compressed(), wantPub.PublicKey.Compressed())
				}
			}

			// Signature created by fast Engine must verify under stock ProtoWallet!
			sigArgs := sdkwallet.CreateSignatureArgs{
				EncryptionArgs: sdkwallet.EncryptionArgs{
					ProtocolID:   tc.proto,
					KeyID:        tc.keyID,
					Counterparty: cp,
				},
				HashToDirectlySign: digest[:],
			}
			sigRes, err := eng.CreateSignature(ctx, sigArgs, "test")
			if err != nil {
				t.Fatalf("CreateSignature (%v/cp=%d): %v", tc.proto, cp.Type, err)
			}
			verifyCP := cp
			if verifyCP.Type == sdkwallet.CounterpartyUninitialized {
				verifyCP = sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeAnyone}
			}
			forSelfTrue := true
			vRes, err := eng.ProtoWallet.VerifySignature(ctx, sdkwallet.VerifySignatureArgs{ //nolint:staticcheck // intentionally cross-verify fast signature against embedded ProtoWallet
				EncryptionArgs: sdkwallet.EncryptionArgs{
					ProtocolID:   tc.proto,
					KeyID:        tc.keyID,
					Counterparty: verifyCP,
				},
				ForSelf:              &forSelfTrue,
				Signature:            sigRes.Signature,
				HashToDirectlyVerify: digest[:],
			}, "test")
			if err != nil || !vRes.Valid {
				t.Fatalf("ProtoWallet.VerifySignature rejected fast signature (%v/cp=%d): valid=%v err=%v", tc.proto, cp.Type, vRes != nil && vRes.Valid, err)
			}

			// Cross-encrypt with fast Engine -> decrypt with stock ProtoWallet AND vice versa!
			encFast, err := eng.Encrypt(ctx, sdkwallet.EncryptArgs{
				EncryptionArgs: sdkwallet.EncryptionArgs{
					ProtocolID:   tc.proto,
					KeyID:        tc.keyID,
					Counterparty: cp,
				},
				Plaintext: msg,
			}, "test")
			if err != nil {
				t.Fatalf("Engine.Encrypt: %v", err)
			}
			decStock, err := eng.ProtoWallet.Decrypt(ctx, sdkwallet.DecryptArgs{
				EncryptionArgs: sdkwallet.EncryptionArgs{
					ProtocolID:   tc.proto,
					KeyID:        tc.keyID,
					Counterparty: cp,
				},
				Ciphertext: encFast.Ciphertext,
			}, "test")
			if err != nil || !bytes.Equal(decStock.Plaintext, msg) {
				t.Fatalf("ProtoWallet.Decrypt failed on Engine.Encrypt ciphertext: %v", err)
			}

			encStock, err := eng.ProtoWallet.Encrypt(ctx, sdkwallet.EncryptArgs{
				EncryptionArgs: sdkwallet.EncryptionArgs{
					ProtocolID:   tc.proto,
					KeyID:        tc.keyID,
					Counterparty: cp,
				},
				Plaintext: msg,
			}, "test")
			if err != nil {
				t.Fatalf("ProtoWallet.Encrypt: %v", err)
			}
			decFast, err := eng.Decrypt(ctx, sdkwallet.DecryptArgs{
				EncryptionArgs: sdkwallet.EncryptionArgs{
					ProtocolID:   tc.proto,
					KeyID:        tc.keyID,
					Counterparty: cp,
				},
				Ciphertext: encStock.Ciphertext,
			}, "test")
			if err != nil || !bytes.Equal(decFast.Plaintext, msg) {
				t.Fatalf("Engine.Decrypt failed on ProtoWallet.Encrypt ciphertext: %v", err)
			}
		}
	}
}
