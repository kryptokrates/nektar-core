package bstack

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

func TestArtifactSigning_BRC100DualVerify(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())

	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}

	want := WantAd{
		WantID:  "want-brc43-1",
		Net:     "testnet",
		Pub:     pubHex,
		Domains: []string{"ops"},
		Query:   "BRC-104 mutual auth",
		MaxSats: 50,
		Exp:     time.Now().Add(time.Hour).UnixMilli(),
	}

	// 1. Legacy/embedded root-key signature continues to verify.
	rootSig, err := SignArtifact(priv, want)
	if err != nil {
		t.Fatalf("SignArtifact: %v", err)
	}
	if err := VerifyArtifact(pubHex, rootSig, want); err != nil {
		t.Fatalf("VerifyArtifact(rootSig): %v", err)
	}

	// 2. BRC-100 / BRC-43 ([1, "nektar"], key "artifact", CounterpartyAnyone) signature verifies cleanly!
	brcSig, err := SignArtifactWithWallet(ctx, pw, want)
	if err != nil {
		t.Fatalf("SignArtifactWithWallet: %v", err)
	}
	if err := VerifyArtifact(pubHex, brcSig, want); err != nil {
		t.Fatalf("VerifyArtifact(brcSig): %v", err)
	}

	// 3. Wrong pubkey or tampered payload MUST fail closed.
	otherPriv, _ := ec.NewPrivateKey()
	otherPubHex := hex.EncodeToString(otherPriv.PubKey().Compressed())
	if err := VerifyArtifact(otherPubHex, brcSig, want); err == nil {
		t.Fatal("expected VerifyArtifact to reject foreign pubkey")
	}
	tampered := want
	tampered.MaxSats = 999
	if err := VerifyArtifact(pubHex, brcSig, tampered); err == nil {
		t.Fatal("expected VerifyArtifact to reject tampered artifact")
	}
}
