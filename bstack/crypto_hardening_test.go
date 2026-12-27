package bstack

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/boxrec"
)

// TestBboxNativeBRC169AndAADFraming verifies pure LightBSV boxrec BRC-169 + BRC-78 sealing,
// AAD collision resistance, recipient authentication, and canonical boxrec.Receipt encoding.
func TestBboxNativeBRC169AndAADFraming(t *testing.T) {
	ctx := context.Background()
	sendPriv, _ := ec.NewPrivateKey()
	recPriv, _ := ec.NewPrivateKey()
	wrongPriv, _ := ec.NewPrivateKey()

	sendPW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: sendPriv})
	recPW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: recPriv})
	wrongPW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: wrongPriv})

	sendPubHex := hex.EncodeToString(sendPriv.PubKey().Compressed())
	recPubHex := hex.EncodeToString(recPriv.PubKey().Compressed())
	wrongPubHex := hex.EncodeToString(wrongPriv.PubKey().Compressed())
	office := NormalizeBboxOffice("nektar")

	// AAD delimiter collision resistance: shifting "|" across fields MUST yield distinct AADs.
	aad1 := BboxAAD(office, sendPubHex, recPubHex, "deal|a", "reveal_key")
	aad2 := BboxAAD(office, sendPubHex, recPubHex, "deal", "a|reveal_key")
	if bytes.Equal(aad1, aad2) {
		t.Fatal("BboxAAD collided across delimiter shift")
	}

	plaintext := []byte(`{"contentKeyHex":"deadbeef"}`)
	env, envCBOR, err := SealNativeBboxEnvelope(ctx, sendPW, office, "reveal_key", sendPubHex, recPubHex, aad1, plaintext, 1700000000, 1700003600)
	if err != nil || env == nil || len(envCBOR) == 0 {
		t.Fatalf("SealNativeBboxEnvelope: %v", err)
	}

	// Valid decrypt succeeds.
	got, err := OpenNativeBboxContent(ctx, recPW, office, "reveal_key", sendPubHex, recPubHex, 1700000000, 1700003600, aad1, env.Content)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("OpenNativeBboxContent failed: err=%v got=%q", err, got)
	}
	// Wrong AAD MUST fail authentication.
	if _, err := OpenNativeBboxContent(ctx, recPW, office, "reveal_key", sendPubHex, recPubHex, 1700000000, 1700003600, aad2, env.Content); err == nil {
		t.Fatal("OpenNativeBboxContent accepted mismatched AAD")
	}
	// Wrong recipient wallet MUST fail BRC-78 decryption.
	if _, err := OpenNativeBboxContent(ctx, wrongPW, office, "reveal_key", sendPubHex, wrongPubHex, 1700000000, 1700003600, aad1, env.Content); err == nil {
		t.Fatal("OpenNativeBboxContent decrypted under wrong recipient key")
	}

	// Canonical boxrec.Receipt round-trip (bbr\x01).
	txA := "aa" + hex.EncodeToString(bytes.Repeat([]byte{0x11}, 31))
	txB := "11" + hex.EncodeToString(bytes.Repeat([]byte{0xaa}, 31))
	rcptCBOR, err := EncodeNativeBboxReceipt(office, recPubHex, []string{txA, txB, txA}, 1700000010)
	if err != nil {
		t.Fatalf("EncodeNativeBboxReceipt: %v", err)
	}
	decodedRcpt, err := boxrec.DecodeReceipt(rcptCBOR)
	if err != nil || len(decodedRcpt.Acks) != 2 {
		t.Fatalf("DecodeReceipt: rcpt=%+v err=%v", decodedRcpt, err)
	}
}

// TestArtifactDomainSeparation verifies F-15 cross-type signature replay protection.
func TestArtifactDomainSeparation(t *testing.T) {
	priv, _ := ec.NewPrivateKey()
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())

	want := WantAd{WantID: "w1", Pub: pubHex, Net: "testnet", Domains: []string{"test"}, Query: "q", MaxSats: 100, Exp: 9999999999999}
	sig, err := SignArtifact(priv, want)
	if err != nil {
		t.Fatalf("SignArtifact: %v", err)
	}
	if err := VerifyArtifact(pubHex, sig, want); err != nil {
		t.Fatalf("VerifyArtifact valid WantAd failed: %v", err)
	}
	asMap := map[string]any{
		"wantId": "w1", "pub": pubHex, "net": "testnet",
		"domains": []string{"test"}, "query": "q", "maxSats": 100, "revision": 0, "exp": 9999999999999,
	}
	if err := VerifyArtifact(pubHex, sig, asMap); err == nil {
		t.Fatal("F-15: WantAd signature verified under generic artifact domain!")
	}
}

// TestBorgGroupRevocationAndRedaction verifies F-14 epoch secrecy & GetGroup redaction.
func TestBorgGroupRevocationAndRedaction(t *testing.T) {
	mgr := NewGroupRegistry()
	owner := "02" + hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	member := "02" + hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	if _, err := mgr.CreateGroup("g1", "sec", owner); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := mgr.AddMember("g1", member, "member"); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	if _, err := mgr.EpochKey("g1", member, 1); err != nil {
		t.Fatalf("active member should access epoch 1: %v", err)
	}
	if _, err := mgr.RevokeMember("g1", member); err != nil {
		t.Fatalf("RevokeMember: %v", err)
	}
	if _, err := mgr.EpochKey("g1", member, 2); err == nil {
		t.Fatal("F-14: revoked member accessed new epoch 2")
	}
	if _, err := mgr.EpochKey("g1", member, 1); err == nil {
		t.Fatal("F-14: revoked member accessed historical epoch 1")
	}
	g, ok := mgr.GetGroup("g1")
	if !ok || g.Epochs != nil {
		t.Fatalf("F-14: GetGroup leaked epoch keys: epochs=%v", g.Epochs)
	}
}

// FuzzOpenNativeBboxContent exercises BRC-169 + BRC-78 bbox decoding & decryption against arbitrary payloads.
func FuzzOpenNativeBboxContent(f *testing.F) {
	ctx := context.Background()
	priv, _ := ec.NewPrivateKey()
	pw, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: priv})
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	office := NormalizeBboxOffice("nektar")
	aad := BboxAAD(office, pubHex, pubHex, "deal", "kind")
	env, _, _ := SealNativeBboxEnvelope(ctx, pw, office, "kind", pubHex, pubHex, aad, []byte("secret"), 1700000000, 1700003600)
	if env != nil {
		f.Add([]byte(env.Content), aad)
	}
	f.Add([]byte(`{"metanetHandles":{}}`), aad)
	f.Add([]byte(`not json`), []byte{})
	f.Fuzz(func(t *testing.T, raw, fuzzAAD []byte) {
		_, _ = OpenNativeBboxContent(ctx, pw, office, "kind", pubHex, pubHex, 1700000000, 1700003600, fuzzAAD, raw)
	})
}
