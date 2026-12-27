package bstack

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/boxrec"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
	"github.com/lightwebinc/bstore/storerec"

	"github.com/kryptokrates/nektar-core/core"
)

func TestNkt1EvolutionRoundTripPreservesOddKeys(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	exp := time.Now().Add(time.Hour).UnixMilli()

	// OfferAd + SignedOffer envelope carrying odd extension keys.
	off := OfferAd{
		OfferID:   "off-evol-1",
		WantID:    "want-evol-1",
		Pub:       pubHex,
		BuyerPub:  pubHex,
		Net:       "testnet",
		Domains:   []string{"ops"},
		PriceSats: 25,
		Shard:     "ops",
		Leaf:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Revision:  1,
		Exp:       exp,
		Extra:     []cbor.Pair{{Key: uint64(199), Val: "off-ext"}},
	}
	sig, err := SignArtifact(priv, off)
	if err != nil {
		t.Fatal(err)
	}
	so := SignedOffer{
		Offer: off,
		Sig:   sig,
		Extra: []cbor.Pair{{Key: uint64(107), Val: "env-ext"}},
	}
	p, err := NewOfferPayload(so)
	if err != nil {
		t.Fatal(err)
	}
	wire1, err := EncodePayload(p)
	if err != nil {
		t.Fatal(err)
	}
	decP, err := DecodePayload(wire1)
	if err != nil {
		t.Fatal(err)
	}
	decSO, err := DecodeOfferPayload(decP.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(decSO.Extra) != 1 || decSO.Extra[0].Key.(uint64) != 107 {
		t.Fatalf("SignedOffer extra lost: %+v", decSO.Extra)
	}
	if len(decSO.Offer.Extra) != 1 || decSO.Offer.Extra[0].Key.(uint64) != 199 {
		t.Fatalf("OfferAd extra lost: %+v", decSO.Offer.Extra)
	}

	// Re-encoding decoded struct (without RawCBOR) MUST reproduce byte-identical canonical CBOR and keep sig valid (DDIA Ch. 4 Fig. 4-7).
	decSO.RawCBOR = nil
	reP, err := NewOfferPayload(decSO)
	if err != nil {
		t.Fatal(err)
	}
	wire2, err := EncodePayload(reP)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire1, wire2) {
		t.Fatalf("round-trip wire mismatch: odd extension keys were not preserved identically")
	}
	if err := ValidateMarketPayload(reP, "testnet", LaneOf("testnet", "ops"), time.Now()); err != nil {
		t.Fatalf("re-encoded OfferAd failed signature validation: %v", err)
	}

	// Unknown EVEN key inside PackRef MUST fail closed.
	badPack := cbor.Map{
		{Key: uint64(1), Val: "ops"},
		{Key: uint64(3), Val: "chirp://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Key: uint64(100), Val: true}, // critical even key
	}
	if _, err := decodePackRefCBOR(badPack); !errors.Is(err, core.ErrUnknownCriticalKey) {
		t.Fatalf("expected ErrUnknownCriticalKey for PackRef key 100, got %v", err)
	}
}

func TestNkt1UnknownKindParityRFC6709(t *testing.T) {
	innerBody, err := core.EncodeCBOR(cbor.Map{{Key: uint64(1), Val: []byte("future-kind-payload")}})
	if err != nil {
		t.Fatal(err)
	}
	// Odd unknown kind (5) MUST decode & round-trip cleanly as ext:5.
	oddWire, err := EncodePayload(MarketPayload{
		Kind:    "ext:5",
		KindNum: 5,
		Body:    innerBody,
		Extra:   []cbor.Pair{{Key: uint64(99), Val: "hint"}},
	})
	if err != nil {
		t.Fatalf("EncodePayload odd extension kind 5 failed: %v", err)
	}
	decOdd, err := DecodePayload(oddWire)
	if err != nil {
		t.Fatalf("DecodePayload odd extension kind 5 failed: %v", err)
	}
	if !decOdd.IsUnknownExtensionKind() || decOdd.Kind != "ext:5" || decOdd.KindNum != 5 {
		t.Fatalf("unexpected decoded odd extension kind: %+v", decOdd)
	}
	if !bytes.Equal(decOdd.Body, innerBody) {
		t.Fatalf("odd extension body corrupted on round-trip")
	}

	// Even unknown kind (6) MUST fail closed with ErrUnknownCriticalKind.
	evenWire, err := record.Encode(cbor.Map{
		{Key: uint64(0), Val: MarketMagic},
		{Key: uint64(1), Val: uint64(6)},
		{Key: uint64(2), Val: innerBody},
	}, nil, MaxPayload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodePayload(evenWire); !errors.Is(err, ErrUnknownCriticalKind) {
		t.Fatalf("expected ErrUnknownCriticalKind for kind 6, got %v", err)
	}
}

func TestWireGreaseEnvFlagRFC9170(t *testing.T) {
	t.Setenv("NEKTAR_WIRE_GREASE", "1")
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	want := WantAd{
		WantID:   "w-grease-1",
		Pub:      pubHex,
		Net:      "testnet",
		Domains:  []string{"ops"},
		Query:    "greasing check",
		MaxSats:  50,
		Revision: 1,
		Exp:      time.Now().Add(time.Hour).UnixMilli(),
	}
	canon, err := want.EncodeCanonicalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignArtifactRaw(priv, want.DomainTag(), canon)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewWantPayload(SignedWant{Want: want, Sig: sig, RawCBOR: canon})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := EncodePayload(p)
	if err != nil {
		t.Fatal(err)
	}
	decP, err := DecodePayload(wire)
	if err != nil {
		t.Fatalf("greased payload decode failed: %v", err)
	}
	foundOuterGrease := false
	for _, kv := range decP.Extra {
		if k, ok := kv.Key.(uint64); ok && k == core.GreaseKey {
			foundOuterGrease = true
		}
	}
	if !foundOuterGrease {
		t.Fatalf("expected outer RFC 9170 grease key %d in %+v", core.GreaseKey, decP.Extra)
	}
	decSW, err := DecodeWantPayload(decP.Body)
	if err != nil {
		t.Fatalf("greased want decode failed: %v", err)
	}
	foundInnerGrease := false
	for _, kv := range decSW.Want.Extra {
		if k, ok := kv.Key.(uint64); ok && k == core.GreaseKey {
			foundInnerGrease = true
		}
	}
	if !foundInnerGrease {
		t.Fatalf("expected inner RFC 9170 grease key %d in %+v", core.GreaseKey, decSW.Want.Extra)
	}
	if err := ValidateMarketPayload(decP, "testnet", LaneOf("testnet", "ops"), time.Now()); err != nil {
		t.Fatalf("greased payload failed ValidateMarketPayload: %v", err)
	}
}

func TestBoxrecAndStorerecEvolutionInterop(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PubKey().Compressed()

	// 1. boxrec.Envelope preserves unknown keys > 7 in Extra verbatim.
	env := &boxrec.Envelope{
		Office:  NormalizeBboxOffice("nektar"),
		To:      pub,
		Box:     "market",
		From:    pub,
		Created: 1700000000,
		Expires: 0,
		Content: []byte(`{"metanetHandles":{"v":1}}`),
		Extra:   cbor.Map{{Key: uint64(99), Val: "bbox-future-ext"}},
	}
	envBytes, err := env.Encode()
	if err != nil {
		t.Fatalf("boxrec.Envelope.Encode: %v", err)
	}
	decEnv, err := boxrec.DecodeEnvelope(envBytes)
	if err != nil {
		t.Fatalf("boxrec.DecodeEnvelope: %v", err)
	}
	if len(decEnv.Extra) != 1 || decEnv.Extra[0].Key.(uint64) != 99 {
		t.Fatalf("boxrec.Envelope lost Extra key 99: %+v", decEnv.Extra)
	}

	// 2. storerec.Entry preserves unknown Kind (3..255) in Unknown and keys >= 16 in Extra verbatim.
	bucket := "nektar_" + deterministicLetters10("bstore:nektar")
	entry := &storerec.Entry{
		Bucket:  bucket,
		ID:      storerec.BucketID([32]byte{0x42}, 0),
		Writer:  pub,
		Key:     "capsules/future.nkt",
		Kind:    7, // future unknown kind in 3..255
		Created: 1700000000000,
		Unknown: cbor.Map{{Key: uint64(7), Val: "future-kind-field"}},
		Extra:   cbor.Map{{Key: uint64(99), Val: "bstore-future-ext"}},
	}
	entryBytes, err := entry.Encode()
	if err != nil {
		t.Fatalf("storerec.Entry.Encode: %v", err)
	}
	decEntry, err := storerec.DecodeEntry(entryBytes)
	if err != nil {
		t.Fatalf("storerec.DecodeEntry: %v", err)
	}
	if decEntry.Kind != 7 || len(decEntry.Unknown) != 1 || len(decEntry.Extra) != 1 || decEntry.Extra[0].Key.(uint64) != 99 {
		t.Fatalf("storerec.Entry lost unknown kind/extra: %+v", decEntry)
	}

	// 3. boxrec.Receipt preserves unknown Extra keys and OpenNativeBboxContent rejects spoofed legacy JSON.
	var itemID [32]byte
	itemID[0] = 0xab
	rcp := &boxrec.Receipt{
		Office:  NormalizeBboxOffice("nektar"),
		By:      pub,
		Acks:    [][32]byte{itemID},
		Created: 1700000001,
		Extra:   cbor.Map{{Key: uint64(99), Val: "bbox-receipt-future-ext"}},
	}
	rcpBytes, err := rcp.Encode()
	if err != nil {
		t.Fatalf("boxrec.Receipt.Encode: %v", err)
	}
	decRcp, err := boxrec.DecodeReceipt(rcpBytes)
	if err != nil || len(decRcp.Extra) != 1 || decRcp.Extra[0].Key.(uint64) != 99 {
		t.Fatalf("boxrec.Receipt lost Extra key 99: %+v err=%v", decRcp, err)
	}
	pw, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{Type: sdkwallet.ProtoWalletArgsTypePrivateKey, PrivateKey: priv})
	w := &bwallet.Embedded{ProtoWallet: pw}
	pubHex := hex.EncodeToString(pub)
	spoof := []byte(`{"v":2,"ct":"fake \"metanetHandles\" inside value"}`)
	if _, err := OpenNativeBboxContent(context.Background(), w, "nektar", "market", pubHex, pubHex, 1700000000, 0, nil, spoof); err == nil {
		t.Fatalf("OpenNativeBboxContent accepted spoofed legacy JSON")
	}
}
