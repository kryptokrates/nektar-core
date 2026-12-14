package bstack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

func TestCascadePremiseStoreRefRFC6962(t *testing.T) {
	h1 := sha256.Sum256([]byte("Pushups are best for building chest"))
	h2 := sha256.Sum256([]byte("Benchpress is best for building chest"))
	h3 := sha256.Sum256([]byte("Protein target is 180g daily"))

	p1 := PremiseMemberSpec{Coord: "fitness#1", HDP: h1, Length: 35}
	p2 := PremiseMemberSpec{Coord: "fitness#3", HDP: h2, Length: 37}
	p3 := PremiseMemberSpec{Coord: "nutrition#2", HDP: h3, Length: 28}

	// Single-premise store uses commit.LeafHash(head) per LightBSV bcommon/store contract.
	_, refSingle1, err := BuildPremiseStoreRef([]PremiseMemberSpec{p1})
	if err != nil {
		t.Fatalf("BuildPremiseStoreRef single: %v", err)
	}
	_, refSingle2, err := BuildPremiseStoreRef([]PremiseMemberSpec{p2})
	if err != nil {
		t.Fatalf("BuildPremiseStoreRef single updated: %v", err)
	}
	if refSingle1.Root == refSingle2.Root {
		t.Fatal("expected PremiseStoreRef root to change when premise HDP changes")
	}
	if !VerifyPremiseStoreRef(refSingle1, []PremiseMemberSpec{p1}) {
		t.Fatal("VerifyPremiseStoreRef rejected valid single-premise ref")
	}
	if VerifyPremiseStoreRef(refSingle1, []PremiseMemberSpec{p2}) {
		t.Fatal("VerifyPremiseStoreRef accepted stale single-premise ref against updated premise")
	}

	// Multi-premise store is order-independent on input and round-trips through canonical CBOR.
	_, refMultiA, err := BuildPremiseStoreRef([]PremiseMemberSpec{p3, p1})
	if err != nil {
		t.Fatalf("BuildPremiseStoreRef multi A: %v", err)
	}
	_, refMultiB, err := BuildPremiseStoreRef([]PremiseMemberSpec{p1, p3})
	if err != nil {
		t.Fatalf("BuildPremiseStoreRef multi B: %v", err)
	}
	if refMultiA.Root != refMultiB.Root {
		t.Fatal("BuildPremiseStoreRef root depended on caller slice ordering")
	}
	enc, err := EncodePremiseStoreRefCBOR(refMultiA)
	if err != nil {
		t.Fatalf("EncodePremiseStoreRefCBOR: %v", err)
	}
	dec, err := DecodePremiseStoreRefCBOR(enc)
	if err != nil {
		t.Fatalf("DecodePremiseStoreRefCBOR: %v", err)
	}
	if !VerifyPremiseStoreRef(dec, []PremiseMemberSpec{p1, p3}) {
		t.Fatal("VerifyPremiseStoreRef failed after CBOR round-trip")
	}
}

func TestCascadeBboxNoticeEncryptionAndReceiptAck(t *testing.T) {
	ctx := context.Background()
	ownerPriv, _ := ec.NewPrivateKey()
	otherPriv, _ := ec.NewPrivateKey()

	ownerW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: ownerPriv,
	})
	otherW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: otherPriv,
	})

	ownerPub := hex.EncodeToString(ownerPriv.PubKey().Compressed())
	otherPub := hex.EncodeToString(otherPriv.PubKey().Compressed())

	spec := BboxCascadeNoticeSpec{
		Status:           "updated",
		PremiseShard:     "fitness",
		OldPremiseSeq:    1,
		NewPremiseSeq:    3,
		DerivedShard:     "fitness",
		OldDerivedSeq:    2,
		NewDerivedSeq:    4,
		PrevRev:          1,
		NewRev:           2,
		OldEntity:        "Pushups",
		NewEntity:        "Benchpress",
		Summary:          "Preparations for bodybuilding using best chest workouts (benchpress)",
		PremiseStoreRoot: strings.Repeat("ab", 32),
		CommitHash:       strings.Repeat("cd", 32),
	}

	env, envCBOR, commit32, err := SealNativeBboxCascadeNotice(
		ctx, ownerW, DefaultBboxCascadeOffice, ownerPub, ownerPub, spec, 1700000000, 1700604800,
	)
	if err != nil || env == nil || len(envCBOR) == 0 {
		t.Fatalf("SealNativeBboxCascadeNotice: %v", err)
	}
	// Privacy invariant: raw `bbe\x01` envelope CBOR MUST NOT leak plaintext entities or note text.
	for _, secret := range []string{"Pushups", "Benchpress", "bodybuilding", "chest"} {
		if bytes.Contains(bytes.ToLower(envCBOR), bytes.ToLower([]byte(secret))) {
			t.Fatalf("raw bbox envelope leaked plaintext token %q", secret)
		}
	}

	// Wrong recipient wallet MUST fail closed.
	if _, _, _, wErr := OpenNativeBboxCascadeNotice(ctx, otherW, otherPub, envCBOR); wErr == nil {
		t.Fatal("expected OpenNativeBboxCascadeNotice to reject non-recipient wallet")
	}

	// Intended recipient opens and verifies BRC-169 signature + BRC-78 ciphertext cleanly.
	got, _, gotCommit, err := OpenNativeBboxCascadeNotice(ctx, ownerW, ownerPub, envCBOR)
	if err != nil {
		t.Fatalf("OpenNativeBboxCascadeNotice: %v", err)
	}
	if gotCommit != commit32 {
		t.Fatalf("commitment mismatch: got %x want %x", gotCommit, commit32)
	}
	if got.Status != "updated" || got.OldEntity != "Pushups" || got.NewEntity != "Benchpress" || got.NewDerivedSeq != 4 {
		t.Fatalf("unexpected decoded cascade spec: %+v", got)
	}

	// Canonical `bbr\x01` boxrec.Receipt round-trip acknowledges exact 32-byte commitment hash.
	commitHex := hex.EncodeToString(commit32[:])
	rcpCBOR, err := EncodeNativeBboxCascadeReceipt(DefaultBboxCascadeOffice, ownerPub, []string{commitHex}, 1700000100)
	if err != nil {
		t.Fatalf("EncodeNativeBboxCascadeReceipt: %v", err)
	}
	acks, err := DecodeNativeBboxCascadeReceipt(rcpCBOR, DefaultBboxCascadeOffice, ownerPub)
	if err != nil {
		t.Fatalf("DecodeNativeBboxCascadeReceipt: %v", err)
	}
	if len(acks) != 1 || acks[0] != commitHex {
		t.Fatalf("unexpected receipt acks: %v (want %s)", acks, commitHex)
	}
}

func TestCascadeCrossPeerUpstreamNoticeAndSubscriptionRoundTrip(t *testing.T) {
	ctx := context.Background()
	alicePriv, _ := ec.NewPrivateKey()
	bobPriv, _ := ec.NewPrivateKey()

	aliceW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: alicePriv,
	})
	bobW, _ := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: bobPriv,
	})

	alicePub := hex.EncodeToString(alicePriv.PubKey().Compressed())
	bobPub := hex.EncodeToString(bobPriv.PubKey().Compressed())

	// 1. Bob registers as a downstream watcher on Alice's capsule via `box: "cascade_sub"`.
	subSpec := BboxCascadeSubSpec{
		UpstreamRepo:     "fitness",
		GenesisShardID:   "gen_fitness_01",
		SubscriberOffice: "nektar_vbssaqkmyh",
		SubscriberHosts:  []string{"https://testnet2.nektar.run", "https://testnet.nektar.run"},
		AllowTextSync:    true,
	}
	_, subCBOR, _, err := SealNativeBboxCascadeSub(ctx, bobW, "nektar_vbssaqkmyh", bobPub, alicePub, subSpec, 1700000000, 1700604800)
	if err != nil {
		t.Fatalf("SealNativeBboxCascadeSub: %v", err)
	}
	gotSub, subEnv, _, err := OpenNativeBboxCascadeSub(ctx, aliceW, alicePub, subCBOR)
	if err != nil {
		t.Fatalf("OpenNativeBboxCascadeSub: %v", err)
	}
	if hex.EncodeToString(subEnv.From) != strings.ToLower(bobPub) || !gotSub.AllowTextSync || gotSub.GenesisShardID != "gen_fitness_01" || len(gotSub.SubscriberHosts) != 2 {
		t.Fatalf("unexpected decoded cascade_sub: %+v", gotSub)
	}

	// 2. Alice sends Hop-1 upstream cascade notice to Bob WITHOUT knowing Bob's private DerivedShard/OldDerivedSeq.
	upSpec := BboxCascadeNoticeSpec{
		Status:         "updated",
		OriginEventID:  strings.Repeat("ee", 32),
		HopDepth:       1,
		GenesisShardID: "gen_fitness_01",
		PremiseShard:   "fitness",
		OldPremiseSeq:  1,
		NewPremiseSeq:  2,
		OldPremiseHDP:  strings.Repeat("11", 32),
		NewPremiseHDP:  strings.Repeat("22", 32),
		NewPremiseText: "Benchpress is best for building chest",
		OldEntity:      "Pushups",
		NewEntity:      "Benchpress",
		Summary:        "Benchpress is best for building chest",
		VisitedPubs:    []string{alicePub},
	}
	_, upCBOR, _, err := SealNativeBboxCascadeNotice(ctx, aliceW, "nektar_vbssaqkmyh", alicePub, bobPub, upSpec, 1700000200, 1700605000)
	if err != nil {
		t.Fatalf("SealNativeBboxCascadeNotice hopDepth=1: %v", err)
	}
	if bytes.Contains(bytes.ToLower(upCBOR), []byte("benchpress")) || bytes.Contains(bytes.ToLower(upCBOR), []byte("gen_fitness_01")) {
		t.Fatal("raw cross-peer cascade envelope leaked plaintext on wire")
	}
	gotUp, upEnv, _, err := OpenNativeBboxCascadeNotice(ctx, bobW, bobPub, upCBOR)
	if err != nil {
		t.Fatalf("OpenNativeBboxCascadeNotice hopDepth=1: %v", err)
	}
	if hex.EncodeToString(upEnv.From) != strings.ToLower(alicePub) || gotUp.HopDepth != 1 || gotUp.NewPremiseText != "Benchpress is best for building chest" || len(gotUp.VisitedPubs) != 1 {
		t.Fatalf("unexpected decoded cross-peer cascade notice: %+v", gotUp)
	}
}
