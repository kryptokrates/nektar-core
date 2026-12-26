package krtransport

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/lattice"
)

func makeTestKeyRingWallet(t *testing.T) (*ec.PrivateKey, sdkwallet.Interface, string) {
	t.Helper()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: priv,
	})
	if err != nil {
		t.Fatalf("NewProtoWallet: %v", err)
	}
	return priv, &bwallet.Embedded{ProtoWallet: pw}, hex.EncodeToString(priv.PubKey().Compressed())
}

func signTestKeyRing(priv *ec.PrivateKey) func([]byte) (string, string, error) {
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	return func(digest32 []byte) (string, string, error) {
		sig, err := priv.Sign(digest32)
		if err != nil {
			return "", "", err
		}
		return hex.EncodeToString(sig.Serialize()), pubHex, nil
	}
}

func TestKeyRingTransportBindsExpectedIssuerAndHolder(t *testing.T) {
	ctx := context.Background()
	mgr := lattice.NewManager(func(_ context.Context, shard string, epoch uint64) ([32]byte, error) {
		var out [32]byte
		copy(out[:], core.DSHA256(core.Concat([]byte("transport-seed"), core.Field([]byte(shard)), core.U64LE(epoch))))
		return out, nil
	})
	defer mgr.Close()

	issuerKey, issuerW, issuerPub := makeTestKeyRingWallet(t)
	_, agentW, agentPub := makeTestKeyRingWallet(t)
	rogueKey, rogueW, roguePub := makeTestKeyRingWallet(t)

	kr, err := mgr.IssueKeyRing(ctx, lattice.KeyRingRequest{
		PrincipalPubHex: agentPub,
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
		Grants: []lattice.KeyRingGrantRequest{{
			Shard: "vault", MinEpoch: 1, MaxEpoch: 1, AllowedTiers: []int{0, 25}, AllowedDomains: []string{"general"},
		}},
	}, signTestKeyRing(issuerKey))
	if err != nil {
		t.Fatalf("IssueKeyRing(issuer): %v", err)
	}

	sealed, err := SealKeyRingBbox(ctx, issuerW, issuerPub, agentPub, kr)
	if err != nil {
		t.Fatalf("SealKeyRingBbox: %v", err)
	}
	opened, err := OpenKeyRingBbox(ctx, agentW, issuerPub, agentPub, sealed)
	if err != nil || opened.ClearanceRoot != kr.ClearanceRoot {
		t.Fatalf("OpenKeyRingBbox valid round-trip failed: err=%v", err)
	}

	if _, err := OpenKeyRingBbox(ctx, rogueW, issuerPub, roguePub, sealed); err == nil {
		t.Fatal("wrong recipient unexpectedly opened sealed KeyRing")
	}

	rogueKR, err := mgr.IssueKeyRing(ctx, lattice.KeyRingRequest{
		PrincipalPubHex: agentPub,
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
		Grants: []lattice.KeyRingGrantRequest{{
			Shard: "vault", MinEpoch: 1, MaxEpoch: 1, AllowedTiers: []int{0}, AllowedDomains: []string{"general"},
		}},
	}, signTestKeyRing(rogueKey))
	if err != nil {
		t.Fatalf("IssueKeyRing(rogue): %v", err)
	}
	sealedRogueInsideIssuerBox, err := SealKeyRingBbox(ctx, issuerW, issuerPub, agentPub, rogueKR)
	if err != nil {
		t.Fatalf("SealKeyRingBbox(rogueKR inside issuer box): %v", err)
	}
	if _, err := OpenKeyRingBbox(ctx, agentW, issuerPub, agentPub, sealedRogueInsideIssuerBox); err == nil {
		t.Fatal("F-05 regression: OpenKeyRingBbox accepted KeyRing whose IssuerPubHex != authenticated bbox senderPubHex")
	}

	_, orgBytes, _ := core.ParseStrictCompressedPubKey(roguePub)
	var epKey [32]byte
	rec, err := SealKeyRingBsecret(ctx, SealKeyRingBsecretInput{
		OwnerWallet: rogueW, OrgPub: orgBytes, GroupID: "self-vault", GroupEpoch: 1, EpochSymKey: epKey, KeyRing: kr,
	})
	if err != nil {
		t.Fatalf("SealKeyRingBsecret: %v", err)
	}
	if _, err := OpenKeyRingBsecretAsOwner(ctx, rogueW, roguePub, rec); !errors.Is(err, ErrHolderMismatch) {
		t.Fatalf("expected ErrHolderMismatch for unrelated KeyRing in bsecret vault, got %v", err)
	}
	_, agentOrg, _ := core.ParseStrictCompressedPubKey(agentPub)
	agentRec, err := SealKeyRingBsecret(ctx, SealKeyRingBsecretInput{
		OwnerWallet: agentW, OrgPub: agentOrg, GroupID: "self-vault", GroupEpoch: 1, EpochSymKey: epKey, KeyRing: kr,
	})
	if err != nil {
		t.Fatalf("SealKeyRingBsecret(agent): %v", err)
	}
	if restored, err := OpenKeyRingBsecretAsOwner(ctx, agentW, agentPub, agentRec); err != nil || restored.ClearanceRoot != kr.ClearanceRoot {
		t.Fatalf("OpenKeyRingBsecretAsOwner(granted holder) failed: err=%v", err)
	}
}
