package bstack_test

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/testchain"

	"github.com/kryptokrates/nektar-core/bstack"
)

func TestRFC005_LiveNetworkFailClosedBorg(t *testing.T) {
	ctx := context.Background()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	pw, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Live network mode MUST refuse fake local-only BorgGroup mutations and unbound AuthorizeEpochKey.
	reg := bstack.NewGroupRegistry()
	reg.SetRequireOnChainBorg(true)
	if _, err := reg.CreateGroup("team-live", "Live Team", pubHex); !errors.Is(err, bstack.ErrBorgOnChainRequired) {
		t.Fatalf("expected ErrBorgOnChainRequired on live CreateGroup, got %v", err)
	}
	if _, _, err := reg.AuthorizeEpochKey(ctx, "team-live", pubHex, "read", 1); !errors.Is(err, bstack.ErrBorgOnChainRequired) {
		t.Fatalf("expected ErrBorgOnChainRequired on live AuthorizeEpochKey, got %v", err)
	}

	// 2. BindBorgHall validates borgrec hall grammar and org identity and fails closed on missing Spends.
	ch := testchain.New(1)
	if _, err := reg.BindBorgHall("team-live", bstack.BorgHallBinding{
		Hall:      "INVALID HALL!!",
		OrgPubHex: pubHex,
		Headers:   ch,
		Wallet:    pw,
	}); err == nil {
		t.Fatal("expected invalid borgrec hall to be rejected")
	}
	enf, err := reg.BindBorgHall("team-live", bstack.BorgHallBinding{
		Hall:      "nektar_abcdefghij",
		OrgPubHex: pubHex,
		Hosts:     []string{"http://127.0.0.1:1"},
		Headers:   ch,
		Wallet:    pw,
	})
	if err != nil || enf == nil {
		t.Fatalf("BindBorgHall valid hall failed: enf=%v err=%v", enf, err)
	}
	// Enforcer without Spends MUST fail closed!
	if _, _, err := reg.AuthorizeEpochKey(ctx, "team-live", pubHex, "read", 1); err == nil {
		t.Fatal("expected bound borg/enforce.Enforcer with nil Spends to fail closed")
	}
}

func TestGroupRegistryMinEpochForMemberIgnoresPreJoinEpochs(t *testing.T) {
	reg := bstack.NewGroupRegistry()
	const (
		ownerPub    = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		subPub      = "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		strangerPub = "02cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	)

	// Hydrate historical pre-join epochs 1 and 2 (only ownerPub was a member), then subscriber joins at epoch 3 & 4.
	var sym1, sym2, sym3, sym4 [32]byte
	sym1[0], sym2[0], sym3[0], sym4[0] = 1, 2, 3, 4
	if err := reg.InstallEpochGrant("grp-hist", "Shared", 1, sym1, map[string]string{ownerPub: "owner"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.InstallEpochGrant("grp-hist", "Shared", 2, sym2, map[string]string{ownerPub: "owner"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.InstallEpochGrant("grp-hist", "Shared", 3, sym3, map[string]string{ownerPub: "owner", subPub: "reader"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.InstallEpochGrant("grp-hist", "Shared", 4, sym4, map[string]string{ownerPub: "owner", subPub: "reader"}); err != nil {
		t.Fatal(err)
	}

	if got := reg.MinEpochForMember("grp-hist", subPub); got != 3 {
		t.Fatalf("MinEpochForMember(subPub) = %d, want 3 (must ignore pre-join epochs 1..2)", got)
	}
	if got := reg.MinEpochForMember("grp-hist", ownerPub); got != 1 {
		t.Fatalf("MinEpochForMember(ownerPub) = %d, want 1", got)
	}
	if got := reg.MinEpochForMember("grp-hist", strangerPub); got != 0 {
		t.Fatalf("MinEpochForMember(strangerPub) = %d, want 0", got)
	}
	if got := reg.MinEpochForMember("unknown-group", subPub); got != 0 {
		t.Fatalf("MinEpochForMember(unknown) = %d, want 0", got)
	}
}
