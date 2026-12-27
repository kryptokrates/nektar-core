package bstack_test

import (
	"context"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/lightwebinc/bcommon/groupseal"
	"github.com/lightwebinc/bcommon/keyed"
	"github.com/lightwebinc/bcommon/principal"
)

func TestGroupsealDualLicensingEpochRevocationAndPrincipalPairing(t *testing.T) {
	ctx := context.Background()

	// 1. Live subscription groupseal wrap (80 bytes) + BRC-369 keyed.CheckOpened + O(1) Epoch+1 revocation!
	ep1Priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	ep2Priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	contentKey, err := keyed.SampleKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	origin, group, err := bstack.SampleBorgV2OriginAndGroup()
	if err != nil {
		t.Fatal(err)
	}
	gsCtx1 := groupseal.Context{
		Hall:   bstack.NormalizeBorgHall("market_subs"),
		Origin: origin,
		Group:  group,
		Epoch:  1,
	}
	wrap80, commitHex, err := bstack.SealBorgEpochContentKey(ep1Priv.PubKey(), gsCtx1, "seg-001", contentKey)
	if err != nil {
		t.Fatalf("SealBorgEpochContentKey: %v", err)
	}
	if len(wrap80) != groupseal.KeyWrapLen {
		t.Fatalf("expected 80-byte groupseal wrap, got %d bytes", len(wrap80))
	}

	// Active Epoch 1 subscriber opens and verifies BRC-369 commitment offline.
	opened, err := bstack.OpenAndVerifyBorgEpochContentKey(ep1Priv, gsCtx1, "seg-001", wrap80, commitHex)
	if err != nil || opened != contentKey {
		t.Fatalf("OpenAndVerifyBorgEpochContentKey(ep1): err=%v", err)
	}

	// Churned subscriber holding only Epoch 1 key CANNOT open Epoch 2 wrap (O(1) revocation!).
	gsCtx2 := gsCtx1
	gsCtx2.Epoch = 2
	wrapEp2, commitEp2, err := bstack.SealBorgEpochContentKey(ep2Priv.PubKey(), gsCtx2, "seg-002", contentKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bstack.OpenAndVerifyBorgEpochContentKey(ep1Priv, gsCtx2, "seg-002", wrapEp2, commitEp2); !errors.Is(err, groupseal.ErrNotForYou) {
		t.Fatalf("expected churned Epoch 1 subscriber rejected with groupseal.ErrNotForYou on Epoch 2, got %v", err)
	}

	// 2. bcommon/principal org-of-one Hall derivation + `<hall> <origin>` pairing code + 36-block grid turn!
	rootPriv, _ := ec.NewPrivateKey()
	w, err := sdkwallet.NewCompletedProtoWallet(rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	p, err := bstack.EnsureBorgPrincipal(ctx, w, t.TempDir(), "vault")
	if err != nil {
		t.Fatalf("EnsureBorgPrincipal: %v", err)
	}
	if p.Hall == "" || p.Device() == nil {
		t.Fatalf("expected derived org_<10letters> hall and device key, got hall=%q", p.Hall)
	}
	origObj := principal.Origin{0xaa, 0xbb, 0xcc, 0xdd}
	code := bstack.FormatBorgPrincipalPairingCode(p.Hall, origObj)
	parsedHall, parsedOrig, err := bstack.ParseBorgPrincipalPairingCode(code)
	if err != nil || parsedHall != p.Hall || parsedOrig != origObj {
		t.Fatalf("ParseBorgPrincipalPairingCode(%q): hall=%q orig=%+v err=%v", code, parsedHall, parsedOrig, err)
	}
	if err := bstack.PairBorgPrincipalHome(t.TempDir(), "vault", code); err != nil {
		t.Fatalf("PairBorgPrincipalHome: %v", err)
	}
	if bstack.PrincipalGridTurnIndex(72) != 2 {
		t.Fatalf("expected 36-block grid turn 2 at height 72, got %d", bstack.PrincipalGridTurnIndex(72))
	}
}
