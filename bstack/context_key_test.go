package bstack

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
)

func TestDeriveSpaceContextKeyUnlinkableAndCollisionFree(t *testing.T) {
	ctx := context.Background()
	rootPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: rootPriv,
	})
	if err != nil {
		t.Fatal(err)
	}
	w := &bwallet.Embedded{ProtoWallet: pw, Originator: Originator}
	rootHex := strings.ToLower(hex.EncodeToString(rootPriv.PubKey().Compressed()))

	kWork1, err := DeriveSpaceContextKey(ctx, w, "work")
	if err != nil {
		t.Fatalf("DeriveSpaceContextKey(work): %v", err)
	}
	kWork2, err := DeriveSpaceContextKey(ctx, w, "work")
	if err != nil {
		t.Fatal(err)
	}
	if kWork1.Hex() != kWork2.Hex() || kWork1.Label != "nektar/space/work" {
		t.Fatalf("expected deterministic context key for work, got %s vs %s (%s)", kWork1.Hex(), kWork2.Hex(), kWork1.Label)
	}
	if strings.EqualFold(kWork1.Hex(), rootHex) {
		t.Fatal("space context key must not equal root wallet identity key")
	}

	kPersonal, err := DeriveSpaceContextKey(ctx, w, "personal")
	if err != nil {
		t.Fatal(err)
	}
	kWorkUpper, err := DeriveSpaceContextKey(ctx, w, "Work")
	if err != nil {
		t.Fatal(err)
	}
	if kWork1.Hex() == kPersonal.Hex() || kWork1.Hex() == kWorkUpper.Hex() {
		t.Fatalf("distinct spaces collided: work=%s personal=%s Work=%s", kWork1.Hex(), kPersonal.Hex(), kWorkUpper.Hex())
	}

	// Verify JSON & String serialization never leak private scalar bytes.
	rawJSON, err := json.Marshal(kWork1)
	if err != nil {
		t.Fatal(err)
	}
	privHex := strings.ToLower(rootPriv.D.Text(16))
	ctxPrivHex := strings.ToLower(kWork1.Private.D.Text(16))
	if strings.Contains(strings.ToLower(string(rawJSON)), privHex) ||
		strings.Contains(strings.ToLower(string(rawJSON)), ctxPrivHex) ||
		strings.Contains(strings.ToLower(kWork1.String()), ctxPrivHex) {
		t.Fatal("SECURITY FAILURE: contextkey serialized private scalar")
	}
}
