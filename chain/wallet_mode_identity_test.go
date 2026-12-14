package chain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/kryptokrates/nektar-core/core"
)

func TestValidatePinnedIdentityAndHandleMarker(t *testing.T) {
	dir := t.TempDir()
	pubA := "02" + strings.Repeat("aa", 32)
	pubB := "03" + strings.Repeat("bb", 32)

	// Embedded mode marker must not block an initial upgrade to BSV Desktop client mode.
	persistWalletModeMarker(dir, "embedded", "", "testnet", pubA, "legacy@nektar.run")
	if err := validatePinnedIdentity(dir, pubB); err != nil {
		t.Fatalf("embedded marker should not block initial client upgrade: %v", err)
	}

	// Pinning client mode locks the workspace strictly to pubB.
	persistWalletModeMarker(dir, "client", "http://127.0.0.1:3321", "testnet", pubB, "alice@nektar.run")
	m, ok := readWalletModeMarker(dir)
	if !ok {
		t.Fatal("expected wallet-mode.json to be readable")
	}
	if m.Mode != "client" || m.IdentityPub != pubB || m.Handle != "alice@nektar.run" {
		t.Fatalf("unexpected marker: %+v", m)
	}
	// Matching pubkey passes.
	if err := validatePinnedIdentity(dir, strings.ToUpper(pubB)); err != nil {
		t.Fatalf("expected matching pinned key to pass: %v", err)
	}
	// Different pubkey fails closed with ErrIdentityKeyMismatch and includes the handle.
	err := validatePinnedIdentity(dir, pubA)
	if !errors.Is(err, ErrIdentityKeyMismatch) {
		t.Fatalf("expected ErrIdentityKeyMismatch, got: %v", err)
	}
	if !strings.Contains(err.Error(), "alice@nektar.run") {
		t.Fatalf("expected pinned handle in error message, got: %v", err)
	}

	// Subsequent persist without explicit handle preserves the pinned handle for the same identity key.
	persistWalletModeMarker(dir, "client", "http://127.0.0.1:3321", "testnet", pubB, "")
	m2, ok := readWalletModeMarker(dir)
	if !ok || m2.Handle != "alice@nektar.run" {
		t.Fatalf("expected handle to be preserved on same-key persist, got: %+v", m2)
	}
}

func TestPortPinHandleAndDetachFailClosed(t *testing.T) {
	dir := t.TempDir()
	pubClient := "02" + strings.Repeat("cc", 32)

	p := &Port{
		network:           "testnet",
		walletMode:        "client",
		wireURL:           "http://127.0.0.1:3321",
		dataDir:           dir,
		pinnedIdentityPub: pubClient,
	}
	if !p.IsIdentityPinned() {
		t.Fatal("expected client port with pinnedIdentityPub to report IsIdentityPinned=true")
	}
	if got := p.PinnedIdentityPub(); got != pubClient {
		t.Fatalf("PinnedIdentityPub = %q, want %q", got, pubClient)
	}

	p.PinHandle("Builder@Nektar.Run")
	if got := p.PinnedHandle(); got != "builder@nektar.run" {
		t.Fatalf("PinnedHandle = %q, want builder@nektar.run", got)
	}
	m, ok := readWalletModeMarker(dir)
	if !ok || m.Handle != "builder@nektar.run" || m.IdentityPub != pubClient {
		t.Fatalf("expected PinHandle to update wallet-mode.json, got %+v", m)
	}

	// Pinned client workspace must refuse DetachClientSigner so it never silently falls back to embedded.
	if p.DetachClientSigner() {
		t.Fatal("expected DetachClientSigner to refuse on pinned client workspace")
	}
}

type protoWalletShim struct {
	sdkwallet.Interface
	pw *sdkwallet.ProtoWallet
}

func (s *protoWalletShim) GetPublicKey(ctx context.Context, args sdkwallet.GetPublicKeyArgs, originator string) (*sdkwallet.GetPublicKeyResult, error) {
	return s.pw.GetPublicKey(ctx, args, originator)
}

func (s *protoWalletShim) CreateSignature(ctx context.Context, args sdkwallet.CreateSignatureArgs, originator string) (*sdkwallet.CreateSignatureResult, error) {
	return s.pw.CreateSignature(ctx, args, originator)
}

func TestSignBRC29PayeeDigestClientMode(t *testing.T) {
	senderPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("new sender key: %v", err)
	}
	payeePriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("new payee key: %v", err)
	}
	protoWallet, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: payeePriv,
	})
	if err != nil {
		t.Fatalf("new proto wallet: %v", err)
	}

	// Simulate pure BRC-100 client mode (p.engine == nil, only p.wallet sdkwallet.Interface).
	p := &Port{
		walletMode: "client",
		wallet:     &protoWalletShim{pw: protoWallet},
	}

	senderPubHex := hex.EncodeToString(senderPriv.PubKey().Compressed())
	payeePubHex := hex.EncodeToString(payeePriv.PubKey().Compressed())
	prefix := "nektar-deal-prefix"
	suffix := "nektar-deal-suffix"
	digest := sha256.Sum256([]byte("deal-receipt-payload"))

	derivedPubHex, sigHex, err := p.SignBRC29PayeeDigest(context.Background(), senderPubHex, prefix, suffix, digest[:])
	if err != nil {
		t.Fatalf("SignBRC29PayeeDigest client mode failed: %v", err)
	}

	// Verify signature strictly against derivedPubHex.
	if err := core.FastVerifyStrictHex(derivedPubHex, sigHex, digest[:]); err != nil {
		t.Fatalf("FastVerifyStrictHex failed on client-mode BRC-29 payee signature: %v", err)
	}

	// Cross-check derived public key against sender's independent BRC-29 locking script derivation!
	senderDsecp := dsecp.PrivKeyFromBytes(senderPriv.Serialize())
	wantScript, err := core.FastDeriveBRC29LockingScript(senderDsecp, payeePubHex, prefix, suffix)
	if err != nil {
		t.Fatalf("FastDeriveBRC29LockingScript: %v", err)
	}
	derivedPubBytes, err := hex.DecodeString(derivedPubHex)
	if err != nil {
		t.Fatalf("decode derived pub: %v", err)
	}
	gotScript := core.P2PKHLockScript(core.Hash160(derivedPubBytes))
	if !bytes.Equal(wantScript, gotScript) {
		t.Fatalf("BRC-29 derived P2PKH mismatch:\nwant=%x\ngot =%x", wantScript, gotScript)
	}
}
