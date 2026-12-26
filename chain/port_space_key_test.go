package chain

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

func TestSigningPubKeyForSpaceIsolation(t *testing.T) {
	ctx := context.Background()
	port, err := Open(ctx, Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = port.Close() })

	pubDefault, err := port.SigningPubKeyHex(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pubA, err := port.SigningPubKeyForSpace(ctx, "public-tips")
	if err != nil {
		t.Fatal(err)
	}
	pubB, err := port.SigningPubKeyForSpace(ctx, "private-ops")
	if err != nil {
		t.Fatal(err)
	}
	if pubA == pubDefault || pubB == pubDefault || pubA == pubB {
		t.Fatalf("SECURITY FAILURE: Space-scoped provenance keys collapsed (default=%s A=%s B=%s)", pubDefault, pubA, pubB)
	}

	dig := core.SHA256([]byte("space-scoped-packet-digest"))
	sigA, err := port.SignDigestForSpace(ctx, "public-tips", dig)
	if err != nil {
		t.Fatalf("SignDigestForSpace: %v", err)
	}
	if err := core.FastVerifyStrictBytes(pubA, sigA, dig); err != nil {
		t.Fatalf("space signature failed FastVerifyStrictBytes: %v", err)
	}
	if err := core.FastVerifyStrictBytes(pubB, sigA, dig); err == nil {
		t.Fatalf("expected signature under %s to fail under unrelated space pub %s (sigHex=%s)", pubA, pubB, hex.EncodeToString(sigA))
	}
	if _, err := port.SigningPubKeyForSpace(ctx, "   "); err == nil {
		t.Fatal("expected empty/whitespace space to fail closed in SigningPubKeyForSpace")
	}
	if _, err := port.SignDigestForSpace(ctx, "", dig); err == nil {
		t.Fatal("expected empty space to fail closed in SignDigestForSpace")
	}
}
