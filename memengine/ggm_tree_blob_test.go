package memengine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/lattice"
)

func TestBuildFullFileTreeBlobUsesGGMAndOpensWithKeyRing(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestMemoryService(t)
	const shard = "ggm-tree-test"
	fullBytes := []byte("# Billing Note\nRefund window is 14 days.\n")

	in := RememberInput{
		Shard:             shard,
		Path:              "notes/billing.md",
		MediaType:         "text/markdown",
		Text:              "Refund window is 14 days.",
		TreeFileBytes:     fullBytes,
		TreeFileMediaType: "text/markdown",
		Level:             25,
		Domain:            "billing",
		UseGGM:            true,
	}
	res, err := svc.Remember(ctx, in)
	if err != nil {
		t.Fatalf("Remember with TreeFileBytes: %v", err)
	}
	rec, err := svc.DB().GetFragment(shard, res.Seq)
	if err != nil {
		t.Fatalf("GetFragment: %v", err)
	}
	blob, err := svc.buildFullFileTreeBlob(ctx, in, "notes/billing.md", rec)
	if err != nil {
		t.Fatalf("buildFullFileTreeBlob: %v", err)
	}
	var env lattice.SealedEnvelope
	if err := json.Unmarshal(blob.KeyedMeta, &env); err != nil {
		t.Fatalf("decode SealedEnvelope: %v", err)
	}
	if env.Scheme != lattice.SchemeV5GGM {
		t.Fatalf("expected tree blob scheme %q, got %q", lattice.SchemeV5GGM, env.Scheme)
	}
	if env.Domain != "billing" {
		t.Fatalf("expected tree blob domain %q, got %q", "billing", env.Domain)
	}

	signer := func(digest32 []byte) (string, string, error) {
		sig, sErr := svc.Chain().SignDigest(ctx, digest32)
		if sErr != nil {
			return "", "", sErr
		}
		pubHex, pErr := svc.Chain().SigningPubKeyHex(ctx)
		if pErr != nil {
			return "", "", pErr
		}
		return hex.EncodeToString(sig), pubHex, nil
	}
	kr, err := svc.Lattice().IssueKeyRing(ctx, lattice.KeyRingRequest{
		PrincipalPubHex: svc.Chain().IdentityPubHex(),
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
		Grants: []lattice.KeyRingGrantRequest{{
			Shard:          shard,
			MinEpoch:       1,
			MaxEpoch:       env.Epoch,
			AllowedTiers:   []int{25},
			AllowedDomains: []string{"billing"},
		}},
	}, signer)
	if err != nil {
		t.Fatalf("IssueKeyRing: %v", err)
	}
	pt, ok, err := lattice.OpenWithKeyRing(&env, kr, nil)
	if err != nil || !ok {
		t.Fatalf("OpenWithKeyRing(tree blob): ok=%v err=%v", ok, err)
	}
	if string(pt) != string(fullBytes) {
		t.Fatalf("tree blob plaintext mismatch: got %q, want %q", string(pt), string(fullBytes))
	}
}
