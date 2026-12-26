package lattice

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"
)

func TestBranchSubtreeGrantKeylessReadAndAppendIsolation(t *testing.T) {
	ctx := context.Background()
	issuerPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	issuerPubHex := hex.EncodeToString(issuerPriv.PubKey().Compressed())

	mgr := NewManager(func(_ context.Context, shard string, _ uint64) ([32]byte, error) {
		var seed [32]byte
		copy(seed[:], core.SHA256([]byte("master-root:"+shard)))
		return seed, nil
	})

	sealAt := func(branchPath string, level int, msg string) *SealedEnvelope {
		var cid [32]byte
		copy(cid[:], core.SHA256([]byte(msg)))
		env, _, sErr := mgr.SealFragmentGGM(ctx, GGMSealInput{
			Shard:       "eng",
			Level:       level,
			Domain:      DefaultDomain,
			SealContext: SealContext{BranchPath: branchPath},
			ContentID:   cid,
			Plaintext:   []byte(msg),
		})
		if sErr != nil {
			t.Fatalf("SealFragmentGGM(%q, lvl=%d): %v", branchPath, level, sErr)
		}
		return env
	}

	envUnbranched := sealAt("", 25, "root unbranched note")
	envAncestor := sealAt("projects", 25, "ancestor projects note")
	envTargetRoot := sealAt("projects/nektar", 25, "delegated branch root note")
	envTargetChild := sealAt("projects/nektar/auth/jwt", 25, "delegated deep descendant note")
	envSibling := sealAt("projects/other/billing", 25, "sibling branch note")
	envLockedVaultInSubtree := sealAt("projects/nektar/vault-secret", 80, "locked vault secret inside delegated branch")

	// Issue a KeyRing delegated strictly to subtree "projects/nektar" for Public(0) + WorkingMemory(25).
	kr, err := mgr.IssueKeyRing(ctx, KeyRingRequest{
		PrincipalPubHex: issuerPubHex,
		IssuedAt:        1700000000,
		Grants: []KeyRingGrantRequest{{
			Shard:           "eng",
			MinEpoch:        1,
			MaxEpoch:        1,
			AllowedTiers:    []int{0, 25},
			AllowedDomains:  []string{DefaultDomain},
			AllowedBranches: []string{"projects/nektar"},
		}},
	}, func(digest32 []byte) (string, string, error) {
		sig, sErr := issuerPriv.Sign(digest32)
		if sErr != nil {
			return "", "", sErr
		}
		return hex.EncodeToString(sig.Serialize()), issuerPubHex, nil
	})
	if err != nil {
		t.Fatalf("IssueKeyRing with AllowedBranches: %v", err)
	}

	// 1. Keyless OpenWithKeyRing (ZERO Manager / master key!) MUST unlock target branch + descendants.
	for _, tc := range []struct {
		name string
		env  *SealedEnvelope
		want string
	}{
		{"branch-root", envTargetRoot, "delegated branch root note"},
		{"branch-descendant", envTargetChild, "delegated deep descendant note"},
	} {
		pt, ok, oErr := OpenWithKeyRing(tc.env, kr, nil)
		if oErr != nil || !ok || !bytes.Equal(pt, []byte(tc.want)) {
			t.Fatalf("%s: expected keyless decrypt %q, got ok=%v pt=%q err=%v", tc.name, tc.want, ok, pt, oErr)
		}
	}

	// 2. Ancestor, unbranched root, sibling branch, and Vault Access Level (80) MUST all fail closed!
	for _, bad := range []struct {
		name string
		env  *SealedEnvelope
	}{
		{"unbranched-root", envUnbranched},
		{"ancestor", envAncestor},
		{"sibling", envSibling},
		{"locked-vault-in-subtree", envLockedVaultInSubtree},
	} {
		pt, ok, _ := OpenWithKeyRing(bad.env, kr, nil)
		if ok || len(pt) > 0 {
			t.Fatalf("SECURITY FAILURE: branch KeyRing unlocked out-of-scope %s: %q", bad.name, pt)
		}
	}

	// 3. Adversarial grant-path forgery: rewriting BranchGrants[0].BranchPath to "projects" MUST fail closed!
	forgedKR := *kr
	forgedKR.Grants = append([]ClearanceGrant(nil), kr.Grants...)
	forgedKR.Grants[0].BranchGrants = append([]BranchSubtreeGrant(nil), kr.Grants[0].BranchGrants...)
	forgedKR.Grants[0].BranchGrants[0].BranchPath = "projects"
	if pt, ok, fErr := OpenWithKeyRing(envAncestor, &forgedKR, nil); ok || len(pt) > 0 || fErr == nil {
		t.Fatalf("SECURITY FAILURE: forged BranchPath bypassed HD branch key check (ok=%v err=%v)", ok, fErr)
	}

	// 4. Scoped sub-branch append key derivation: k_branch signs valid child nodes under "projects/nektar"
	//    while matching P_branch, without ever exposing k_root.
	var rootCC [32]byte
	copy(rootCC[:], core.SHA256([]byte("append-cc")))
	rootPrivHex := hex.EncodeToString(issuerPriv.Serialize())
	branchPrivHex, branchPubHex, branchCC, err := core.DeriveBranchPathPriv(rootPrivHex, rootCC, []string{"projects", "nektar"})
	if err != nil {
		t.Fatalf("DeriveBranchPathPriv: %v", err)
	}
	wantBranchPub, _, err := core.DeriveBranchPathPub(issuerPubHex, rootCC, []string{"projects", "nektar"})
	if err != nil || branchPubHex != wantBranchPub {
		t.Fatalf("branch pub mismatch: priv->%s vs pub->%s (err=%v)", branchPubHex, wantBranchPub, err)
	}
	childPrivHex, childPubHex, _, err := core.DeriveBranchPathPriv(branchPrivHex, branchCC, []string{"auth", "jwt"})
	if err != nil {
		t.Fatalf("child DeriveBranchPathPriv: %v", err)
	}
	wantChildPub, _, err := core.DeriveBranchPathPub(issuerPubHex, rootCC, []string{"projects", "nektar", "auth", "jwt"})
	if err != nil || childPubHex != wantChildPub {
		t.Fatalf("isomorphic HD path mismatch: %s != %s", childPubHex, wantChildPub)
	}
	msgDig := core.DSHA256([]byte("child-edge"))
	sigBytes, signerPub, err := core.SignDigestWithBranchPriv(childPrivHex, msgDig)
	if err != nil || signerPub != wantChildPub || core.FastVerifyStrictBytes(wantChildPub, sigBytes, msgDig) != nil {
		t.Fatalf("expected valid child sub-branch signature, err=%v", err)
	}
	// Attempting to verify that signature against sibling or ancestor pubkey MUST fail!
	sibPub, _, _ := core.DeriveBranchPathPub(issuerPubHex, rootCC, []string{"projects", "other"})
	if core.FastVerifyStrictBytes(sibPub, sigBytes, msgDig) == nil {
		t.Fatal("SECURITY FAILURE: sub-branch append key verified against sibling branch pubkey")
	}
}
