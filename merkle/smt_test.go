package merkle

import (
	"crypto/sha256"
	"testing"
)

func TestSparseMerkleTreeInclusionAndNonInclusion(t *testing.T) {
	smt := NewSparseMerkleTree()
	emptyRoot := smt.RootHex()
	if emptyRoot != DefaultEmptySMTRootHex() {
		t.Fatalf("empty SMT root mismatch: got %s want %s", emptyRoot, DefaultEmptySMTRootHex())
	}

	k1 := sha256.Sum256([]byte("pubkey-1"))
	k2 := sha256.Sum256([]byte("pubkey-2"))
	kUnrevoked := sha256.Sum256([]byte("pubkey-active"))
	v1 := sha256.Sum256([]byte("revoked-epoch-1"))
	v2 := sha256.Sum256([]byte("revoked-epoch-2"))

	// Non-inclusion proof on empty tree succeeds!
	pEmpty := smt.Prove(kUnrevoked)
	if pEmpty.Included {
		t.Fatal("expected non-inclusion on empty tree")
	}
	if err := VerifySMTProof(pEmpty, emptyRoot); err != nil {
		t.Fatalf("VerifySMTProof(empty non-inclusion): %v", err)
	}

	// Revoke k1 and k2 -> inclusion proofs pass for k1/k2, non-inclusion passes for kUnrevoked!
	smt.Update(k1, v1)
	smt.Update(k2, v2)
	root := smt.RootHex()
	if root == emptyRoot {
		t.Fatal("root did not change after updates")
	}

	p1 := smt.Prove(k1)
	if !p1.Included {
		t.Fatal("expected k1 Included=true")
	}
	if err := VerifySMTProof(p1, root); err != nil {
		t.Fatalf("VerifySMTProof(k1 inclusion): %v", err)
	}

	pActive := smt.Prove(kUnrevoked)
	if pActive.Included {
		t.Fatal("expected kUnrevoked Included=false")
	}
	if err := VerifySMTProof(pActive, root); err != nil {
		t.Fatalf("VerifySMTProof(kUnrevoked non-inclusion): %v", err)
	}

	// Fake non-inclusion for actually-revoked k1 MUST fail against root!
	fakeNonInc := *p1
	fakeNonInc.Included = false
	fakeNonInc.ValueHex = ""
	if err := VerifySMTProof(&fakeNonInc, root); err == nil {
		t.Fatal("accepted fake non-inclusion proof for revoked key k1!")
	}
}
