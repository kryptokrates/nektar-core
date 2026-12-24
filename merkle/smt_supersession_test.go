package merkle

import (
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

func TestSupersessionSMTDomainSeparationAndProofs(t *testing.T) {
	oldLeaf := core.DSHA256([]byte("fragment-old"))
	newLeaf := core.DSHA256([]byte("fragment-new"))
	key := core.ComputeSupersessionKey(oldLeaf)

	revTree := NewSparseMerkleTree()
	supTree := NewSupersessionSparseMerkleTree()
	if revTree.RootHex() == supTree.RootHex() {
		t.Fatal("revocation and supersession empty SMT roots must be domain-separated")
	}

	// Non-inclusion proof on a NON-EMPTY supersession SMT carries domain-tagged siblings
	// and must fail verification under the revocation SMT domain.
	otherKey := core.ComputeSupersessionKey(core.DSHA256([]byte("other-fragment")))
	otherVal := core.ComputeSupersessionValue(SupersessionStatusForgotten, nil)
	supTree.Update(otherKey, otherVal)
	revTree.Update(otherKey, otherVal)
	absentProof := supTree.Prove(key)
	if absentProof.Included {
		t.Fatal("expected non-inclusion proof for absent key")
	}
	if err := VerifySupersessionSMTProof(absentProof, supTree.RootHex()); err != nil {
		t.Fatalf("VerifySupersessionSMTProof(absent): %v", err)
	}
	if err := VerifySMTProof(absentProof, revTree.RootHex()); err == nil {
		t.Fatal("cross-domain non-empty SMT proof replay must fail")
	}

	// Update with superseded + contradicted status bitmask.
	val := core.ComputeSupersessionValue(SupersessionStatusSuperseded|SupersessionStatusContradicted, newLeaf)
	supTree.Update(key, val)
	revTree.Update(key, val)
	incProof := supTree.Prove(key)
	if !incProof.Included {
		t.Fatal("expected inclusion proof after update")
	}
	if err := VerifySupersessionSMTProof(incProof, supTree.RootHex()); err != nil {
		t.Fatalf("VerifySupersessionSMTProof(included): %v", err)
	}
	if err := VerifySMTProof(incProof, revTree.RootHex()); err == nil {
		t.Fatal("included supersession proof must not verify against revocation SMT")
	}
	status, _, err := DecodeSupersessionStatus(incProof)
	if err != nil || status != (SupersessionStatusSuperseded|SupersessionStatusContradicted) {
		t.Fatalf("unexpected decoded status=%d err=%v", status, err)
	}
}
