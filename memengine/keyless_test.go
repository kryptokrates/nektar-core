package memengine

import (
	"context"
	"testing"

	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/store"
)

type stubRemoteSigner struct{}

func (stubRemoteSigner) IdentityPubHex() string { return "02" + "00" }
func (stubRemoteSigner) SigningPubKeyHex(context.Context) (string, error) {
	return "02" + "00", nil
}
func (stubRemoteSigner) SignDigest(context.Context, []byte) (string, string, error) {
	return "", "0200", nil
}

func TestNewKeylessRejectsLockedVaultAndHoldsNoMasterKey(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	// 1. KeyRing carrying tier 80 (Locked Vault) MUST be rejected.
	lvKR := &lattice.KeyRing{
		Scope: lattice.KeyRingScope{
			Grants: []lattice.ClearanceGrantScope{{Shard: "main", AllowedTiers: []int{0, 25, 80}}},
		},
	}
	if _, err := NewKeyless(db, nil, lvKR, stubRemoteSigner{}, Config{}); err == nil {
		t.Fatal("SECURITY FAILURE: NewKeyless accepted a Locked Vault (tier 80) grant!")
	}

	// 2. Bounded Public + Working Memory KeyRing succeeds with zero master key.
	wmKR := &lattice.KeyRing{
		Scope: lattice.KeyRingScope{
			Grants: []lattice.ClearanceGrantScope{{Shard: "main", AllowedTiers: []int{0, 25}}},
		},
	}
	svc, err := NewKeyless(db, nil, wmKR, stubRemoteSigner{}, Config{})
	if err != nil {
		t.Fatalf("NewKeyless Working Memory: %v", err)
	}
	if svc.HasMasterKey() {
		t.Fatal("keyless Service must report HasMasterKey() == false")
	}
	if svc.CustodyMode() != CustodyKeylessBroker {
		t.Fatalf("expected CustodyKeylessBroker, got %q", svc.CustodyMode())
	}
	if svc.port != nil || svc.lattice != nil {
		t.Fatal("keyless Service must hold nil port and nil master lattice manager")
	}
}
