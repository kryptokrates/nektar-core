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
func (stubRemoteSigner) SealFragment(_ context.Context, in lattice.GGMSealInput) (*lattice.SealedEnvelope, error) {
	return &lattice.SealedEnvelope{Shard: in.Shard, Level: in.Level, Epoch: 1, Domain: in.Domain}, nil
}
func (stubRemoteSigner) ComputeTierHMAC(context.Context, string, uint64, int, []byte) (string, error) {
	return "0000000000000000000000000000000000000000000000000000000000000000", nil
}
func (stubRemoteSigner) BuildManifest(_ context.Context, shard string, epoch uint64) (*lattice.Manifest, error) {
	return &lattice.Manifest{Shard: shard, Epoch: epoch}, nil
}

func TestNewKeylessRejectsLockedVaultAndHoldsNoMasterKey(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	// 1. KeyRing carrying tier 80 (Vault Access Level) MUST be rejected.
	lvKR := &lattice.KeyRing{
		Scope: lattice.KeyRingScope{
			Grants: []lattice.ClearanceGrantScope{{Shard: "main", AllowedTiers: []int{0, 25, 80}}},
		},
	}
	if _, err := NewKeyless(db, nil, lvKR, stubRemoteSigner{}, Config{}); err == nil {
		t.Fatal("SECURITY FAILURE: NewKeyless accepted a Vault Access Level (tier 80) grant!")
	}

	// 2. Bounded Public + Context KeyRing succeeds with zero master key.
	wmKR := &lattice.KeyRing{
		Scope: lattice.KeyRingScope{
			Grants: []lattice.ClearanceGrantScope{{Shard: "main", AllowedTiers: []int{0, 25}}},
		},
	}
	svc, err := NewKeyless(db, nil, wmKR, stubRemoteSigner{}, Config{})
	if err != nil {
		t.Fatalf("NewKeyless Context: %v", err)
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

	// 3. openLatticeEnvelope refuses Vault Access Level (tier 80) unconditionally in keyless mode.
	if _, err := svc.openLatticeEnvelope(context.Background(), &lattice.SealedEnvelope{Shard: "main", Epoch: 1, Level: 80}, openPlaintextOpts{
		principal: ownerPrincipal(),
	}); err == nil {
		t.Fatal("SECURITY FAILURE: keyless openLatticeEnvelope allowed Vault Access Level 80!")
	}
}
