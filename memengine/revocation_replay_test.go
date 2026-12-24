package memengine

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
)

func TestRevocationSMTReplaysFromFragmentsAfterWipingKV(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := store.Open(filepath.Join(tmp, "rev.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: filepath.Join(tmp, "chain")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = port.Close() }()

	svc1, err := New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	keyID := "02deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	wantRoot, err := svc1.RevokeKey(ctx, keyID, "test-compromise")
	if err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if !svc1.IsKeyRevoked(keyID) {
		t.Fatal("expected key revoked before KV wipe")
	}

	// Confirm zero mutable revocation KV shadow entries were written.
	for _, k := range []string{"revocation_smt_entries_v1", "revocation_meta_v1"} {
		if _, ok, _ := db.GetKV(k); ok {
			t.Fatalf("unexpected mutable KV shadow key %q written", k)
		}
	}

	svc2, err := New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	if got := svc2.RevocationSMTRoot(); got != wantRoot {
		t.Fatalf("RevocationSMTRoot after KV wipe = %s, want %s", got, wantRoot)
	}
	if !svc2.IsKeyRevoked(keyID) {
		t.Fatal("expected key STILL revoked after pure __revocations__ fragment replay")
	}
}
