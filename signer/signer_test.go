package signer

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/ipc"
	"github.com/kryptokrates/nektar-core/lattice"
)

type stubBackend struct {
	idPub   string
	signPub string
}

func (s *stubBackend) IdentityPubHex() string { return s.idPub }
func (s *stubBackend) SigningPubKeyHex(context.Context) (string, error) {
	return s.signPub, nil
}
func (s *stubBackend) SignDigest(context.Context, []byte) (string, string, error) {
	return "deadbeef", s.signPub, nil
}
func (s *stubBackend) MintKeyRing(_ context.Context, req lattice.KeyRingRequest) (*lattice.KeyRing, error) {
	return &lattice.KeyRing{IssuerPubHex: s.signPub, Scope: lattice.KeyRingScope{ExpiresAt: req.ExpiresAt}}, nil
}
func (s *stubBackend) UnlockLockedVaultItem(context.Context, string, int64) ([]byte, error) {
	return []byte("top-secret-item"), nil
}

func TestOSKeySealProviderRoundTrip(t *testing.T) {
	prov, err := NewOSKeySealProvider(t.TempDir())
	if err != nil {
		t.Fatalf("NewOSKeySealProvider: %v", err)
	}
	pt := []byte("nektar-master-seed-test")
	purpose := []byte("wallet-master")
	ct, err := prov.Seal(purpose, pt)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Equal(ct, pt) {
		t.Fatal("sealed blob leaked plaintext")
	}
	got, err := prov.Unseal(purpose, ct)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("Unseal mismatch: got=%q err=%v", got, err)
	}
	if _, err := prov.Unseal([]byte("wrong-purpose"), ct); err == nil {
		t.Fatal("unsealing with wrong purpose entropy must fail")
	}
}

func TestBrokerLockedVaultRequiresOperatorColdSig(t *testing.T) {
	opPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	opPub := opPriv.PubKey().ToDERHex()
	seal, _ := NewOSKeySealProvider(t.TempDir())
	b, err := NewBroker(Config{
		Backend:        &stubBackend{idPub: opPub, signPub: opPub},
		Seal:           seal,
		OperatorPubHex: opPub,
	})
	if err != nil {
		t.Fatal(err)
	}
	var pol ipc.PeerPolicy
	var ep string
	if runtime.GOOS == "windows" {
		sid, sErr := ipc.CurrentUserSID()
		if sErr != nil {
			t.Fatal(sErr)
		}
		pol.AllowedSIDs = []string{sid}
		ep = fmt.Sprintf(`\\.\pipe\nektar-signer-test-%d`, time.Now().UnixNano())
	} else {
		ep = t.TempDir() + "/signer.sock"
	}
	ln, err := ipc.Listen(ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	srv := ipc.NewHTTPServer(pol, b.Handler())
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close(); _ = ln.Close() }()
	cli := ipc.DialHTTPClient(ep, 3*time.Second)

	postJSON := func(path string, body any) int {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://nektar-signer"+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		resp, dErr := cli.Do(req)
		if dErr != nil {
			t.Fatal(dErr)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Working Memory (tier 25) succeeds without cold operator signature.
	wmReq := lattice.KeyRingRequest{Grants: []lattice.KeyRingGrantRequest{{Shard: "main", AllowedTiers: []int{0, 25}, MinEpoch: 1, MaxEpoch: 2}}}
	if code := postJSON("/signer/v1/mint-keyring", MintKeyRingRequest{Request: wmReq}); code != http.StatusOK {
		t.Fatalf("expected 200 for Working Memory grant, got %d", code)
	}

	// 2. Locked Vault (tier 80) MUST return 403 without cold operator signature.
	lvReq := lattice.KeyRingRequest{Grants: []lattice.KeyRingGrantRequest{{Shard: "main", AllowedTiers: []int{80}, MinEpoch: 1, MaxEpoch: 2}}}
	if code := postJSON("/signer/v1/mint-keyring", MintKeyRingRequest{Request: lvReq}); code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: expected 403 for unsigned Locked Vault grant, got %d", code)
	}

	// 3. Locked Vault grant WITH valid cold operator signature succeeds.
	dig := MintLockedVaultApprovalDigest(lvReq, "n-1")
	sig, sErr := opPriv.Sign(dig)
	if sErr != nil {
		t.Fatal(sErr)
	}
	if code := postJSON("/signer/v1/mint-keyring", MintKeyRingRequest{Request: lvReq, Nonce: "n-1", OperatorSigHex: hex.EncodeToString(sig.Serialize())}); code != http.StatusOK {
		t.Fatalf("expected 200 for cold-signed Locked Vault grant, got %d", code)
	}

	// 4. Single-item unlock MUST fail 403 without valid cold operator signature.
	if code := postJSON("/signer/v1/unlock-locked-vault", UnlockItemRequest{Shard: "main", Seq: 7, Nonce: "u-1"}); code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: expected 403 for unsigned unlock, got %d", code)
	}
}
