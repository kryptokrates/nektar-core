package buildinfo

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

func TestVerifyChecksumsWithKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("0123456789abcdef  nektar-linux-amd64.tar.gz\n")
	sig := ed25519.Sign(priv, payload)
	sigHex := []byte(hex.EncodeToString(sig) + "  SHA256SUMS\n")

	if err := VerifyChecksumsWithKey(pub, payload, sigHex); err != nil {
		t.Fatalf("expected valid hex signature: %v", err)
	}
	if err := VerifyChecksumsWithKey(pub, payload, sig); err != nil {
		t.Fatalf("expected valid raw signature: %v", err)
	}
	if err := VerifyChecksumsWithKey(pub, append([]byte("tampered"), payload...), sigHex); err == nil {
		t.Fatal("expected tampered payload to fail signature verification")
	}
	if err := VerifyChecksumsWithKey(pub, payload, nil); !errors.Is(err, ErrMissingReleaseSignature) {
		t.Fatalf("expected ErrMissingReleaseSignature, got %v", err)
	}
}
