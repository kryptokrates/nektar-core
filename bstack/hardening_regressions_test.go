package bstack

import (
	"context"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

// TestResolveBsecretURIRejectsUserinfoLoopbackBypass verifies H-06:
// BSECRET_SERVE_URL containing `http://127.0.0.1:8250@evil.tld` MUST be rejected
// instead of passing a naive string-prefix loopback check.
func TestResolveBsecretURIRejectsUserinfoLoopbackBypass(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	w, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BSECRET_SERVE_URL", "http://127.0.0.1:8250@evil.example")
	_, err = ResolveBsecretURI(context.Background(), memKV{}, w, nil, "bsecret://llm/nonexistent")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "loopback") {
		t.Fatalf("H-06 REGRESSION: expected strict loopback rejection for userinfo spoof URL, got err=%v", err)
	}
}
