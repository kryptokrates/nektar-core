package wallet

import (
	"bytes"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/protocol"
)

func TestRecoverySplit2Of3AndCrossNetworkGuard(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	seed := priv.Serialize()
	shares, err := SplitRecoverySeed(seed, 2, 3, "main")
	if err != nil {
		t.Fatalf("SplitRecoverySeed: %v", err)
	}
	if len(shares) != 3 {
		t.Fatalf("expected 3 shares, got %d", len(shares))
	}

	// Any 2 shares reconstruct the exact 32-byte key.
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		got, err := CombineRecoverySeed([]string{shares[pair[0]], shares[pair[1]]}, "main")
		if err != nil {
			t.Fatalf("CombineRecoverySeed(%v): %v", pair, err)
		}
		if !bytes.Equal(got, seed) {
			t.Fatalf("reconstructed seed mismatch for pair %v", pair)
		}
	}

	// Single share fails threshold check.
	if _, err := CombineRecoverySeed([]string{shares[0]}, "main"); err == nil {
		t.Fatal("expected 1 share to fail 2-of-3 threshold")
	}

	// Cross-network restore ("test" vs "main" shares) MUST fail closed with ErrCrossNetworkWIF!
	if _, err := CombineRecoverySeed([]string{shares[0], shares[2]}, "testnet"); !errors.Is(err, protocol.ErrCrossNetworkWIF) {
		t.Fatalf("expected ErrCrossNetworkWIF on cross-network share combine, got %v", err)
	}

	// WIF network byte guard.
	mainWIF := EncodeWIFForNetwork(priv, true)
	testWIF := EncodeWIFForNetwork(priv, false)
	if _, err := ParseWIFForNetwork(mainWIF, false); !errors.Is(err, protocol.ErrCrossNetworkWIF) {
		t.Fatalf("expected ErrCrossNetworkWIF importing main WIF into testnet, got %v", err)
	}
	if _, err := ParseWIFForNetwork(testWIF, true); !errors.Is(err, protocol.ErrCrossNetworkWIF) {
		t.Fatalf("expected ErrCrossNetworkWIF importing test WIF into mainnet, got %v", err)
	}
}
