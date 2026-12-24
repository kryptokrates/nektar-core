package protocol

import (
	"errors"
	"testing"
)

func TestNetworkProfileIsolationAndMigration(t *testing.T) {
	base := t.TempDir()

	// 1. Deterministic Dual-Port & Subdir mapping.
	mainSpec := SpecForNetwork("main")
	testSpec := SpecForNetwork("test")
	if mainSpec.DefaultHTTPPort != 18420 || mainSpec.Subdir != "main" || !mainSpec.IsMainnet || mainSpec.WIFPrefix != 0x80 {
		t.Fatalf("unexpected main spec: %+v", mainSpec)
	}
	if testSpec.DefaultHTTPPort != 18430 || testSpec.Subdir != "test" || testSpec.IsMainnet || testSpec.WIFPrefix != 0xef {
		t.Fatalf("unexpected test spec: %+v", testSpec)
	}
	if !NetworksCompatible("test", "testnet") || !NetworksCompatible("main", "mainnet") || NetworksCompatible("main", "test") {
		t.Fatal("unexpected NetworksCompatible semantics")
	}

	// 1b. Fresh profile with no active-profile.json and no env defaults to BSV Mainnet ("main").
	t.Setenv("NEKTAR_NETWORK", "")
	if got := ResolveEffectiveNetwork("", base); got != "main" {
		t.Fatalf("expected fresh profile default to be main, got %q", got)
	}

	// 2. ActiveProfile atomic persistence & reboot stickiness.
	if err := WriteActiveProfile(base, ActiveProfile{Network: "testnet"}); err != nil {
		t.Fatalf("WriteActiveProfile: %v", err)
	}
	if got := ResolveEffectiveNetwork("", base); got != "testnet" {
		t.Fatalf("expected reboot-sticky testnet profile, got %q", got)
	}
	if err := WriteActiveProfile(base, ActiveProfile{Network: "main"}); err != nil {
		t.Fatalf("WriteActiveProfile: %v", err)
	}
	if got := ResolveEffectiveNetwork("", base); got != "main" {
		t.Fatalf("expected reboot-sticky main profile, got %q", got)
	}
	if got := ResolveEffectiveNetwork("test", base); got != "testnet" {
		t.Fatalf("expected explicit flag override to testnet, got %q", got)
	}

	// 3. Hard DataDir NETWORK sentinel rejects cross-network reuse.
	mainDir := ProfileDataDir(base, "main")
	if err := VerifyOrInitDataDirSentinel(mainDir, "main"); err != nil {
		t.Fatalf("init main sentinel: %v", err)
	}
	if err := VerifyOrInitDataDirSentinel(mainDir, "test"); !errors.Is(err, ErrCrossNetworkDataDir) {
		t.Fatalf("expected ErrCrossNetworkDataDir, got %v", err)
	}
}
