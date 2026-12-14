package chain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/core"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

const walletModeMarkerFile = "wallet-mode.json"

// ErrIdentityKeyMismatch is returned fail-closed when an unlocked wallet's compressed secp256k1
// identity key does not match the identity pinned to this data directory.
var ErrIdentityKeyMismatch = errors.New("chain: workspace identity key mismatch")

type walletModeMarker struct {
	Mode        string `json:"mode"`                  // "client" | "embedded"
	WireURL     string `json:"wireUrl,omitempty"`     // recorded when Mode == "client"
	Network     string `json:"network,omitempty"`     // "main" | "testnet"
	IdentityPub string `json:"identityPub,omitempty"` // pinned 33-byte compressed pubkey hex
	Handle      string `json:"handle,omitempty"`      // verified bfinger handle bound to IdentityPub
}

func validatePinnedIdentity(dir, gotPub string) error {
	m, ok := readWalletModeMarker(dir)
	if !ok || m.Mode != "client" || strings.TrimSpace(m.IdentityPub) == "" {
		return nil
	}
	want := strings.ToLower(strings.TrimSpace(m.IdentityPub))
	got := strings.ToLower(strings.TrimSpace(gotPub))
	if want == "" || got == "" || want == got {
		return nil
	}
	who := shortHexPreview(want)
	if strings.TrimSpace(m.Handle) != "" {
		who = fmt.Sprintf("%s (%s)", strings.TrimSpace(m.Handle), who)
	}
	return fmt.Errorf("%w: workspace is pinned to %s, but unlocked BSV Desktop wallet is %s — switch BSV Desktop profile or use a separate --data-dir", ErrIdentityKeyMismatch, who, shortHexPreview(got))
}

func shortHexPreview(hexStr string) string {
	s := strings.TrimSpace(hexStr)
	if len(s) <= 16 {
		return s
	}
	return s[:10] + "…" + s[len(s)-6:]
}

// resolveWalletMode turns requestedMode ("", "auto", "client", "embedded") into a concrete
// custody mode ("client" or "embedded") with sticky per-data-dir guarantees so a node never
// silently flips identity keys across restarts.
//
// Rules:
//   - "memory" / "regtest": always "embedded" (refuses explicit "client").
//   - Explicit "client" or "embedded": honored strictly.
//   - Empty (""): defaults to "embedded" so Go library callers & unit tests stay hermetic.
//   - "auto" (CLI default on testnet/main):
//     1. If <dir>/wallet-mode.json already exists, stick to its recorded mode (fail closed if
//     pinned to "client" and BSV Desktop is currently closed — never silently create a local wallet).
//     2. If legacy embedded wallet files already exist in <dir>/wallet/, stick to "embedded".
//     3. On a fresh data dir, fast-probe BSV Desktop on wireURL (<= 250ms when offline); if running,
//     unlocked, and on the matching network, choose "client" (zero local wallet); else "embedded".
func resolveWalletMode(ctx context.Context, dir, netName, requestedMode, wireURL string) (mode string, stickyFromDisk bool, skipPersist bool, err error) {
	req := strings.ToLower(strings.TrimSpace(requestedMode))
	if m, ok := readWalletModeMarker(dir); ok {
		if m.Network != "" && netName != "memory" && !core.NetworksCompatible(m.Network, netName) {
			return "", false, false, fmt.Errorf("%w: wallet-mode.json in %q is bound to %q, refused open as %q", core.ErrCrossNetworkDataDir, dir, m.Network, netName)
		}
	}
	if netName == "memory" || netName == "regtest" {
		if req == "client" {
			return "", false, false, errors.New("chain: client wallet custody is for testnet/main only")
		}
		return "embedded", false, false, nil
	}
	switch req {
	case "":
		// Honor an explicit persisted sticky mode (e.g. after `nektar up --wallet client`) so
		// restarts never silently flip custody back to embedded; default fresh dirs to embedded.
		if m, ok := readWalletModeMarker(dir); ok && (m.Mode == "client" || m.Mode == "embedded") {
			return m.Mode, true, false, nil
		}
		return "embedded", false, false, nil
	case "embedded":
		return "embedded", false, false, nil
	case "client":
		return "client", false, false, nil
	case "auto":
		// 1. Honor sticky marker from previous initialization.
		if m, ok := readWalletModeMarker(dir); ok {
			if m.Mode == "client" || m.Mode == "embedded" {
				return m.Mode, true, false, nil
			}
		}
		// 2. Preserve legacy embedded data directories (never switch an existing local wallet).
		if hasLegacyEmbeddedWallet(dir) {
			return "embedded", true, false, nil
		}
		// 3. Fresh data dir: auto-prefer BSV Desktop when listening on matching network.
		wantNet := string(sdkwallet.NetworkTestnet)
		if netName == "main" {
			wantNet = string(sdkwallet.NetworkMainnet)
		}
		probe := nwallet.ProbeDesktopWallet(ctx, wireURL)
		if probe.Available && probe.Network == wantNet && probe.IdentityPub != "" {
			return "client", false, false, nil
		}
		if probe.Available && probe.Network != "" && probe.Network != wantNet {
			// BSV Desktop is running on the other network: fall back cleanly for this session WITHOUT
			// writing a permanent sticky wallet-mode.json so switching BSV Desktop works next boot!
			return "embedded", false, true, nil
		}
		return "embedded", false, false, nil
	default:
		return "", false, false, fmt.Errorf("chain: unknown wallet mode %q (want auto, client, or embedded)", requestedMode)
	}
}

func readWalletModeMarker(dir string) (walletModeMarker, bool) {
	if strings.TrimSpace(dir) == "" {
		return walletModeMarker{}, false
	}
	raw, err := os.ReadFile(filepath.Join(dir, walletModeMarkerFile))
	if err != nil {
		return walletModeMarker{}, false
	}
	var m walletModeMarker
	if err := json.Unmarshal(raw, &m); err != nil {
		return walletModeMarker{}, false
	}
	m.Mode = strings.ToLower(strings.TrimSpace(m.Mode))
	if m.Mode == "" {
		return walletModeMarker{}, false
	}
	return m, true
}

func persistWalletModeMarker(dir, mode, wireURL, netName, identityPub, handle string) {
	if strings.TrimSpace(dir) == "" || netName == "memory" {
		return
	}
	prev, hasPrev := readWalletModeMarker(dir)
	idHex := strings.ToLower(strings.TrimSpace(identityPub))
	if idHex == "" && hasPrev {
		idHex = strings.ToLower(strings.TrimSpace(prev.IdentityPub))
	}
	hStr := strings.ToLower(strings.TrimSpace(handle))
	if hStr == "" && hasPrev && (idHex == "" || strings.EqualFold(prev.IdentityPub, idHex)) {
		hStr = strings.ToLower(strings.TrimSpace(prev.Handle))
	}
	m := walletModeMarker{
		Mode:        mode,
		Network:     netName,
		IdentityPub: idHex,
		Handle:      hStr,
	}
	if mode == "client" {
		m.WireURL = wireURL
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	_ = os.MkdirAll(dir, 0o700)
	target := filepath.Join(dir, walletModeMarkerFile)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, target)
}

func hasLegacyEmbeddedWallet(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	wDir := filepath.Join(dir, "wallet")
	for _, name := range []string{"wallet.sqlite", "identity.json"} {
		if st, err := os.Stat(filepath.Join(wDir, name)); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}
