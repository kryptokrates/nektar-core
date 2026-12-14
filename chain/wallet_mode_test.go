package chain

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

func startMockDesktopWallet(t *testing.T, network string) (*httptest.Server, string) {
	t.Helper()
	eng, err := nwallet.Open(nwallet.Config{
		Dir:           t.TempDir(),
		InMemoryStore: true,
		Mainnet:       network == "mainnet",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	idHex := eng.IdentityPubHex()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/getNetwork":
			_ = json.NewEncoder(w).Encode(map[string]any{"network": network})
		case "/getPublicKey":
			_ = json.NewEncoder(w).Encode(map[string]any{"publicKey": idHex})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, idHex
}

func TestWalletModeAutoStickyAndFallback(t *testing.T) {
	ctx := context.Background()

	// 1. Fresh dir + live BSV Desktop on matching network -> auto picks "client" and creates ZERO wallet/ dir.
	desktopSrv, wantID := startMockDesktopWallet(t, "testnet")
	clientDir := t.TempDir()
	p, err := Open(ctx, Config{
		Network:       "testnet",
		DataDir:       clientDir,
		WalletMode:    "auto",
		WalletWireURL: desktopSrv.URL,
	})
	if err != nil {
		t.Fatalf("Open(auto with desktop): %v", err)
	}
	if p.WalletMode() != "client" {
		t.Fatalf("expected WalletMode=client, got %q", p.WalletMode())
	}
	if p.IdentityPubHex() != wantID {
		t.Fatalf("expected identityPub=%s, got %s", wantID, p.IdentityPubHex())
	}
	if _, statErr := os.Stat(filepath.Join(clientDir, "wallet")); !os.IsNotExist(statErr) {
		t.Fatalf("expected zero wallet/ directory in client mode, stat err=%v", statErr)
	}
	_ = p.Close()

	// 2. Reopen the SAME sticky client dir when BSV Desktop is offline -> MUST fail closed (never silently create embedded wallet!).
	desktopSrv.Close()
	if p2, err := Open(ctx, Config{
		Network:       "testnet",
		DataDir:       clientDir,
		WalletMode:    "auto",
		WalletWireURL: desktopSrv.URL,
	}); err == nil {
		_ = p2.Close()
		t.Fatalf("expected sticky client dir to fail closed when BSV Desktop is offline, but opened with mode=%s", p2.WalletMode())
	}
	if _, statErr := os.Stat(filepath.Join(clientDir, "wallet")); !os.IsNotExist(statErr) {
		t.Fatalf("expected failed sticky client reopen NOT to create wallet/ dir")
	}

	// 3. Fresh dir + BSV Desktop offline -> auto falls back cleanly to "embedded" and persists sticky marker.
	embDir := t.TempDir()
	p3, err := Open(ctx, Config{
		Network:       "testnet",
		DataDir:       embDir,
		WalletMode:    "auto",
		WalletWireURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("Open(auto offline fallback): %v", err)
	}
	if p3.WalletMode() != "embedded" {
		t.Fatalf("expected WalletMode=embedded, got %q", p3.WalletMode())
	}
	embID := p3.IdentityPubHex()
	_ = p3.Close()

	// 4. Reopen sticky embedded dir when a live BSV Desktop IS now running -> MUST stay "embedded" (never flip identity keys!).
	desktopSrv2, _ := startMockDesktopWallet(t, "testnet")
	p4, err := Open(ctx, Config{
		Network:       "testnet",
		DataDir:       embDir,
		WalletMode:    "auto",
		WalletWireURL: desktopSrv2.URL,
	})
	if err != nil {
		t.Fatalf("Open(auto sticky embedded): %v", err)
	}
	if p4.WalletMode() != "embedded" || p4.IdentityPubHex() != embID {
		t.Fatalf("expected sticky embedded identity %s, got mode=%s id=%s", embID, p4.WalletMode(), p4.IdentityPubHex())
	}
	_ = p4.Close()

	// 5. Legacy pre-upgrade embedded dir (has wallet/wallet.sqlite, no wallet-mode.json) + live BSV Desktop -> stays "embedded"!
	legacyDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(legacyDir, "wallet"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "wallet", "identity.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	mode, sticky, skipPersist, err := resolveWalletMode(ctx, legacyDir, "testnet", "auto", desktopSrv2.URL)
	if err != nil || mode != "embedded" || !sticky || skipPersist {
		t.Fatalf("legacy embedded dir resolution = (%q, %v, %v, %v), want (embedded, true, false, nil)", mode, sticky, skipPersist, err)
	}

	// 6. Transient cross-network BSV Desktop (:3321 on main while opening testnet) -> falls back to embedded WITHOUT poisoning wallet-mode.json!
	desktopMain, _ := startMockDesktopWallet(t, "main")
	freshTestDir := t.TempDir()
	modeCross, stickyCross, skipCross, errCross := resolveWalletMode(ctx, freshTestDir, "testnet", "auto", desktopMain.URL)
	if errCross != nil || modeCross != "embedded" || stickyCross || !skipCross {
		t.Fatalf("cross-network desktop resolution = (%q, %v, %v, %v), want (embedded, false, true, nil)", modeCross, stickyCross, skipCross, errCross)
	}
}

func TestBRC100NamingConformanceAndRuntimeSignerSwitch(t *testing.T) {
	// 1. BRC-100 naming rules (bsvblockchain.com/docs/standards/brc-100):
	//    lowercase letters, digits, single spaces only; 5-300 chars; no hyphens; not "default";
	//    must not start with "p " or "admin", must not end with " basket".
	brcNameRe := regexp.MustCompile(`^[a-z0-9]+( [a-z0-9]+)*$`)
	baskets := append([]string(nil), nwallet.AllAssetBaskets...)
	baskets = append(baskets, nwallet.BasketTombstone, NektarWalletProfile.FundBasket)
	for _, b := range baskets {
		if len(b) < 5 || len(b) > 300 || !brcNameRe.MatchString(b) {
			t.Errorf("basket %q violates BRC-100 naming rules", b)
		}
		if b == "default" || strings.HasPrefix(b, "p ") || strings.HasPrefix(b, "admin") || strings.HasSuffix(b, " basket") {
			t.Errorf("basket %q uses reserved BRC-100 name", b)
		}
	}
	if !strings.Contains(Originator, ".") || strings.Contains(Originator, "://") {
		t.Errorf("Originator %q must be a canonical DNS hostname (e.g. nektar.run)", Originator)
	}

	// 2. Runtime AttachClientSigner / DetachClientSigner switches signing cleanly between embedded and BRC-100 desktop.
	ctx := context.Background()
	p, err := Open(ctx, Config{
		Network:    "testnet",
		DataDir:    t.TempDir(),
		WalletMode: "embedded",
	})
	if err != nil {
		t.Fatalf("Open(embedded): %v", err)
	}
	defer func() { _ = p.Close() }()

	embPub := p.IdentityPubHex()
	desktopTest, desktopPub := startMockDesktopWallet(t, "testnet")
	desktopMain, _ := startMockDesktopWallet(t, "mainnet")

	// Cross-network desktop MUST fail closed and keep embedded signer intact.
	if _, err := p.AttachClientSigner(ctx, desktopMain.URL); err == nil {
		t.Fatalf("expected AttachClientSigner to reject mainnet desktop on testnet node")
	}
	if p.WalletMode() != "embedded" || p.IdentityPubHex() != embPub {
		t.Fatalf("failed attach mutated wallet state: mode=%q pub=%s", p.WalletMode(), p.IdentityPubHex())
	}

	// Matching testnet desktop switches active signer + pins identity pubkey live!
	gotPub, err := p.AttachClientSigner(ctx, desktopTest.URL)
	if err != nil {
		t.Fatalf("AttachClientSigner(testnet): %v", err)
	}
	if gotPub != desktopPub || p.WalletMode() != "client" || p.IdentityPubHex() != desktopPub || p.Engine() != nil || !p.IsIdentityPinned() {
		t.Fatalf("expected pinned client signer active (pub=%s), got mode=%q pub=%s engineNil=%v pinned=%v", desktopPub, p.WalletMode(), p.IdentityPubHex(), p.Engine() == nil, p.IsIdentityPinned())
	}

	// Switching BSV Desktop to a DIFFERENT testnet identity key MUST fail closed (ErrIdentityKeyMismatch).
	desktopOther, _ := startMockDesktopWallet(t, "testnet")
	if _, err := p.AttachClientSigner(ctx, desktopOther.URL); !errors.Is(err, ErrIdentityKeyMismatch) {
		t.Fatalf("expected ErrIdentityKeyMismatch when attaching second desktop key, got: %v", err)
	}

	// Detach refuses to silently revert a pinned BSV Desktop workspace back to a different embedded identity key.
	if p.DetachClientSigner() {
		t.Fatalf("expected DetachClientSigner to refuse silent fallback on pinned BSV Desktop workspace")
	}
	if p.WalletMode() != "client" || p.IdentityPubHex() != desktopPub || p.Engine() != nil {
		t.Fatalf("expected pinned client identity to remain intact, got mode=%q pub=%s engineNil=%v", p.WalletMode(), p.IdentityPubHex(), p.Engine() == nil)
	}
}
