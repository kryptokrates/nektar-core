package wallet_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/kryptokrates/nektar-core/wallet"
)

func openSeededSharedEngine(t *testing.T, tc *testchain.Chain, seed bool) *wallet.Engine {
	t.Helper()
	eng, err := wallet.Open(wallet.Config{
		Dir:           t.TempDir(),
		InMemoryStore: false,
		Mainnet:       false,
		Originator:    "nektar.run",
		Tracker:       tc,
		Broadcast: func(_ context.Context, tx *transaction.Transaction) error {
			if sErr := tc.Send(tx); sErr != nil {
				return sErr
			}
			if mp, _, ok := tc.Proof(tx.TxID().String()); ok {
				tx.MerklePath = mp
			}
			return nil
		},
		ProofLookup: func(_ context.Context, txid string) (*transaction.MerklePath, uint32, bool, error) {
			mp, h, ok := tc.Proof(txid)
			return mp, h, ok, nil
		},
	})
	if err != nil {
		t.Fatalf("wallet.Open: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	if seed {
		startH := tc.Height()
		if _, err := tc.Generate(testchain.Maturity+5, eng.FundAddress()); err != nil {
			t.Fatalf("tc.Generate: %v", err)
		}
		tip := tc.Height()
		for _, txid := range tc.Txids() {
			mp, h, ok := tc.Proof(txid)
			if !ok || h <= startH || h+testchain.Maturity > tip {
				continue
			}
			cb := tc.Tx(txid)
			if cb != nil && len(cb.Outputs) > 0 && cb.Outputs[0].LockingScript.String() == eng.FundScript().String() {
				if err := eng.SeedCoinbaseOutputCtx(context.Background(), cb, 0, mp); err != nil {
					t.Fatalf("SeedCoinbaseOutputCtx: %v", err)
				}
			}
		}
		if _, err := eng.AbsorbFundingBasket(context.Background()); err != nil {
			t.Fatalf("AbsorbFundingBasket: %v", err)
		}
	}
	return eng
}

func TestBRC100LightBSVWireWalletTopUpWithdrawAndContextKeys(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)

	desktopEng := openSeededSharedEngine(t, tc, true)
	nektarEng := openSeededSharedEngine(t, tc, false)

	// 1. Non-loopback plain HTTP wallet URL must fail closed via wirewallet.ErrNotLoopback.
	if _, err := nektarEng.ConnectBRC100Wallet(ctx, "http://192.168.1.44:3321"); !errors.Is(err, wirewallet.ErrNotLoopback) {
		t.Fatalf("SECURITY FAILURE: expected wirewallet.ErrNotLoopback on non-loopback plain HTTP, got %v", err)
	}

	// 2. Serve desktopEng over LightBSV wirewallet.Serve and connect nektarEng to it.
	wireSrv := httptest.NewServer(desktopEng.WireHandler())
	defer wireSrv.Close()

	st, err := nektarEng.ConnectBRC100Wallet(ctx, wireSrv.URL)
	if err != nil {
		t.Fatalf("ConnectBRC100Wallet(wirewallet): %v", err)
	}
	if !st.Configured || !st.Reachable || st.Transport != "wirewallet" || st.IdentityPub != desktopEng.IdentityPubHex() {
		t.Fatalf("unexpected BRC-100 peer status: %+v", st)
	}
	if gotSaved := nektarEng.SavedBRC100WalletURL(); gotSaved != strings.TrimRight(wireSrv.URL, "/") {
		t.Fatalf("expected persisted wallet URL %q, got %q", wireSrv.URL, gotSaved)
	}

	// 3. TopUpFromBRC100 uses bcommon/walletfund.Pay + SPV ImportBEEF to move 25,000 sats from desktopEng into nektarEng!
	topup, err := nektarEng.TopUpFromBRC100(ctx, "", 25_000, "Fund Nektar from wirewallet")
	if err != nil {
		t.Fatalf("TopUpFromBRC100: %v", err)
	}
	if !topup.OK || topup.Pending || topup.Satoshis != 25_000 || topup.TxID == "" {
		t.Fatalf("unexpected TopUpFromBRC100 result: %+v", topup)
	}
	balAfterTopup, err := nektarEng.Balance(ctx)
	if err != nil {
		t.Fatalf("Balance after topup: %v", err)
	}
	if balAfterTopup.SpendableSats != 25_000 || balAfterTopup.FundingSats != 25_000 {
		t.Fatalf("expected 25,000 spendable/funding sats after topup, got %+v", balAfterTopup)
	}

	// 4. WithdrawToBRC100 sends 9,000 sats back via BRC-29 and calls bcommon/walletfund.Remit (InternalizeAction) on desktopEng!
	desktopBefore, _ := desktopEng.Balance(ctx)
	withdraw, err := nektarEng.WithdrawToBRC100(ctx, "", 9_000, "Return unused pool sats")
	if err != nil {
		t.Fatalf("WithdrawToBRC100: %v", err)
	}
	if !withdraw.OK || !withdraw.Remitted || withdraw.Satoshis != 9_000 || withdraw.PeerIdentityPub != desktopEng.IdentityPubHex() {
		t.Fatalf("expected Remitted=true on WithdrawToBRC100, got %+v", withdraw)
	}
	desktopAfter, _ := desktopEng.Balance(ctx)
	if desktopAfter.InternalizedSats != desktopBefore.InternalizedSats+9_000 || desktopAfter.InternalizedActionCount != desktopBefore.InternalizedActionCount+1 {
		t.Fatalf("expected desktopEng to internalize +9,000 BRC-29 sats via walletfund.Remit, before=%+v after=%+v", desktopBefore, desktopAfter)
	}

	// 5. Unlinkable Per-Space Context Keys (bcommon/contextkey): deterministic, unlinkable across Spaces, zero private key in JSON.
	ckPersonal1, err := nektarEng.DeriveSpaceContextKey(ctx, "personal")
	if err != nil {
		t.Fatalf("DeriveSpaceContextKey(personal): %v", err)
	}
	ckPersonal2, err := nektarEng.DeriveSpaceContextKey(ctx, "personal")
	if err != nil {
		t.Fatalf("DeriveSpaceContextKey(personal #2): %v", err)
	}
	ckWork, err := nektarEng.DeriveSpaceContextKey(ctx, "project/nektar")
	if err != nil {
		t.Fatalf("DeriveSpaceContextKey(project/nektar): %v", err)
	}
	if ckPersonal1.PublicKey != ckPersonal2.PublicKey {
		t.Fatalf("context key must be deterministic: %s != %s", ckPersonal1.PublicKey, ckPersonal2.PublicKey)
	}
	if ckPersonal1.PublicKey == ckWork.PublicKey || ckPersonal1.PublicKey == nektarEng.IdentityPubHex() {
		t.Fatalf("context keys must be unlinkable across spaces and root identity: personal=%s work=%s root=%s", ckPersonal1.PublicKey, ckWork.PublicKey, nektarEng.IdentityPubHex())
	}
	if ckWork.Label != "nektar/space/project/nektar" || len(ckWork.BorgPrincipalPub) != 66 {
		t.Fatalf("unexpected context key metadata: %+v", ckWork)
	}
	rawJSON, _ := json.Marshal(ckWork)
	if strings.Contains(strings.ToLower(string(rawJSON)), "private") {
		t.Fatalf("context key JSON must never expose private key fields: %s", string(rawJSON))
	}

	// 6. LightBSVConnections report + DisconnectBRC100Wallet.
	rep := nektarEng.LightBSVConnections(ctx, false)
	if rep.ExternalWallet == nil || !rep.ExternalWallet.Reachable || len(rep.Protocols) != 3 || rep.BorgPrincipalPub == "" {
		t.Fatalf("unexpected LightBSVConnections report: %+v", rep)
	}
	if err := nektarEng.DisconnectBRC100Wallet(); err != nil {
		t.Fatalf("DisconnectBRC100Wallet: %v", err)
	}
	if nektarEng.SavedBRC100WalletURL() != "" {
		t.Fatalf("expected empty SavedBRC100WalletURL after disconnect, got %q", nektarEng.SavedBRC100WalletURL())
	}
}

func TestBRC100JSONWalletDesktopSubstrateProbe(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)
	eng := openSeededSharedEngine(t, tc, false)

	var gotOrigin, gotOriginator string
	var sawNoEmptyProtocolOnIdentity bool
	mockDesktop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOrigin = r.Header.Get("Origin")
		gotOriginator = r.Header.Get("Originator")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/getPublicKey":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			_, hasProto := body["protocolID"]
			sawNoEmptyProtocolOnIdentity = !hasProto
			_, _ = w.Write([]byte(`{"publicKey":"` + eng.IdentityPubHex() + `"}`))
		case "/isAuthenticated":
			_, _ = w.Write([]byte(`{"authenticated":true}`))
		case "/getNetwork":
			_, _ = w.Write([]byte(`{"network":"testnet"}`))
		case "/getVersion":
			_, _ = w.Write([]byte(`{"version":"bsv-desktop-3.3.1"}`))
		case "/getHeight":
			_, _ = w.Write([]byte(`{"height":106}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockDesktop.Close()

	st, err := eng.ConnectBRC100Wallet(ctx, "json+"+mockDesktop.URL)
	if err != nil {
		t.Fatalf("ConnectBRC100Wallet(json+http): %v", err)
	}
	if !st.Reachable || st.Transport != "jsonwallet" || st.Version != "bsv-desktop-3.3.1" || st.Height != 106 {
		t.Fatalf("unexpected jsonwallet desktop probe status: %+v", st)
	}
	if gotOrigin != "http://nektar.run" || gotOriginator != "nektar.run" || !sawNoEmptyProtocolOnIdentity {
		t.Fatalf("expected bcommon/jsonwallet Origin+Originator+reshape rules, got origin=%q originator=%q reshaped=%v", gotOrigin, gotOriginator, sawNoEmptyProtocolOnIdentity)
	}
}
