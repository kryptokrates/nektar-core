package wallet

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/bsv-blockchain/go-sdk/wallet/serializer"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/bcommon/walletgate"
)

func TestWalletGatePolicyReceiptsAndSpendGuardHalting(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)

	var killSwitch atomic.Bool
	eng, err := Open(Config{
		Dir:           t.TempDir(),
		InMemoryStore: true,
		Tracker:       tc,
		SpendGuardCheck: func(_, _ uint64) error {
			if killSwitch.Load() {
				return errors.New("SpendGuard: kill switch engaged")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Open Engine: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	listedPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	listedPubHex := hex.EncodeToString(listedPriv.PubKey().Compressed())

	unlistedPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	unlistedPubHex := hex.EncodeToString(unlistedPriv.PubKey().Compressed())

	policyJSON := fmt.Appendf(nil, `{
		"fee_per_kb": 100,
		"fee_margin_pct": 150,
		"callers": [{
			"key": %q,
			"name": "agent-1",
			"allow": ["wallet:getPublicKey:identity", "wallet:createAction"],
			"spend_per_call": 5000,
			"spend_per_day": 10000,
			"calls_per_day": 100
		}]
	}`, listedPubHex)

	logPath := filepath.Join(t.TempDir(), "walletgate-receipts.jsonl")
	handler, _, closer, err := eng.OpenWalletGate(ctx, WalletGateOptions{
		PolicyJSON:          policyJSON,
		LogPath:             logPath,
		AllowHeaderIdentity: true,
	})
	if err != nil {
		t.Fatalf("OpenWalletGate on Windows/cross-platform: %v", err)
	}
	defer func() { _ = closer.Close() }()

	srv := httptest.NewServer(handler)
	defer srv.Close()

	// 1. Listed caller allowed wallet:getPublicKey:identity -> 200 OK.
	pkParams, err := serializer.SerializeGetPublicKeyArgs(&sdkwallet.GetPublicKeyArgs{IdentityKey: true})
	if err != nil {
		t.Fatal(err)
	}
	reqOK, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/getPublicKey", bytes.NewReader(pkParams))
	reqOK.Header.Set(HeaderWalletGateCaller, listedPubHex)
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatalf("POST /getPublicKey: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for listed caller, got %d", respOK.StatusCode)
	}

	// 2. Unlisted caller -> 403 Forbidden before wallet is touched.
	reqUnlisted, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/getPublicKey", bytes.NewReader(pkParams))
	reqUnlisted.Header.Set(HeaderWalletGateCaller, unlistedPubHex)
	respUnlisted, err := http.DefaultClient.Do(reqUnlisted)
	if err != nil {
		t.Fatal(err)
	}
	_ = respUnlisted.Body.Close()
	if respUnlisted.StatusCode == http.StatusOK {
		t.Fatal("SECURITY FAILURE: unlisted caller succeeded through walletgate.Gate")
	}

	// 3. Engage SpendGuard kill-switch -> wallet:createAction refused fail-closed by spendGuardGateDecider!
	killSwitch.Store(true)
	actParams, err := serializer.SerializeCreateActionArgs(&sdkwallet.CreateActionArgs{
		Description: "blocked remote spend",
		Outputs: []sdkwallet.CreateActionOutput{{
			LockingScript:     []byte{0x51},
			Satoshis:          500,
			OutputDescription: "test",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqHalted, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/createAction", bytes.NewReader(actParams))
	reqHalted.Header.Set(HeaderWalletGateCaller, listedPubHex)
	respHalted, err := http.DefaultClient.Do(reqHalted)
	if err != nil {
		t.Fatal(err)
	}
	_ = respHalted.Body.Close()
	if respHalted.StatusCode == http.StatusOK {
		t.Fatal("SECURITY FAILURE: createAction succeeded while SpendGuard kill-switch was engaged")
	}

	// 4. Flush & verify SHA-384 tamper-evident receipt chain via upstream walletgate.VerifyLog!
	if err := closer.Close(); err != nil {
		t.Fatalf("close receipt log: %v", err)
	}
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read receipt log: %v", err)
	}
	lines, err := walletgate.VerifyLog(bytes.NewReader(rawLog))
	if err != nil || lines < 3 {
		t.Fatalf("walletgate.VerifyLog failed: lines=%d err=%v\nlog:\n%s", lines, err, string(rawLog))
	}
}
