package discovery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"

	"github.com/kryptokrates/nektar-core/chain"
)

func TestRequestStarterFuelImportsVerifiedBEEFAndFailsGracefullyWhenOffline(t *testing.T) {
	ctx := context.Background()
	shared := chain.NewSharedMemoryChain()

	funder := newSharedNodeMem(t, shared)
	funderAddr, err := funder.Chain().FundAddress()
	if err != nil {
		t.Fatalf("funder FundAddress: %v", err)
	}

	// Open a brand-new 0-sat Testnet wallet backed by funder's PoW TestTracker so full SPV ancestry verification runs!
	clientPort, err := chain.Open(ctx, chain.Config{
		Network:     "testnet",
		DataDir:     t.TempDir(),
		TestTracker: funder.Chain().Tracker(),
	})
	if err != nil {
		t.Fatalf("chain.Open(testnet): %v", err)
	}
	t.Cleanup(func() { _ = clientPort.Close() })
	if got := clientPort.BalanceSats(); got != 0 {
		t.Fatalf("expected 0 sats on fresh testnet client wallet, got %d", got)
	}

	// 1. HTTP 429 / offline fallback: returns descriptive error, never panics, balance remains 0.
	rateLimitedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"faucet subnet rate limit exceeded"}`))
	}))
	defer rateLimitedSrv.Close()

	if _, _, fErr := RequestStarterFuelFromEndpoints(ctx, clientPort, rateLimitedSrv.Client(), []string{rateLimitedSrv.URL}); fErr == nil {
		t.Fatal("expected HTTP 429 faucet to return error")
	}
	if got := clientPort.BalanceSats(); got != 0 {
		t.Fatalf("expected balance to remain 0 after 429, got %d", got)
	}

	// 2. Tampered BEEF paying someone else's address MUST fail closed!
	wrongRecipientSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		addrObj, _ := script.NewAddressFromString(funderAddr)
		lock, _ := p2pkh.Lock(addrObj)
		tx, fee, spend, bErr := funder.Chain().BuildFundedTx(ctx, []*transaction.TransactionOutput{
			{Satoshis: 2000, LockingScript: lock},
		})
		if bErr != nil {
			http.Error(w, bErr.Error(), http.StatusInternalServerError)
			return
		}
		txid, _ := funder.Chain().Broadcast(ctx, tx, fee, spend)
		beef, _ := tx.AtomicBEEF(false)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"txid":    txid,
			"sats":    2000,
			"beefHex": hex.EncodeToString(beef),
		})
	}))
	defer wrongRecipientSrv.Close()

	if _, _, fErr := RequestStarterFuelFromEndpoints(ctx, clientPort, wrongRecipientSrv.Client(), []string{wrongRecipientSrv.URL}); fErr == nil {
		t.Fatal("expected wrong-recipient faucet BEEF to be rejected fail-closed")
	}

	// 3. Valid /v1/faucet AtomicBEEF paying client's funding address -> verified & imported!
	goodFaucetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Address string `json:"address"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		addrObj, aErr := script.NewAddressFromString(body.Address)
		if aErr != nil {
			http.Error(w, aErr.Error(), http.StatusBadRequest)
			return
		}
		lock, _ := p2pkh.Lock(addrObj)
		tx, fee, spend, bErr := funder.Chain().BuildFundedTx(ctx, []*transaction.TransactionOutput{
			{Satoshis: 2000, LockingScript: lock},
		})
		if bErr != nil {
			http.Error(w, bErr.Error(), http.StatusInternalServerError)
			return
		}
		txid, bErr := funder.Chain().Broadcast(ctx, tx, fee, spend)
		if bErr != nil {
			http.Error(w, bErr.Error(), http.StatusInternalServerError)
			return
		}
		beef, _ := tx.AtomicBEEF(false)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"txid":    txid,
			"sats":    2000,
			"beefHex": hex.EncodeToString(beef),
		})
	}))
	defer goodFaucetSrv.Close()

	// Fallback chain: first endpoint 429s, second endpoint succeeds!
	txid, sats, err := RequestStarterFuelFromEndpoints(
		ctx,
		clientPort,
		goodFaucetSrv.Client(),
		[]string{rateLimitedSrv.URL, goodFaucetSrv.URL},
	)
	if err != nil || txid == "" || sats != 2000 {
		t.Fatalf("RequestStarterFuelFromEndpoints failed: txid=%q sats=%d err=%v", txid, sats, err)
	}
	if bal := clientPort.BalanceSats(); bal < 2000 {
		t.Fatalf("expected >= 2000 spendable sats imported into client wallet, got %d", bal)
	}
}
