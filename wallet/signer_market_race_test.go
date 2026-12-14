package wallet

import (
	"context"
	"sync"
	"testing"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

func TestMarketSignerProtoWalletIsolatedFromEngineClose(t *testing.T) {
	ctx := context.Background()
	eng, err := Open(Config{InMemoryStore: true})
	if err != nil {
		t.Fatalf("wallet.Open: %v", err)
	}
	signer := eng.MarketSigner()
	if signer == nil {
		t.Fatal("expected non-nil MarketSigner")
	}

	proto := sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar bbox race"}
	cpSelf := sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf}

	pw0, err := signer.ProtoWallet()
	if err != nil {
		t.Fatalf("ProtoWallet: %v", err)
	}
	enc, err := pw0.Encrypt(ctx, sdkwallet.EncryptArgs{
		EncryptionArgs: sdkwallet.EncryptionArgs{
			ProtocolID:   proto,
			KeyID:        "race-1",
			Counterparty: cpSelf,
		},
		Plaintext: []byte("verifiable memory payload"),
	}, "nektar.run")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pw, pErr := signer.ProtoWallet()
			if pErr != nil {
				errCh <- pErr
				return
			}
			for range 10 {
				ctCopy := append([]byte(nil), enc.Ciphertext...)
				dec, dErr := pw.Decrypt(ctx, sdkwallet.DecryptArgs{
					EncryptionArgs: sdkwallet.EncryptionArgs{
						ProtocolID:   proto,
						KeyID:        "race-1",
						Counterparty: cpSelf,
					},
					Ciphertext: ctCopy,
				}, "nektar.run")
				if dErr != nil {
					errCh <- dErr
					return
				}
				if string(dec.Plaintext) != "verifiable memory payload" {
					errCh <- dErr
					return
				}
			}
		}()
	}

	// Closing Engine concurrently zeroes e.rootKey; MarketSigner & ProtoWallet clones must not race or fail.
	if err := eng.Close(); err != nil {
		t.Fatalf("eng.Close: %v", err)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent ProtoWallet.Decrypt failed: %v", e)
	}
}

func TestLoadOrCreateSealedSubWalletRoundTrip(t *testing.T) {
	ctx := context.Background()
	eng, err := Open(Config{InMemoryStore: true})
	if err != nil {
		t.Fatalf("wallet.Open: %v", err)
	}
	defer func() { _ = eng.Close() }()

	mainWal, err := eng.MarketSigner().ProtoWallet()
	if err != nil {
		t.Fatalf("ProtoWallet: %v", err)
	}
	proto := sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty, Protocol: "nektar bsecret"}

	pub1, sub1, sealed1, err := LoadOrCreateSealedSubWallet(ctx, mainWal, proto, "self-device-blogs:dev-1", "nektar.run", "")
	if err != nil {
		t.Fatalf("LoadOrCreateSealedSubWallet(create): %v", err)
	}
	if len(pub1) != 66 || sub1 == nil || sealed1 == "" {
		t.Fatalf("unexpected create result: pub=%q subNil=%v sealedLen=%d", pub1, sub1 == nil, len(sealed1))
	}

	pub2, sub2, sealed2, err := LoadOrCreateSealedSubWallet(ctx, mainWal, proto, "self-device-blogs:dev-1", "nektar.run", sealed1)
	if err != nil {
		t.Fatalf("LoadOrCreateSealedSubWallet(reload): %v", err)
	}
	if pub2 != pub1 || sub2 == nil || sealed2 != "" {
		t.Fatalf("unexpected reload result: pub2=%q want=%q subNil=%v sealed2=%q", pub2, pub1, sub2 == nil, sealed2)
	}
}
