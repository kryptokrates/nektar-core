package wallet

import (
	"context"
	"encoding/base64"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	brc100 "github.com/bsv-blockchain/go-sdk/wallet"
	bcpushdrop "github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/testchain"
)

type countingTipTracker struct {
	tip atomic.Uint32
}

func (c *countingTipTracker) IsValidRootForHeight(context.Context, *chainhash.Hash, uint32) (bool, error) {
	return true, nil
}

func (c *countingTipTracker) CurrentHeight(context.Context) (uint32, error) {
	return c.tip.Load(), nil
}

type countingProofBroadcaster struct {
	proofCalls atomic.Int32
}

func (c *countingProofBroadcaster) Name() string { return "counting-proof" }

func (c *countingProofBroadcaster) Broadcast(context.Context, *transaction.Transaction) error {
	return nil
}

func (c *countingProofBroadcaster) Proof(context.Context, string) (*transaction.MerklePath, uint32, bool, error) {
	c.proofCalls.Add(1)
	return nil, 0, false, nil
}

func TestMonitorTipGatedCheckForProofsSkipsUnchangedTip(t *testing.T) {
	ctx := context.Background()
	tracker := &countingTipTracker{}
	tracker.tip.Store(978086)
	bcast := &countingProofBroadcaster{}

	eng, err := Open(Config{
		Dir:           t.TempDir(),
		InMemoryStore: false,
		Tracker:       tracker,
		Broadcaster:   bcast,
	})
	if err != nil {
		t.Fatalf("wallet.Open: %v", err)
	}
	defer eng.Close()

	// Seed two unproven transactions directly in wallet_txs.
	for _, txid := range []string{
		"1111111111111111111111111111111111111111111111111111111111111111",
		"2222222222222222222222222222222222222222222222222222222222222222",
	} {
		if _, err := eng.sqlDB.ExecContext(ctx,
			`INSERT INTO wallet_txs (reference, txid, status, description, created_at, updated_at) VALUES (?, ?, ?, 'test', 1, 1)`,
			"ref-"+txid[:8], txid, StatusUnproven,
		); err != nil {
			t.Fatalf("insert unproven tx: %v", err)
		}
	}

	mon := eng.Monitor()
	if _, err := mon.CheckForProofs(ctx); err != nil {
		t.Fatalf("CheckForProofs #1: %v", err)
	}
	if got := bcast.proofCalls.Load(); got != 2 {
		t.Fatalf("expected 2 proof lookups on first check, got %d", got)
	}

	// Second call at the SAME tip height MUST make 0 proof lookups!
	if _, err := mon.CheckForProofs(ctx); err != nil {
		t.Fatalf("CheckForProofs #2: %v", err)
	}
	if got := bcast.proofCalls.Load(); got != 2 {
		t.Fatalf("expected tip-gated CheckForProofs to make 0 lookups at unchanged tip, got total=%d", got)
	}

	// Advancing tip to 978087 unlocks fresh proof lookups.
	tracker.tip.Store(978087)
	if _, err := mon.CheckForProofs(ctx); err != nil {
		t.Fatalf("CheckForProofs #3: %v", err)
	}
	if got := bcast.proofCalls.Load(); got != 4 {
		t.Fatalf("expected 2 fresh proof lookups after tip advance, got total=%d", got)
	}

	// Closing and reopening the wallet at the SAME tip (978087) MUST still make 0 proof lookups
	// because last_checked_tip is persisted in wallet_txs!
	dir := eng.cfg.Dir
	_ = eng.Close()
	eng2, err := Open(Config{
		Dir:           dir,
		InMemoryStore: false,
		Tracker:       tracker,
		Broadcaster:   bcast,
	})
	if err != nil {
		t.Fatalf("reopen wallet: %v", err)
	}
	defer eng2.Close()
	if _, err := eng2.Monitor().CheckForProofs(ctx); err != nil {
		t.Fatalf("reopened CheckForProofs: %v", err)
	}
	if got := bcast.proofCalls.Load(); got != 4 {
		t.Fatalf("expected 0 proof lookups after reopen at unchanged tip 978087, got total=%d", got)
	}
}

func TestEngineMarkNoSendSubmittedPromotesToUnproven(t *testing.T) {
	ctx := context.Background()
	eng, err := Open(Config{
		Dir:           t.TempDir(),
		InMemoryStore: false,
	})
	if err != nil {
		t.Fatalf("wallet.Open: %v", err)
	}
	defer eng.Close()

	txidNoSend := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	txidCompleted := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := eng.sqlDB.ExecContext(ctx,
		`INSERT INTO wallet_txs (reference, txid, status, description, created_at, updated_at) VALUES (?, ?, ?, 'nosend', 1, 1), (?, ?, ?, 'completed', 1, 1)`,
		"ref-ns", txidNoSend, StatusNoSend,
		"ref-done", txidCompleted, StatusCompleted,
	); err != nil {
		t.Fatalf("seed wallet_txs: %v", err)
	}

	if err := eng.MarkNoSendSubmitted(ctx, txidNoSend); err != nil {
		t.Fatalf("MarkNoSendSubmitted: %v", err)
	}
	if err := eng.MarkNoSendSubmitted(ctx, txidCompleted); err != nil {
		t.Fatalf("MarkNoSendSubmitted completed: %v", err)
	}

	var stNoSend, stCompleted string
	if err := eng.sqlDB.QueryRowContext(ctx, `SELECT status FROM wallet_txs WHERE txid = ?`, txidNoSend).Scan(&stNoSend); err != nil {
		t.Fatal(err)
	}
	if err := eng.sqlDB.QueryRowContext(ctx, `SELECT status FROM wallet_txs WHERE txid = ?`, txidCompleted).Scan(&stCompleted); err != nil {
		t.Fatal(err)
	}
	if stNoSend != StatusUnproven {
		t.Fatalf("expected nosend tx promoted to %q, got %q", StatusUnproven, stNoSend)
	}
	if stCompleted != StatusCompleted {
		t.Fatalf("expected completed tx unchanged (%q), got %q", StatusCompleted, stCompleted)
	}
}

func TestInternalizeActionZeroConfDoesZeroNetworkProofLookups(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)
	var tcMu sync.Mutex
	bcast := &countingProofBroadcaster{}

	sender := newTestEngine(t, tc, &tcMu, t.TempDir(), nil)
	defer sender.Close()
	seedTestEngine(t, tc, &tcMu, sender, 2)

	receiver, err := Open(Config{
		Dir:         t.TempDir(),
		Tracker:     tc,
		Broadcaster: bcast,
	})
	if err != nil {
		t.Fatalf("open receiver: %v", err)
	}
	defer receiver.Close()

	// Build a real 0-conf BRC-29 payment (NoSend so it is NOT mined on testchain,
	// forcing tx.MerklePath == nil during receiver.InternalizeAction!).
	payRes, err := sender.Send(ctx, SendArgs{
		ToIdentityKey: receiver.IdentityPubHex(),
		Satoshis:      500,
		Description:   "0-conf test payment",
		NoSend:        true,
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	senderPub, err := ec.PublicKeyFromString(sender.IdentityPubHex())
	if err != nil {
		t.Fatalf("senderPub: %v", err)
	}
	preRaw, err := base64.StdEncoding.DecodeString(payRes.DerivationPrefix)
	if err != nil {
		t.Fatalf("decode prefix: %v", err)
	}
	sufRaw, err := base64.StdEncoding.DecodeString(payRes.DerivationSuffix)
	if err != nil {
		t.Fatalf("decode suffix: %v", err)
	}
	beforeCalls := bcast.proofCalls.Load()
	if _, err := receiver.InternalizeAction(ctx, brc100.InternalizeActionArgs{
		Tx:          payRes.BEEF,
		Description: "receive 0-conf",
		Outputs: []brc100.InternalizeOutput{{
			OutputIndex: payRes.OutputIndex,
			Protocol:    brc100.InternalizeProtocolWalletPayment,
			PaymentRemittance: &brc100.Payment{
				DerivationPrefix:  preRaw,
				DerivationSuffix:  sufRaw,
				SenderIdentityKey: senderPub,
			},
		}},
	}, ""); err != nil {
		t.Fatalf("InternalizeAction 0-conf: %v", err)
	}
	if afterCalls := bcast.proofCalls.Load(); afterCalls != beforeCalls {
		t.Fatalf("expected 0 remote proof lookups during 0-conf InternalizeAction, got %d", afterCalls-beforeCalls)
	}
}

func TestSweepIncludeAndRevokeCarriers(t *testing.T) {
	ctx := context.Background()
	tc := testchain.New(1)
	var tcMu sync.Mutex
	eng := newTestEngine(t, tc, &tcMu, t.TempDir(), nil)
	defer eng.Close()
	seedTestEngine(t, tc, &tcMu, eng, 1)

	deriv := bcpushdrop.Derivation{
		Protocol: brc100.Protocol{SecurityLevel: brc100.SecurityLevelEveryApp, Protocol: "nektar"},
		KeyID:    "record",
	}
	carrierLock100, err := deriv.Lock(ctx, eng, "", [][]byte{[]byte{'n', 'k', 0x02}, {0x01}}, false)
	if err != nil {
		t.Fatalf("carrierLock100: %v", err)
	}
	carrierLock1, err := deriv.Lock(ctx, eng, "", [][]byte{[]byte{'n', 'k', 0x02}, {0x02}}, false)
	if err != nil {
		t.Fatalf("carrierLock1: %v", err)
	}

	// Mint real on-chain PushDrop carrier funding slots into BasketCarriers via CreateAction (validated by testchain!).
	if _, err := eng.CreateAction(ctx, brc100.CreateActionArgs{
		Description: "mint nk02 carrier slots",
		Outputs: []brc100.CreateActionOutput{
			{LockingScript: []byte(*carrierLock100), Satoshis: 100, Basket: BasketCarriers, OutputDescription: "100-sat carrier"},
			{LockingScript: []byte(*carrierLock1), Satoshis: 1, Basket: BasketCarriers, OutputDescription: "1-sat carrier"},
		},
	}, ""); err != nil {
		t.Fatalf("CreateAction carriers: %v", err)
	}

	// Drain to an external address with IncludeCarriers=true -> must spend default + 100-sat carrier,
	// leaving the 1-sat carrier unspent in BasketCarriers!
	ext, err := Open(Config{Dir: t.TempDir(), Tracker: tc})
	if err != nil {
		t.Fatalf("open ext: %v", err)
	}
	defer ext.Close()

	res, err := eng.Sweep(ctx, SweepArgs{
		ToAddress:       ext.FundAddress(),
		IncludeCarriers: true,
		OverrideGuard:   true,
	})
	if err != nil {
		t.Fatalf("Sweep(IncludeCarriers): %v", err)
	}
	if res.InputsSwept < 2 {
		t.Fatalf("expected IncludeCarriers sweep to spend default + 100-sat carrier (>=2 inputs), got %d", res.InputsSwept)
	}
	// Verify exactly one 1-sat carrier output remains spendable in BasketCarriers.
	rem, err := eng.ListOutputs(ctx, brc100.ListOutputsArgs{Basket: BasketCarriers}, "")
	if err != nil {
		t.Fatalf("ListOutputs(carriers): %v", err)
	}
	if len(rem.Outputs) != 1 || rem.Outputs[0].Satoshis != 1 {
		t.Fatalf("expected exactly one 1-sat carrier left after IncludeCarriers sweep, got %+v", rem.Outputs)
	}

	// Re-fund wallet and sweep with RevokeCarriers=true (Paper 009 §3 kill-switch) -> spends even the 1-sat carrier!
	seedTestEngine(t, tc, &tcMu, eng, 1)
	res2, err := eng.Sweep(ctx, SweepArgs{
		ToAddress:      ext.FundAddress(),
		RevokeCarriers: true,
		OverrideGuard:  true,
	})
	if err != nil {
		t.Fatalf("Sweep(RevokeCarriers): %v", err)
	}
	if res2.InputsSwept < 2 {
		t.Fatalf("expected RevokeCarriers kill-switch sweep to spend fuel + 1-sat carrier (>=2 inputs), got %d", res2.InputsSwept)
	}
	rem2, err := eng.ListOutputs(ctx, brc100.ListOutputsArgs{Basket: BasketCarriers}, "")
	if err != nil {
		t.Fatalf("ListOutputs(carriers) after revoke: %v", err)
	}
	if len(rem2.Outputs) != 0 {
		t.Fatalf("expected 0 carriers left after RevokeCarriers kill-switch sweep, got %d", len(rem2.Outputs))
	}
}
