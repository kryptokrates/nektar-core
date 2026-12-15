package chain

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

func TestPort_ClientApprovalHook_DebounceAndDeclineClassification(t *testing.T) {
	p := &Port{
		walletMode: "client",
		wireURL:    "https://127.0.0.1:2121",
	}
	p.SetWalletApprovalDebounce(25 * time.Millisecond)

	var mu sync.Mutex
	var events []WalletApprovalEvent
	p.SetWalletApprovalHook(func(ev WalletApprovalEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})

	// 1. Fast auto-approved call (<25ms debounce) must NOT flicker a pending banner.
	if err := p.trackClientWalletApproval("fast anchor", 100, func() error {
		return nil
	}); err != nil {
		t.Fatalf("fast call unexpected err: %v", err)
	}
	mu.Lock()
	if len(events) != 0 {
		t.Fatalf("expected 0 events for fast auto-approved call, got %d: %+v", len(events), events)
	}
	mu.Unlock()

	// 2. Slow call (>25ms) emits pending while waiting, shows up in PendingWalletApprovals, then emits approved and clears.
	release := make(chan struct{})
	seenPending := make(chan struct{}, 1)
	p.SetWalletApprovalHook(func(ev WalletApprovalEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
		if ev.State == "pending" {
			select {
			case seenPending <- struct{}{}:
			default:
			}
		}
	})
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- p.trackClientWalletApproval("Seal on Bitcoin", 500, func() error {
			<-release
			return nil
		})
	}()
	select {
	case <-seenPending:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pending approval event")
	}
	pending := p.PendingWalletApprovals()
	if len(pending) != 1 || pending[0].Action != "Seal on Bitcoin" || pending[0].Satoshis != 500 {
		t.Fatalf("unexpected PendingWalletApprovals: %+v", pending)
	}
	close(release)
	if err := <-doneCh; err != nil {
		t.Fatalf("slow call unexpected err: %v", err)
	}
	if rem := p.PendingWalletApprovals(); len(rem) != 0 {
		t.Fatalf("expected PendingWalletApprovals cleared after approval, got %+v", rem)
	}
	mu.Lock()
	if len(events) != 2 || events[0].State != "pending" || events[1].State != "approved" {
		t.Fatalf("expected [pending approved], got %+v", events)
	}
	events = nil
	mu.Unlock()

	// 3. Explicit user decline in BSV Desktop maps to state="declined" and IsUncertainBroadcastError == false!
	declineErr := errors.New("desktop wallet createAction: HTTP 403 ERR_USER_REJECTED: User declined spending request")
	if !nwallet.IsWalletUserDeclinedError(declineErr) {
		t.Fatal("expected IsWalletUserDeclinedError=true for ERR_USER_REJECTED")
	}
	if nwallet.IsUncertainBroadcastError(declineErr) {
		t.Fatal("explicit user decline must NOT be classified as uncertain-delivery")
	}
	_ = p.trackClientWalletApproval("Create Vault", 1000, func() error {
		time.Sleep(45 * time.Millisecond)
		return declineErr
	})
	mu.Lock()
	if len(events) != 2 || events[0].State != "pending" || events[1].State != "declined" {
		t.Fatalf("expected [pending declined], got %+v", events)
	}
	events = nil
	mu.Unlock()

	// 4. Context deadline exceeded maps to state="timeout" and IsUncertainBroadcastError == true.
	if !nwallet.IsUncertainBroadcastError(context.DeadlineExceeded) {
		t.Fatal("expected DeadlineExceeded to classify as uncertain-delivery")
	}
	_ = p.trackClientWalletApproval("Vault Spend", 300, func() error {
		time.Sleep(45 * time.Millisecond)
		return context.DeadlineExceeded
	})
	mu.Lock()
	if len(events) != 2 || events[0].State != "pending" || events[1].State != "timeout" {
		t.Fatalf("expected [pending timeout], got %+v", events)
	}
	mu.Unlock()
}
