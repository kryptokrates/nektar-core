package store

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// TestClaimPaymentAtomicCrossInterfaceAndInputConflict covers F4:
// - Duplicate txid replay rejected atomically
// - Different txid spending the same UTXO outpoint (double-spend conflict) rejected atomically
// - ReleasePaymentClaim frees both txid and outpoint cleanly on pre-delivery failure
func TestClaimPaymentAtomicCrossInterfaceAndInputConflict(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Concurrent race on identical txid: exactly 1 goroutine wins!
	const workers = 12
	var wins atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			if err := db.ClaimPaymentAtomic("tx-pay-1", []string{"prevtx:0", "prevtx:1"}); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 ClaimPaymentAtomic winner, got %d", wins.Load())
	}

	// Second txid attempting to reuse outpoint "prevtx:1" must fail with ErrPaymentClaimConflict!
	if err := db.ClaimPaymentAtomic("tx-pay-2", []string{"other:0", "prevtx:1"}); !errors.Is(err, ErrPaymentClaimConflict) {
		t.Fatalf("expected ErrPaymentClaimConflict on overlapping outpoint, got %v", err)
	}

	// Releasing tx-pay-1 frees both txid and outpoints.
	if err := db.ReleasePaymentClaim("tx-pay-1"); err != nil {
		t.Fatalf("ReleasePaymentClaim: %v", err)
	}
	if err := db.ClaimPaymentAtomic("tx-pay-2", []string{"prevtx:1"}); err != nil {
		t.Fatalf("expected claim to succeed after release, got %v", err)
	}
}

// TestAtomicDailySpend covers F15 atomic UTC-day KV accumulation under concurrency.
func TestAtomicDailySpend(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// 10 concurrent AddDailySpend(100) must total exactly 1000!
	var wg sync.WaitGroup
	wg.Add(10)
	for range 10 {
		go func() {
			defer wg.Done()
			if _, err := db.AddDailySpend("test_daily", 100); err != nil {
				t.Errorf("AddDailySpend: %v", err)
			}
		}()
	}
	wg.Wait()
	got, err := db.DailySpend("test_daily")
	if err != nil || got != 1000 {
		t.Fatalf("expected exact daily spend 1000, got %d err=%v", got, err)
	}
}

// TestForgetFragmentWipesKeyedMeta covers F18.
func TestForgetFragmentWipesKeyedMeta(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// F18: ForgetFragment must zero out keyed_meta along with plaintext!
	if _, _, err := db.AppendFragment(FragmentRecord{
		Shard:      "sec",
		HDP:        "hdp1",
		Leaf:       "leaf1",
		Data:       []byte("top secret key material"),
		KeyedMeta:  []byte(`{"ciphertext":"deadbeef"}`),
		Provenance: []byte(`{"test":true}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.RunRepoTx(func(rtx *RepoTx) error { return rtx.ForgetFragmentRow("sec", 1) }); err != nil {
		t.Fatalf("ForgetFragmentRow: %v", err)
	}
	frag, err := db.GetFragment("sec", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !frag.Forgotten || len(frag.Data) != 0 || len(frag.KeyedMeta) != 0 {
		t.Fatalf("expected ForgetFragment to clear data & keyed_meta, got forgotten=%v data=%q keyedMeta=%q", frag.Forgotten, string(frag.Data), string(frag.KeyedMeta))
	}
}
