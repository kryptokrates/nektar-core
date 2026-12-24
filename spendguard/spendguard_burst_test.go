package spendguard

import (
	"errors"
	"testing"
	"time"
)

func TestSpendGuardTokenBucketBurstAllows50Parallel(t *testing.T) {
	cur := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	var events []SpendAuditEvent
	sg := NewSpendGuard(SpendGuardOpts{
		MaxFeeSatsPerTx: 2000,
		MaxSpendSatsDay: 100_000,
		MinInterval:     2 * time.Second,
		Burst:           50,
		Now:             func() time.Time { return cur },
	})
	defer sg.Close()
	sg.SetAuditHook(func(ev SpendAuditEvent) {
		events = append(events, ev)
	})

	for i := range 50 {
		resID, err := sg.Reserve(10, 50)
		if err != nil {
			t.Fatalf("burst call %d failed unexpectedly: %v", i, err)
		}
		if err := sg.CommitReservation(resID, "", 10, 50); err != nil {
			t.Fatalf("commit call %d failed: %v", i, err)
		}
	}
	if _, err := sg.Reserve(10, 50); !errors.Is(err, ErrMinInterval) {
		t.Fatalf("expected 51st instant call to hit ErrMinInterval, got %v", err)
	}
	cur = cur.Add(2 * time.Second)
	if _, err := sg.Reserve(10, 50); err != nil {
		t.Fatalf("expected refilled token after 2s, got %v", err)
	}
	if len(events) == 0 {
		t.Fatal("expected SpendAuditEvent callbacks emitted")
	}
}
