package bstack

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lightwebinc/borg/enforce"
)

type memEpochFloorStore struct {
	floors map[string]int64
}

func (m *memEpochFloorStore) LoadEpochFloor(groupID string) (int64, bool, error) {
	v, ok := m.floors[groupID]
	return v, ok, nil
}

func (m *memEpochFloorStore) SaveEpochFloor(groupID string, epoch int64) error {
	m.floors[groupID] = epoch
	return nil
}

func TestBorgEpochGuard_MonotonicRollbackMaxAgeAndStaleFailClosed(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	store := &memEpochFloorStore{floors: map[string]int64{}}

	guard := NewBorgEpochGuard(BorgEpochGuardPolicy{
		MaxEpochAge:    30 * 24 * time.Hour,
		FreshTTL:       30 * time.Second,
		MaxStaleWindow: 10 * time.Minute,
		NowFn:          func() time.Time { return now },
	}, store)

	// 1. Advancing epoch 1 -> 2 -> 3 persists monotonic high-water mark.
	if err := guard.ObserveAndValidateEpoch("ops-team", 2, now.Add(-2*time.Hour)); err != nil {
		t.Fatalf("observe epoch 2: %v", err)
	}
	if err := guard.ObserveAndValidateEpoch("ops-team", 3, now.Add(-1*time.Hour)); err != nil {
		t.Fatalf("observe epoch 3: %v", err)
	}
	if got := guard.HighWaterMark("ops-team"); got != 3 {
		t.Fatalf("expected HWM=3, got %d", got)
	}

	// 2. Compromised relay offering old epoch 2 (where removed teammate had access) MUST be rejected.
	if err := guard.ObserveAndValidateEpoch("ops-team", 2, now.Add(-1*time.Hour)); !errors.Is(err, ErrBorgEpochRollback) {
		t.Fatalf("expected ErrBorgEpochRollback on epoch 2 after 3, got %v", err)
	}

	// 3. New guard instance sharing persistent floor store still rejects rollback to epoch 2.
	restarted := NewBorgEpochGuard(BorgEpochGuardPolicy{
		NowFn: func() time.Time { return now },
	}, store)
	if err := restarted.ObserveAndValidateEpoch("ops-team", 2, now.Add(-1*time.Hour)); !errors.Is(err, ErrBorgEpochRollback) {
		t.Fatalf("expected persisted ErrBorgEpochRollback after restart, got %v", err)
	}

	// 4. Stagnant epoch key older than 30 days MUST be rejected.
	if err := guard.ObserveAndValidateEpoch("ops-team", 4, now.Add(-31*24*time.Hour)); !errors.Is(err, ErrBorgEpochExpired) {
		t.Fatalf("expected ErrBorgEpochExpired on 31-day-old epoch, got %v", err)
	}

	// 5. Permission fresh cache (30s) + bounded stale grace (10m) + fail-closed after 10m + immediate halt eviction.
	ctx := context.Background()
	calls := 0
	liveOK := func(context.Context) (*enforce.Verdict, error) {
		calls++
		return &enforce.Verdict{Allow: true}, nil
	}
	if v, err := guard.CheckPermissionGuarded(ctx, "ops-team", "02aabb", "write", liveOK); err != nil || !v.Allow {
		t.Fatalf("initial live check failed: (%+v, %v)", v, err)
	}
	// Within 30s FreshTTL: cached without calling liveCheck.
	now = now.Add(20 * time.Second)
	if v, err := guard.CheckPermissionGuarded(ctx, "ops-team", "02aabb", "write", liveOK); err != nil || !v.Allow || calls != 1 {
		t.Fatalf("expected cached verdict within FreshTTL (calls=%d): (%+v, %v)", calls, v, err)
	}
	// Past FreshTTL (2m) with transient network outage: allowed within 10m MaxStaleWindow.
	now = now.Add(2 * time.Minute)
	transientErr := func(context.Context) (*enforce.Verdict, error) {
		return nil, errors.New("dial tcp: connection refused")
	}
	if v, err := guard.CheckPermissionGuarded(ctx, "ops-team", "02aabb", "write", transientErr); err != nil || !v.Allow {
		t.Fatalf("expected stale grace within 10m: (%+v, %v)", v, err)
	}
	// Past 10m MaxStaleWindow: MUST fail closed with ErrBorgStaleTimeout.
	now = now.Add(11 * time.Minute)
	if _, err := guard.CheckPermissionGuarded(ctx, "ops-team", "02aabb", "write", transientErr); !errors.Is(err, ErrBorgStaleTimeout) {
		t.Fatalf("expected ErrBorgStaleTimeout after 10m outage, got %v", err)
	}

	// Re-populate cache, then test halted org -> MUST fail closed immediately even inside MaxStaleWindow.
	if _, err := guard.CheckPermissionGuarded(ctx, "ops-team", "02aabb", "write", liveOK); err != nil {
		t.Fatalf("re-populate cache: %v", err)
	}
	now = now.Add(45 * time.Second)
	haltedErr := func(context.Context) (*enforce.Verdict, error) {
		return &enforce.Verdict{Allow: false, Reason: "org halted"}, errors.New("org halted")
	}
	if _, err := guard.CheckPermissionGuarded(ctx, "ops-team", "02aabb", "write", haltedErr); !errors.Is(err, ErrBorgOrgHalted) {
		t.Fatalf("expected immediate ErrBorgOrgHalted on halted org, got %v", err)
	}
}
