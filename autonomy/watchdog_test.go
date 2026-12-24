package autonomy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/spendguard"
)

func TestWatchdogConsensusMTPAndHTTPDateMedianTripAndRecovery(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	offsets := map[string]time.Duration{
		"s1": 2 * time.Second,
		"s2": 3 * time.Second,
		"s3": 90 * time.Second, // single bad outlier ignored by median
	}
	makeDateSrv := func(key string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			off := offsets[key]
			mu.Unlock()
			w.Header().Set("Date", now.Add(off).Format(http.TimeFormat))
			w.WriteHeader(http.StatusOK)
		}))
	}
	s1 := makeDateSrv("s1")
	defer s1.Close()
	s2 := makeDateSrv("s2")
	defer s2.Close()
	s3 := makeDateSrv("s3")
	defer s3.Close()

	var tripped []string
	w := NewWatchdog(Config{
		Network:            "testnet",
		HTTPDateURLs:       []string{s1.URL, s2.URL, s3.URL},
		HTTPClient:         s1.Client(),
		Now:                func() time.Time { return now },
		WarnSkew:           15 * time.Second,
		TripSkew:           25 * time.Second,
		RecoverSkew:        10 * time.Second,
		RecoverConsecutive: 2,
		OnTrip:             func(reason string) { tripped = append(tripped, reason) },
	})

	// 1. Median = 3s -> healthy.
	off, err := w.CheckClockNow(context.Background())
	if err != nil {
		t.Fatalf("CheckClockNow: %v", err)
	}
	if absDuration(off-3*time.Second) > time.Second {
		t.Fatalf("expected median ~3s, got %s", off)
	}
	if st := w.Status(); !st.OK || st.ClockStatus != "ok" || st.SpendPaused {
		t.Fatalf("expected healthy status, got %+v", st)
	}

	// 2. Median = 18s -> warn, NOT paused yet.
	mu.Lock()
	offsets["s1"], offsets["s2"], offsets["s3"] = 17*time.Second, 18*time.Second, 19*time.Second
	mu.Unlock()
	_, _ = w.CheckClockNow(context.Background())
	if st := w.Status(); st.ClockStatus != "warn" || st.SpendPaused {
		t.Fatalf("expected warn without spend pause, got %+v", st)
	}

	// 3. Median = -30s -> tripped, SpendGuard.Reserve MUST fail closed!
	mu.Lock()
	offsets["s1"], offsets["s2"], offsets["s3"] = -28*time.Second, -30*time.Second, -32*time.Second
	mu.Unlock()
	_, _ = w.CheckClockNow(context.Background())
	if st := w.Status(); st.OK || !st.SpendPaused || st.ClockStatus != "tripped" {
		t.Fatalf("expected tripped status, got %+v", st)
	}
	if len(tripped) != 1 {
		t.Fatalf("expected 1 OnTrip callback, got %d", len(tripped))
	}

	sg := spendguard.NewSpendGuard(spendguard.SpendGuardOpts{MaxFeeSatsPerTx: 1000, MaxSpendSatsDay: 10000})
	sg.SetPreCheck(w.AllowAutonomousSpend)
	if _, err := sg.Reserve(10, 100); !errors.Is(err, ErrClockSkewTripped) {
		t.Fatalf("expected SpendGuard.Reserve to fail with ErrClockSkewTripped, got %v", err)
	}

	// 4. Recovery requires 2 consecutive <10s polls.
	mu.Lock()
	offsets["s1"], offsets["s2"], offsets["s3"] = 2*time.Second, 3*time.Second, 4*time.Second
	mu.Unlock()
	_, _ = w.CheckClockNow(context.Background())
	if st := w.Status(); !st.SpendPaused {
		t.Fatalf("expected still paused after 1st healthy poll (hysteresis=2), got %+v", st)
	}
	_, _ = w.CheckClockNow(context.Background())
	if st := w.Status(); !st.OK || st.SpendPaused || st.ClockStatus != "ok" {
		t.Fatalf("expected recovered after 2nd healthy poll, got %+v", st)
	}
	if resID, err := sg.Reserve(10, 100); err != nil {
		t.Fatalf("expected SpendGuard.Reserve to succeed after recovery, got %v", err)
	} else {
		sg.CancelReservation(resID)
	}
}

func TestWatchdogConsensusProbeUnreachableFallsBackToHTTPDate(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", now.Add(2*time.Second).Format(http.TimeFormat))
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	// Default HTTPClient on "main" must block loopback SSRF (127.0.0.1).
	wSSRF := NewWatchdog(Config{
		Network:      "main",
		HTTPDateURLs: []string{ts.URL},
		Now:          func() time.Time { return now },
		ConsensusTipProbe: func(_ context.Context) (uint32, uint32, error) {
			return 0, 0, errors.New("header witness unreachable")
		},
	})
	if _, err := wSSRF.CheckClockNow(context.Background()); err == nil {
		t.Fatal("expected default mainnet HTTPClient to block 127.0.0.1 loopback SSRF")
	}

	w := NewWatchdog(Config{
		Network:      "main",
		HTTPDateURLs: []string{ts.URL},
		HTTPClient:   ts.Client(),
		Now:          func() time.Time { return now },
		ConsensusTipProbe: func(_ context.Context) (uint32, uint32, error) {
			return 0, 0, errors.New("header witness unreachable")
		},
	})
	off, err := w.CheckClockNow(context.Background())
	if err != nil {
		t.Fatalf("expected HTTP Date fallback to succeed, got err=%v", err)
	}
	if absDuration(off-2*time.Second) > time.Second {
		t.Fatalf("expected ~2s offset from HTTP Date, got %s", off)
	}
	if st := w.Status(); st.ClockStatus != "degraded-http-date" || st.SpendPaused {
		t.Fatalf("expected degraded-http-date without pause, got %+v", st)
	}

	// When PoW consensus tip succeeds AND HTTP Date refines offset, status must be "ok" (not degraded).
	wHealthy := NewWatchdog(Config{
		Network:      "main",
		HTTPDateURLs: []string{ts.URL},
		HTTPClient:   ts.Client(),
		Now:          func() time.Time { return now },
		ConsensusTipProbe: func(_ context.Context) (uint32, uint32, error) {
			return uint32(now.Add(-5 * time.Minute).Unix()), uint32(now.Add(-30 * time.Minute).Unix()), nil
		},
	})
	if _, err := wHealthy.CheckClockNow(context.Background()); err != nil {
		t.Fatalf("expected healthy PoW + HTTP Date clock check, got %v", err)
	}
	if st := wHealthy.Status(); st.ClockStatus != "ok" || st.SpendPaused {
		t.Fatalf("expected ok clock status when PoW tip is healthy + HTTP Date refines offset, got %+v", st)
	}
}

func TestWatchdogSpendBreakerSlashBurstAndPeerIsolation(t *testing.T) {
	w := NewWatchdog(Config{
		Network:                 "memory",
		ConsecutiveFailures:     3,
		SlashBurstThreshold:     2,
		PeerConsecutiveFailures: 2,
		BreakerCooldown:         time.Minute,
		PeerBreakerCooldown:     time.Minute,
	})

	for range 3 {
		_ = w.ExecuteAutonomousSpend(func() error { return errors.New("broadcast failed") })
	}
	if err := w.AllowAutonomousSpend(); !errors.Is(err, ErrSpendBreakerOpen) {
		t.Fatalf("expected ErrSpendBreakerOpen after 3 consecutive failures, got %v", err)
	}
	if st := w.Status(); !st.SpendPaused || st.SpendBreakerState != "open" {
		t.Fatalf("expected open spend breaker status, got %+v", st)
	}

	w.ManualReset()
	if err := w.AllowAutonomousSpend(); err != nil {
		t.Fatalf("expected AllowAutonomousSpend nil after ManualReset, got %v", err)
	}

	w.RecordSlash("02aaaa", "dead feed 1")
	if err := w.AllowAutonomousSpend(); err != nil {
		t.Fatalf("single slash should not trip threshold=2, got %v", err)
	}
	w.RecordSlash("02bbbb", "dead feed 2")
	if err := w.AllowAutonomousSpend(); !errors.Is(err, ErrSpendBreakerOpen) {
		t.Fatalf("expected ErrSpendBreakerOpen after slash burst, got %v", err)
	}

	for range 2 {
		_ = w.ExecutePeerQuery("02badpeer", func() error { return errors.New("invalid proof") })
	}
	if err := w.AllowPeerQuery("02badpeer"); !errors.Is(err, ErrPeerBreakerOpen) {
		t.Fatalf("expected bad peer isolated, got %v", err)
	}
	if err := w.AllowPeerQuery("02goodpeer"); err != nil {
		t.Fatalf("expected good peer unaffected, got %v", err)
	}
	if st := w.Status(); len(st.IsolatedPeers) != 1 || st.IsolatedPeers[0] != "02badpeer" {
		t.Fatalf("expected isolatedPeers=[02badpeer], got %+v", st.IsolatedPeers)
	}
}

func TestWatchdogConsensusHeaderMTPSkewTripsWithoutSNTP(t *testing.T) {
	now := time.Unix(1_760_000_000, 0)
	mtpUnix := uint32(now.Add(60 * time.Second).Unix())
	w := NewWatchdog(Config{
		Network:  "main",
		TripSkew: 25 * time.Second,
		Now:      func() time.Time { return now },
		ConsensusTipProbe: func(_ context.Context) (uint32, uint32, error) {
			return mtpUnix + 60, mtpUnix, nil
		},
	})
	if _, err := w.CheckClockNow(context.Background()); err != nil {
		t.Fatalf("CheckClockNow consensus MTP: %v", err)
	}
	if err := w.AllowAutonomousSpend(); !errors.Is(err, ErrClockSkewTripped) {
		t.Fatalf("expected ErrClockSkewTripped when local clock trails PoW MTP, got %v", err)
	}
}
