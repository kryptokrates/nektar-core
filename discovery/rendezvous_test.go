package discovery

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestDEV12_RendezvousHashingMinimalChurn verifies DEV-12:
// Adding one replica to an N-host ring moves roughly 1/(N+1) keys (~10-25% for N=5 -> 6)
// instead of ~83% under modulo hashing, and produces a deterministic full failover ordering.
func TestDEV12_RendezvousHashingMinimalChurn(t *testing.T) {
	ring5 := []string{
		"https://hub1.nektar.run",
		"https://hub2.nektar.run",
		"https://hub3.nektar.run",
		"https://hub4.nektar.run",
		"https://hub5.nektar.run",
	}
	ring6 := append(append([]string(nil), ring5...), "https://hub6.nektar.run")

	const total = 1200
	moved := 0
	for i := range total {
		key := fmt.Sprintf("tm_nektar_main_dom_topic_%04d", i)
		p5 := OrderHostsRendezvous(ring5, key)
		p6 := OrderHostsRendezvous(ring6, key)
		if len(p5) != 5 || len(p6) != 6 {
			t.Fatalf("unexpected ring lengths: %d %d", len(p5), len(p6))
		}
		// Determinism check against permuted input slice order.
		rev := []string{ring5[4], ring5[3], ring5[2], ring5[1], ring5[0]}
		p5Rev := OrderHostsRendezvous(rev, key)
		if p5[0] != p5Rev[0] {
			t.Fatalf("HRW primary depends on slice order: %s vs %s", p5[0], p5Rev[0])
		}
		if p5[0] != p6[0] {
			moved++
			if p6[0] != "https://hub6.nektar.run" {
				t.Fatalf("HRW moved key %s to existing host %s instead of newly added host", key, p6[0])
			}
		}
	}
	// Ideal churn is 1/6 = 200 out of 1200 (~16.7%); fail if outside [10%, 25%].
	if moved < 120 || moved > 300 {
		t.Fatalf("unexpected HRW churn: moved %d/%d keys (expected ~200)", moved, total)
	}
}

func TestHedgedLookupRendezvousEmptyReturnsImmediately(t *testing.T) {
	hosts := []string{"https://hub1.nektar.run", "https://hub2.nektar.run"}

	t.Run("two_fast_empty_hosts_do_not_deadlock", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		start := time.Now()
		got := HedgedLookupRendezvous(ctx, nil, hosts, "offers:ops", 150*time.Millisecond, func(_ context.Context, _ string) ([]string, error) {
			return nil, nil
		})
		elapsed := time.Since(start)
		if len(got) != 0 {
			t.Fatalf("expected empty result, got %v", got)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("HedgedLookupRendezvous stalled on empty hosts: elapsed=%v", elapsed)
		}
	})

	t.Run("primary_error_falls_back_to_secondary", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ordered := OrderHostsRendezvous(hosts, "boxes:demo")
		got := HedgedLookupRendezvous(ctx, nil, hosts, "boxes:demo", 150*time.Millisecond, func(_ context.Context, h string) ([]string, error) {
			if h == ordered[0] {
				return nil, errors.New("boom")
			}
			return []string{"ok-from-secondary"}, nil
		})
		if len(got) != 1 || got[0] != "ok-from-secondary" {
			t.Fatalf("expected secondary hit, got %v", got)
		}
	})

	t.Run("slow_primary_hedges_to_fast_secondary", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ordered := OrderHostsRendezvous(hosts, "offers:slow")
		start := time.Now()
		got := HedgedLookupRendezvous(ctx, nil, hosts, "offers:slow", 30*time.Millisecond, func(hCtx context.Context, h string) ([]string, error) {
			if h == ordered[0] {
				select {
				case <-time.After(1 * time.Second):
					return []string{"late-primary"}, nil
				case <-hCtx.Done():
					return nil, hCtx.Err()
				}
			}
			return []string{"fast-secondary"}, nil
		})
		if len(got) != 1 || got[0] != "fast-secondary" {
			t.Fatalf("expected fast secondary hit, got %v", got)
		}
		if time.Since(start) > 400*time.Millisecond {
			t.Fatalf("hedged failover took too long: %v", time.Since(start))
		}
	})
}
