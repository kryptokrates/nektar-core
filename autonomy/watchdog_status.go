package autonomy

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/sony/gobreaker/v2"
)

// ManualReset clears tripped anomaly breakers, slash cooldowns, isolated peer breakers, and clock trip latch.
func (w *Watchdog) ManualReset() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.clockTripped = false
	w.healthyConsecutive = 0
	if w.clockStatus == "tripped" {
		w.clockStatus = "pending"
	}
	w.spendBreaker = w.newSpendBreaker()
	w.consecutiveSpendErrs = 0
	w.slashTimestamps = nil
	w.slashPausedUntil = time.Time{}
	clear(w.peerBreakers)
	w.mu.Unlock()
}

// Status returns a consistent read-only snapshot of all watchdog safety indicators.
func (w *Watchdog) Status() Status {
	if w == nil {
		return Status{OK: true, ClockStatus: "disabled", SpendBreakerState: "closed"}
	}
	now := w.now()
	w.mu.Lock()
	w.pruneSlashesLocked(now)
	spendCB := w.spendBreaker
	peerSnap := make(map[string]*gobreaker.CircuitBreaker[struct{}], len(w.peerBreakers))
	for pub, entry := range w.peerBreakers {
		peerSnap[pub] = entry.cb
	}
	st := Status{
		ClockStatus:          w.clockStatus,
		ClockOffsetMs:        int64(math.Round(float64(w.clockOffset) / float64(time.Millisecond))),
		ClockServer:          w.clockServer,
		ClockError:           w.clockErr,
		SlashEventsWindow:    len(w.slashTimestamps),
		ConsecutiveSpendErrs: w.consecutiveSpendErrs,
		LastTripReason:       w.lastTripReason,
	}
	if !w.clockCheckedAt.IsZero() {
		st.ClockCheckedAt = w.clockCheckedAt.Unix()
	}
	lastTrip := w.lastTrippedAt
	clockTripped := w.clockTripped
	slashPausedUntil := w.slashPausedUntil
	w.mu.Unlock()

	if atomNs := w.lastTripUnixNano.Load(); atomNs > 0 {
		atomT := time.Unix(0, atomNs)
		if atomT.After(lastTrip) {
			lastTrip = atomT
			if r, ok := w.lastTripReasonAtom.Load().(string); ok && r != "" {
				st.LastTripReason = r
			}
		}
	}
	if !lastTrip.IsZero() {
		st.LastTrippedAt = lastTrip.Unix()
	}
	// Query gobreaker states strictly outside w.mu to prevent AB/BA deadlock.
	spendState := gobreaker.StateClosed
	if spendCB != nil {
		spendState = spendCB.State()
	}
	st.SpendBreakerState = strings.ToLower(spendState.String())
	switch {
	case clockTripped:
		st.SpendPaused = true
		st.PausedReason = fmt.Sprintf("clock skew %dms exceeds %s limit", st.ClockOffsetMs, w.cfg.TripSkew)
	case now.Before(slashPausedUntil):
		st.SpendPaused = true
		st.PausedReason = fmt.Sprintf("slashing burst cooldown (%d events)", st.SlashEventsWindow)
	case spendCB != nil && spendState == gobreaker.StateOpen:
		st.SpendPaused = true
		st.PausedReason = "spend anomaly circuit breaker open"
	}
	for pub, cb := range peerSnap {
		if cb.State() == gobreaker.StateOpen {
			st.IsolatedPeers = append(st.IsolatedPeers, pub)
		}
	}
	sort.Strings(st.IsolatedPeers)
	st.OK = !st.SpendPaused && st.ClockStatus != "tripped"
	return st
}
