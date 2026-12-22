package core

import (
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultMaxFeeSatsPerTx is the canonical per-transaction miner fee ceiling shared by CLI and library callers.
	DefaultMaxFeeSatsPerTx uint64 = 10_000
	// DefaultMaxSpendSatsDay is the canonical UTC daily spend ceiling shared by CLI and library callers.
	DefaultMaxSpendSatsDay uint64 = 100_000
)

var (
	// ErrFeeCapExceeded indicates a transaction fee exceeds SpendGuard's per-tx ceiling (terminal for that tx).
	ErrFeeCapExceeded = errors.New("spendguard: per-tx fee cap exceeded")
	// ErrDailyCapExceeded indicates SpendGuard's UTC daily spend ceiling would be exceeded (deferrable until UTC midnight).
	ErrDailyCapExceeded = errors.New("spendguard: daily spend cap exceeded")
	// ErrMinInterval indicates SpendGuard's minimum broadcast interval has not elapsed (deferrable).
	ErrMinInterval = errors.New("spendguard: minimum broadcast interval not elapsed")
	// ErrSpendStateCorrupt indicates an existing spend-guard.json failed to read or parse (fail-closed).
	ErrSpendStateCorrupt = errors.New("spendguard: persisted state file corrupt or unreadable")
	// ErrKillSwitchEngaged indicates the operator emergency stop (KILL file, env, or runtime toggle) is active.
	ErrKillSwitchEngaged = errors.New("spendguard: operator kill switch is engaged")
)

// SpendJournal is an optional high-throughput persistent journal backend (e.g. Pebble WAL)
// for SpendGuard, avoiding per-tx NTFS file open/write/close syscalls while keeping full
// fail-closed crash recovery and daily cap enforcement.
type SpendJournal interface {
	Load() ([][]byte, error)
	Append(line []byte) error
	Compact(lines [][]byte) error
}

// SpendGuardOpts bounds every funded transaction an agent may broadcast.
type SpendGuardOpts struct {
	MaxFeeSatsPerTx uint64        // per-tx miner fee ceiling (0 = DefaultMaxFeeSatsPerTx)
	MaxSpendSatsDay uint64        // UTC daily spend ceiling (0 = NEKTAR_MAX_SPEND_SATS_DAY or DefaultMaxSpendSatsDay)
	MinInterval     time.Duration // minimum spacing between broadcasts
	Burst           int           // optional token-bucket burst when MinInterval > 0 (<=1 = strict spacing)
	ReservationTTL  time.Duration // optional TTL for uncertain pre-broadcast reservations (0 = 15m default)
	StatePath       string        // optional persisted daily spend ledger (append-only NDJSON, legacy JSON compatible)
	KillPath        string        // optional emergency kill-switch file path (e.g. ~/.nektar/main/KILL)
	Journal         SpendJournal  // optional fast WAL journal (takes precedence over StatePath when set)
	Now             func() time.Time
}

// SpendAuditEvent is emitted to an optional observer (e.g. blogs session audit stream) on SpendGuard mutations.
type SpendAuditEvent struct {
	Op           string `json:"op"`
	ResID        string `json:"resId,omitempty"`
	TxID         string `json:"txid,omitempty"`
	FeeSats      uint64 `json:"feeSats"`
	SpendSats    uint64 `json:"spendSats"`
	SpentToday   uint64 `json:"spentToday"`
	ReservedSats uint64 `json:"reservedSats"`
	Timestamp    int64  `json:"timestamp"`
}

// SpendRecord logs one admitted spend for operational auditing.
type SpendRecord struct {
	TxID      string `json:"txid"`
	FeeSats   uint64 `json:"feeSats"`
	SpendSats uint64 `json:"spendSats"`
	Timestamp int64  `json:"timestamp"`
}

type spendReservation struct {
	amount    uint64
	dayKey    string
	createdAt time.Time
}

func addSaturatingUint64(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

type persistedReservation struct {
	Amount    uint64 `json:"amount"`
	DayKey    string `json:"dayKey"`
	CreatedAt int64  `json:"createdAt"`
}

// spendState is retained for reading legacy v0.1 whole-file JSON snapshots seamlessly.
type spendState struct {
	DayKey       string                          `json:"dayKey"`
	SpentToday   uint64                          `json:"spentToday"`
	Records      []SpendRecord                   `json:"records,omitempty"`
	Reservations map[string]persistedReservation `json:"reservations,omitempty"`
	ResSeq       uint64                          `json:"resSeq,omitempty"`
}

// spendLogEntry is an O(1) append-only NDJSON journal record eliminating O(N^2) full-day JSON rewrites.
type spendLogEntry struct {
	Version   int    `json:"v,omitempty"`
	Op        string `json:"op"` // "res" | "cancel" | "commit" | "rec" | "refund" | "roll"
	Day       string `json:"day"`
	ResID     string `json:"resId,omitempty"`
	ResSeq    uint64 `json:"seq,omitempty"`
	TxID      string `json:"txid,omitempty"`
	FeeSats   uint64 `json:"fee,omitempty"`
	SpendSats uint64 `json:"sats,omitempty"`
	TS        int64  `json:"ts,omitempty"`
}

const DefaultReservationTTL = 15 * time.Minute

// SpendGuard is the mandatory fail-closed spend circuit breaker sitting in
// front of every live transaction broadcaster.
type SpendGuard struct {
	mu             sync.Mutex
	maxFeePerTx    uint64
	maxSpendDay    uint64
	minInterval    time.Duration
	burst          int
	burstTokens    float64
	lastTokenFill  time.Time
	reservationTTL time.Duration
	statePath      string
	killPath       string
	killed         atomic.Bool
	journal        SpendJournal
	logFile        *os.File
	now            func() time.Time
	dayKey         string
	spentToday     uint64
	reservedToday  uint64
	lastBroadcast  time.Time
	txSpend        map[string]uint64
	txCount        int
	reservations   map[string]spendReservation
	resSeq         uint64
	needsCompact   bool
	usesWallClock  bool
	corruptErr     error
	preCheck       atomic.Pointer[func() error]
	auditHook      atomic.Pointer[func(SpendAuditEvent)]
}

// EngageKillSwitch immediately halts all SpendGuard-protected spends until disengaged.
func (g *SpendGuard) EngageKillSwitch() {
	if g != nil {
		g.killed.Store(true)
	}
}

// DisengageKillSwitch clears the in-memory kill switch (a KILL file on disk or NEKTAR_KILL_SWITCH=1 still halts spends).
func (g *SpendGuard) DisengageKillSwitch() {
	if g != nil {
		g.killed.Store(false)
	}
}

// KillSwitchActive reports whether any emergency stop (runtime toggle, NEKTAR_KILL_SWITCH env, or KILL file) is engaged.
func (g *SpendGuard) KillSwitchActive() bool {
	if g != nil && g.killed.Load() {
		return true
	}
	for _, k := range []string{"NEKTAR_KILL_SWITCH", "NEKTAR_KILL", "NEKTAR_EMERGENCY_HALT"} {
		if env := strings.ToLower(strings.TrimSpace(os.Getenv(k))); env == "1" || env == "true" || env == "yes" {
			return true
		}
	}
	if g != nil && g.killPath != "" {
		if _, err := os.Stat(g.killPath); err == nil {
			return true
		}
		parentKill := filepath.Join(filepath.Dir(filepath.Dir(g.killPath)), "KILL")
		if parentKill != g.killPath {
			if _, err := os.Stat(parentKill); err == nil {
				return true
			}
		}
	}
	return false
}

// CheckEmergencyHalt fails closed whenever the SpendGuard journal is corrupt or any emergency
// KILL switch (in-memory toggle, NEKTAR_KILL_SWITCH env, or KILL file) is active.
// Callers using overrideGuard MUST still invoke CheckEmergencyHalt before broadcasting satoshis.
func (g *SpendGuard) CheckEmergencyHalt() error {
	if g == nil {
		return nil
	}
	if g.KillSwitchActive() {
		return ErrKillSwitchEngaged
	}
	g.mu.Lock()
	cErr := g.corruptErr
	g.mu.Unlock()
	return cErr
}

// SetAuditHook registers an optional non-blocking observer (e.g. LightBSV blogs stream) for SpendGuard events.
func (g *SpendGuard) SetAuditHook(fn func(SpendAuditEvent)) {
	if g == nil {
		return
	}
	if fn == nil {
		g.auditHook.Store(nil)
		return
	}
	g.auditHook.Store(&fn)
}

func (g *SpendGuard) emitAudit(ev SpendAuditEvent) {
	if g == nil {
		return
	}
	if p := g.auditHook.Load(); p != nil && *p != nil {
		(*p)(ev)
	}
}

// SetPreCheck registers an optional fail-closed external pre-spend gate (e.g. autonomy Watchdog
// clock-skew & circuit-breaker guard) checked before Reserve, Check, and CheckAndRecord.
func (g *SpendGuard) SetPreCheck(fn func() error) {
	if g == nil {
		return
	}
	if fn == nil {
		g.preCheck.Store(nil)
		return
	}
	g.preCheck.Store(&fn)
}

func (g *SpendGuard) runPreCheck() error {
	if g == nil {
		return nil
	}
	if p := g.preCheck.Load(); p != nil && *p != nil {
		return (*p)()
	}
	return nil
}

func NewSpendGuard(opts SpendGuardOpts) *SpendGuard {
	maxFee := opts.MaxFeeSatsPerTx
	if maxFee == 0 {
		maxFee = DefaultMaxFeeSatsPerTx
	}
	maxDay := opts.MaxSpendSatsDay
	if env := strings.TrimSpace(os.Getenv("NEKTAR_MAX_SPEND_SATS_DAY")); env != "" {
		if parsed, err := strconv.ParseUint(env, 10, 64); err == nil && parsed > 0 {
			maxDay = parsed
		}
	}
	if maxDay == 0 {
		maxDay = DefaultMaxSpendSatsDay
	}
	nowFn := opts.Now
	usesWall := false
	if nowFn == nil {
		nowFn = time.Now
		usesWall = true
	}
	resTTL := opts.ReservationTTL
	if resTTL <= 0 {
		resTTL = DefaultReservationTTL
	}
	nowTime := nowFn()
	initBurst := max(opts.Burst, 0)
	g := &SpendGuard{
		maxFeePerTx:    maxFee,
		maxSpendDay:    maxDay,
		minInterval:    opts.MinInterval,
		burst:          initBurst,
		burstTokens:    float64(max(initBurst, 1)),
		lastTokenFill:  nowTime,
		reservationTTL: resTTL,
		statePath:      opts.StatePath,
		killPath:       strings.TrimSpace(opts.KillPath),
		journal:        opts.Journal,
		now:            nowFn,
		usesWallClock:  usesWall,
		dayKey:         nowTime.UTC().Format("2006-01-02"),
		txSpend:        make(map[string]uint64, 256),
		reservations:   make(map[string]spendReservation, 64),
	}
	g.load()
	g.rollDayLocked(g.now())
	return g
}

func (g *SpendGuard) pruneExpiredReservationsLocked(now time.Time) {
	if g.reservationTTL <= 0 || len(g.reservations) == 0 {
		return
	}
	var activeReserved uint64
	var expiredIDs []string
	for id, res := range g.reservations {
		if now.Sub(res.createdAt) >= g.reservationTTL {
			delete(g.reservations, id)
			expiredIDs = append(expiredIDs, id)
			continue
		}
		activeReserved = addSaturatingUint64(activeReserved, res.amount)
	}
	if len(expiredIDs) > 0 {
		g.reservedToday = activeReserved
		for _, id := range expiredIDs {
			_ = g.appendEntryLocked(spendLogEntry{
				Op:    "cancel",
				Day:   g.dayKey,
				ResID: id,
				TS:    now.Unix(),
			})
		}
	}
}

func (g *SpendGuard) rollDayLocked(now time.Time) {
	today := now.UTC().Format("2006-01-02")
	// DDIA Ch. 8 monotonic UTC day floor: ISO-8601 dates sort lexicographically, so a backward
	// NTP clock step across UTC midnight MUST NOT reset spentToday or reservedToday.
	// Active in-flight reservations from just before UTC midnight carry forward so two concurrent
	// broadcasts straddling 00:00:00 UTC can never commit 2x MaxSpendSatsDay or erase MinInterval.
	if today > g.dayKey {
		g.dayKey = today
		g.spentToday = 0
		g.txCount = 0
		clear(g.txSpend)
		var activeReserved uint64
		for id, res := range g.reservations {
			if g.reservationTTL > 0 && now.Sub(res.createdAt) >= g.reservationTTL {
				delete(g.reservations, id)
				continue
			}
			res.dayKey = today
			g.reservations[id] = res
			activeReserved = addSaturatingUint64(activeReserved, res.amount)
		}
		g.reservedToday = activeReserved
		g.needsCompact = true
		return
	}
	g.pruneExpiredReservationsLocked(now)
}

func (g *SpendGuard) effectiveLastBroadcastLocked() time.Time {
	last := g.lastBroadcast
	if g.minInterval > 0 {
		for _, res := range g.reservations {
			if res.createdAt.After(last) {
				last = res.createdAt
			}
		}
	}
	return last
}

func (g *SpendGuard) checkLocked(now time.Time, feeSats, spendSats uint64) (uint64, error) {
	if g.corruptErr != nil {
		return 0, g.corruptErr
	}
	if g.KillSwitchActive() {
		return 0, ErrKillSwitchEngaged
	}
	if feeSats > g.maxFeePerTx {
		return 0, fmt.Errorf("%w: tx fee %d sats exceeds per-tx cap %d sats", ErrFeeCapExceeded, feeSats, g.maxFeePerTx)
	}
	totalSpend := max(spendSats, feeSats)
	if g.spentToday > g.maxSpendDay ||
		g.reservedToday > g.maxSpendDay-g.spentToday ||
		totalSpend > g.maxSpendDay-g.spentToday-g.reservedToday {
		return 0, fmt.Errorf("%w: (spent=%d + reserved=%d [%d active] + request=%d > cap=%d sats)", ErrDailyCapExceeded, g.spentToday, g.reservedToday, len(g.reservations), totalSpend, g.maxSpendDay)
	}
	if g.minInterval > 0 {
		if g.burst > 1 {
			g.refillBurstTokensLocked(now)
			if g.burstTokens < 1.0 {
				need := (1.0 - g.burstTokens) * float64(g.minInterval)
				rem := time.Duration(need).Round(time.Millisecond)
				if rem <= 0 {
					rem = time.Millisecond
				}
				return 0, fmt.Errorf("%w (retry after %s)", ErrMinInterval, rem)
			}
		} else {
			lastActivity := g.effectiveLastBroadcastLocked()
			if !lastActivity.IsZero() {
				// Guard against backward wall-clock steps (e.g. NTP adjustment after restoring a disk timestamp):
				// negative elapsed duration MUST NOT deadlock broadcasts indefinitely (DDIA Ch. 8).
				if elapsed := now.Sub(lastActivity); elapsed >= 0 && elapsed < g.minInterval {
					rem := (g.minInterval - elapsed).Round(time.Millisecond)
					return 0, fmt.Errorf("%w (retry after %s)", ErrMinInterval, rem)
				}
			}
		}
	}
	return totalSpend, nil
}

func (g *SpendGuard) refillBurstTokensLocked(now time.Time) {
	if g.burst <= 1 || g.minInterval <= 0 {
		return
	}
	if g.lastTokenFill.IsZero() || now.Before(g.lastTokenFill) {
		g.lastTokenFill = now
		return
	}
	elapsed := now.Sub(g.lastTokenFill)
	if elapsed <= 0 {
		return
	}
	add := float64(elapsed) / float64(g.minInterval)
	g.burstTokens = min(float64(g.burst), g.burstTokens+add)
	g.lastTokenFill = now
}

func (g *SpendGuard) consumeBurstTokenLocked(now time.Time) {
	if g.burst <= 1 || g.minInterval <= 0 {
		return
	}
	g.refillBurstTokensLocked(now)
	if g.burstTokens >= 1.0 {
		g.burstTokens -= 1.0
	} else {
		g.burstTokens = 0
	}
}

func (g *SpendGuard) paceMinIntervalLocked(now *time.Time) {
	if !g.usesWallClock || g.minInterval <= 0 || g.minInterval > 250*time.Millisecond {
		return
	}
	if g.burst > 1 {
		g.refillBurstTokensLocked(*now)
		if g.burstTokens >= 1.0 {
			return
		}
	}
	for range 4 {
		lastActivity := g.effectiveLastBroadcastLocked()
		if lastActivity.IsZero() {
			return
		}
		elapsed := now.Sub(lastActivity)
		if elapsed < 0 || elapsed >= g.minInterval {
			return
		}
		wait := g.minInterval - elapsed
		g.mu.Unlock()
		time.Sleep(wait)
		g.mu.Lock()
		*now = g.now()
		g.rollDayLocked(*now)
	}
}

// Reserve atomically reserves daily spend budget before a remote client-wallet CreateAction RPC,
// eliminating concurrent TOCTOU races across overlapping sends and enforcing MinInterval spacing.
func (g *SpendGuard) Reserve(feeSats, spendSats uint64) (string, error) {
	if err := g.runPreCheck(); err != nil {
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.rollDayLocked(now)
	g.paceMinIntervalLocked(&now)
	totalSpend, err := g.checkLocked(now, feeSats, spendSats)
	if err != nil {
		return "", err
	}
	g.resSeq++
	id := fmt.Sprintf("res-%d", g.resSeq)
	prevReserved := g.reservedToday
	g.reservations[id] = spendReservation{amount: totalSpend, dayKey: g.dayKey, createdAt: now}
	g.reservedToday = addSaturatingUint64(g.reservedToday, totalSpend)
	g.consumeBurstTokenLocked(now)
	if err := g.appendEntryLocked(spendLogEntry{
		Op:        "res",
		Day:       g.dayKey,
		ResID:     id,
		ResSeq:    g.resSeq,
		FeeSats:   feeSats,
		SpendSats: totalSpend,
		TS:        now.Unix(),
	}); err != nil {
		delete(g.reservations, id)
		g.reservedToday = prevReserved
		return "", err
	}
	g.emitAudit(SpendAuditEvent{
		Op: "res", ResID: id, FeeSats: feeSats, SpendSats: totalSpend,
		SpentToday: g.spentToday, ReservedSats: g.reservedToday, Timestamp: now.Unix(),
	})
	return id, nil
}

// CancelReservation releases a pending pre-broadcast reservation on definite RPC failure.
func (g *SpendGuard) CancelReservation(resID string) {
	if resID == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if res, ok := g.reservations[resID]; ok {
		prevReserved := g.reservedToday
		delete(g.reservations, resID)
		if g.reservedToday >= res.amount {
			g.reservedToday -= res.amount
		} else {
			g.reservedToday = 0
		}
		if err := g.appendEntryLocked(spendLogEntry{
			Op:    "cancel",
			Day:   g.dayKey,
			ResID: resID,
		}); err != nil {
			// Roll back RAM so in-memory reservations never diverge from WAL on disk failure.
			g.reservations[resID] = res
			g.reservedToday = prevReserved
			log.Printf("spendguard: append cancel WAL for %s: %v", resID, err)
		}
	}
}

// CommitReservation finalizes an already-broadcast transaction against spentToday unconditionally
// (never dropping actual on-chain spend if actualFee exceeded the pre-check estimate).
func (g *SpendGuard) CommitReservation(resID, txid string, actualFee, actualSpend uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	res, hadRes := g.reservations[resID]
	prevReserved := g.reservedToday
	if hadRes {
		delete(g.reservations, resID)
		if g.reservedToday >= res.amount {
			g.reservedToday -= res.amount
		} else {
			g.reservedToday = 0
		}
	}
	now := g.now()
	g.rollDayLocked(now)
	if txid != "" {
		if _, dup := g.txSpend[txid]; dup {
			// Persist reservation cancellation so a crash/restart never resurrects resID from WAL.
			if hadRes {
				if err := g.appendEntryLocked(spendLogEntry{
					Op:    "cancel",
					Day:   g.dayKey,
					ResID: resID,
				}); err != nil {
					g.reservations[resID] = res
					g.reservedToday = prevReserved
					return err
				}
			}
			return nil
		}
	}
	totalSpend := max(actualSpend, actualFee)
	prevSpent := g.spentToday
	prevLast := g.lastBroadcast
	prevCount := g.txCount
	g.spentToday = addSaturatingUint64(g.spentToday, totalSpend)
	g.lastBroadcast = now
	g.txCount++
	if txid != "" {
		g.txSpend[txid] = totalSpend
	}
	if err := g.appendEntryLocked(spendLogEntry{
		Op:        "commit",
		Day:       g.dayKey,
		ResID:     resID,
		TxID:      txid,
		FeeSats:   actualFee,
		SpendSats: totalSpend,
		TS:        now.Unix(),
	}); err != nil {
		g.spentToday = prevSpent
		g.lastBroadcast = prevLast
		g.txCount = prevCount
		if txid != "" {
			delete(g.txSpend, txid)
		}
		if hadRes {
			g.reservations[resID] = res
			g.reservedToday = prevReserved
		}
		return err
	}
	g.emitAudit(SpendAuditEvent{
		Op: "commit", ResID: resID, TxID: txid, FeeSats: actualFee, SpendSats: totalSpend,
		SpentToday: g.spentToday, ReservedSats: g.reservedToday, Timestamp: now.Unix(),
	})
	return nil
}

// Check validates caps without mutating spentToday (safe for pre-build fast-fail checks).
func (g *SpendGuard) Check(feeSats, spendSats uint64) error {
	if err := g.runPreCheck(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.rollDayLocked(now)
	_, err := g.checkLocked(now, feeSats, spendSats)
	return err
}

// CheckAndRecord enforces fee cap, daily cap, and rate limit before recording a spend.
// Fails closed if persisting the journal entry fails, rolling back the in-memory delta.
func (g *SpendGuard) CheckAndRecord(txid string, feeSats, spendSats uint64) error {
	if err := g.runPreCheck(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.rollDayLocked(now)

	isNamed := txid != "" && txid != "pending" && txid != "client-pending" && txid != "sweep-pending"
	if isNamed {
		if _, dup := g.txSpend[txid]; dup {
			return nil
		}
	}

	g.paceMinIntervalLocked(&now)
	totalSpend, err := g.checkLocked(now, feeSats, spendSats)
	if err != nil {
		return err
	}

	txKey := txid
	if !isNamed && txid != "" {
		if _, exists := g.txSpend[txid]; exists {
			txKey = fmt.Sprintf("%s#%d", txid, g.txCount+1)
		}
	}
	prevSpent := g.spentToday
	prevLast := g.lastBroadcast
	prevCount := g.txCount
	prevHadTx := false
	var prevTxAmt uint64
	if txKey != "" {
		prevTxAmt, prevHadTx = g.txSpend[txKey]
	}

	g.spentToday = addSaturatingUint64(g.spentToday, totalSpend)
	g.lastBroadcast = now
	g.txCount++
	if txKey != "" {
		g.txSpend[txKey] = totalSpend
	}
	g.consumeBurstTokenLocked(now)
	if err := g.appendEntryLocked(spendLogEntry{
		Op:        "rec",
		Day:       g.dayKey,
		TxID:      txKey,
		FeeSats:   feeSats,
		SpendSats: totalSpend,
		TS:        now.Unix(),
	}); err != nil {
		g.spentToday = prevSpent
		g.lastBroadcast = prevLast
		g.txCount = prevCount
		if txKey != "" {
			if prevHadTx {
				g.txSpend[txKey] = prevTxAmt
			} else {
				delete(g.txSpend, txKey)
			}
		}
		return err
	}
	g.emitAudit(SpendAuditEvent{
		Op: "rec", TxID: txid, FeeSats: feeSats, SpendSats: totalSpend,
		SpentToday: g.spentToday, ReservedSats: g.reservedToday, Timestamp: now.Unix(),
	})
	return nil
}

// Refund reverses a recorded spend ONLY on definitive pre-broadcast refusal (never on post-submit
// error strings or unknown timeouts) and propagates any persistence failure.
func (g *SpendGuard) Refund(txid string) error {
	if txid == "" {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.rollDayLocked(now)
	refundKey := txid
	if txid == "pending" || txid == "client-pending" || txid == "sweep-pending" {
		pfx := txid + "#"
		bestSeq := -1
		for k := range g.txSpend {
			if rest, ok := strings.CutPrefix(k, pfx); ok {
				if seq, err := strconv.Atoi(rest); err == nil && seq > bestSeq {
					bestSeq = seq
					refundKey = k
				}
			}
		}
	}
	amt, ok := g.txSpend[refundKey]
	if !ok {
		return nil
	}
	prevSpent := g.spentToday
	prevCount := g.txCount
	if g.spentToday >= amt {
		g.spentToday -= amt
	} else {
		g.spentToday = 0
	}
	if g.txCount > 0 {
		g.txCount--
	}
	delete(g.txSpend, refundKey)
	if err := g.appendEntryLocked(spendLogEntry{
		Op:        "refund",
		Day:       g.dayKey,
		TxID:      refundKey,
		SpendSats: amt,
		TS:        now.Unix(),
	}); err != nil {
		g.spentToday = prevSpent
		g.txCount = prevCount
		g.txSpend[refundKey] = amt
		return err
	}
	return nil
}

// MinInterval returns the configured minimum spacing between outgoing broadcasts.
func (g *SpendGuard) MinInterval() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.minInterval
}

// RemainingInterval returns how long remains before the next outgoing broadcast is permitted.
func (g *SpendGuard) RemainingInterval() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.minInterval <= 0 {
		return 0
	}
	now := g.now()
	if g.burst > 1 {
		g.refillBurstTokensLocked(now)
		if g.burstTokens >= 1.0 {
			return 0
		}
		need := (1.0 - g.burstTokens) * float64(g.minInterval)
		return time.Duration(need)
	}
	lastActivity := g.effectiveLastBroadcastLocked()
	if lastActivity.IsZero() {
		return 0
	}
	if rem := g.minInterval - now.Sub(lastActivity); rem > 0 {
		return rem
	}
	return 0
}

// Stats returns current UTC day spend and caps.
func (g *SpendGuard) Stats() (spentToday, maxDay, maxFee uint64, count int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rollDayLocked(g.now())
	return g.spentToday, g.maxSpendDay, g.maxFeePerTx, g.txCount
}

// ReservedToday returns currently active pre-broadcast reserved satoshis.
func (g *SpendGuard) ReservedToday() uint64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rollDayLocked(g.now())
	return g.reservedToday
}

// SetLimits updates per-tx fee and UTC daily spend ceilings atomically at runtime.
func (g *SpendGuard) SetLimits(maxFeePerTx, maxSpendDay uint64) {
	if g == nil {
		return
	}
	g.mu.Lock()
	if maxFeePerTx > 0 {
		g.maxFeePerTx = maxFeePerTx
	}
	if maxSpendDay > 0 {
		g.maxSpendDay = maxSpendDay
	}
	spent := g.spentToday
	res := g.reservedToday
	now := g.now().Unix()
	g.mu.Unlock()
	g.emitAudit(SpendAuditEvent{
		Op: "set_limits", FeeSats: maxFeePerTx, SpendSats: maxSpendDay,
		SpentToday: spent, ReservedSats: res, Timestamp: now,
	})
}
