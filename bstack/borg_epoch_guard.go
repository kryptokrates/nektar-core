package bstack

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/lightwebinc/borg/enforce"
)

const (
	// DefaultBorgMaxEpochAge rejects team epoch keys older than 30 days (anti-stagnation guard).
	DefaultBorgMaxEpochAge = 30 * 24 * time.Hour
	// DefaultBorgFreshTTL caches positive borg permission verdicts for 30 seconds before re-checking.
	DefaultBorgFreshTTL = 30 * time.Second
	// DefaultBorgMaxStaleWindow bounds how long a cached positive verdict may survive an unreachable borg host.
	DefaultBorgMaxStaleWindow = 10 * time.Minute
)

var (
	// ErrBorgEpochRollback indicates a relay/host offered an epoch lower than the monotonic high-water mark.
	ErrBorgEpochRollback = errors.New("borg epoch guard: epoch rollback rejected (lower than high-water mark)")
	// ErrBorgEpochExpired indicates the group's active epoch key exceeded MaxEpochAge without rotation.
	ErrBorgEpochExpired = errors.New("borg epoch guard: group epoch key expired (exceeds max age)")
	// ErrBorgStaleTimeout indicates the borg authority was unreachable beyond MaxStaleWindow (fail-closed).
	ErrBorgStaleTimeout = errors.New("borg epoch guard: authority unreachable beyond max stale window")
	// ErrBorgOrgHalted indicates the borg organization is halted or disputed; all permissions fail closed.
	ErrBorgOrgHalted = errors.New("borg epoch guard: organization halted or disputed")
)

// BorgEpochGuardPolicy configures monotonic epoch rollback protection, max key age, and stale fail-closed bounds.
type BorgEpochGuardPolicy struct {
	MaxEpochAge    time.Duration
	FreshTTL       time.Duration
	MaxStaleWindow time.Duration
	NowFn          func() time.Time
}

// EpochFloorStore optionally persists monotonic group epoch high-water marks across restarts.
type EpochFloorStore interface {
	LoadEpochFloor(groupID string) (int64, bool, error)
	SaveEpochFloor(groupID string, epoch int64) error
}

type cachedBorgVerdict struct {
	verdict   *enforce.Verdict
	checkedAt time.Time
}

// BorgEpochGuard enforces monotonic epoch high-water marks, max epoch age, and bounded stale-cache
// fail-closed semantics on borg/CLKA v3 team groups (defense against compromised or stale relays).
type BorgEpochGuard struct {
	mu       sync.RWMutex
	policy   BorgEpochGuardPolicy
	floor    map[string]int64
	store    EpochFloorStore
	verdicts map[string]cachedBorgVerdict
}

// NewBorgEpochGuard constructs a BorgEpochGuard with safe production defaults.
func NewBorgEpochGuard(policy BorgEpochGuardPolicy, store EpochFloorStore) *BorgEpochGuard {
	if policy.MaxEpochAge <= 0 {
		policy.MaxEpochAge = DefaultBorgMaxEpochAge
	}
	if policy.FreshTTL <= 0 {
		policy.FreshTTL = DefaultBorgFreshTTL
	}
	if policy.MaxStaleWindow <= 0 {
		policy.MaxStaleWindow = DefaultBorgMaxStaleWindow
	}
	if policy.NowFn == nil {
		policy.NowFn = time.Now
	}
	return &BorgEpochGuard{
		policy:   policy,
		floor:    make(map[string]int64),
		store:    store,
		verdicts: make(map[string]cachedBorgVerdict),
	}
}

// HighWaterMark returns the highest verified epoch ever observed for groupID.
func (g *BorgEpochGuard) HighWaterMark(groupID string) int64 {
	if g == nil {
		return 0
	}
	g.mu.RLock()
	hwm := g.floor[groupID]
	g.mu.RUnlock()
	if hwm == 0 && g.store != nil {
		if persisted, ok, err := g.store.LoadEpochFloor(groupID); err == nil && ok && persisted > 0 {
			g.mu.Lock()
			if persisted > g.floor[groupID] {
				g.floor[groupID] = persisted
			}
			hwm = g.floor[groupID]
			g.mu.Unlock()
		}
	}
	return hwm
}

// ObserveAndValidateEpoch checks that epoch does not roll back below the group's high-water mark
// and (when epochCreatedAt is non-zero) has not exceeded MaxEpochAge. On success it monotonically
// advances and persists the high-water mark.
func (g *BorgEpochGuard) ObserveAndValidateEpoch(groupID string, epoch int64, epochCreatedAt time.Time) error {
	if g == nil {
		return nil
	}
	if epoch <= 0 {
		return fmt.Errorf("%w: non-positive epoch %d for group %q", ErrBorgEpochRollback, epoch, groupID)
	}
	now := g.policy.NowFn()
	if !epochCreatedAt.IsZero() && now.Sub(epochCreatedAt) > g.policy.MaxEpochAge {
		return fmt.Errorf("%w: group %q epoch %d age %s > %s",
			ErrBorgEpochExpired, groupID, epoch, now.Sub(epochCreatedAt).Round(time.Second), g.policy.MaxEpochAge)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	hwm := g.floor[groupID]
	if hwm == 0 && g.store != nil {
		if persisted, ok, err := g.store.LoadEpochFloor(groupID); err == nil && ok && persisted > hwm {
			hwm = persisted
			g.floor[groupID] = hwm
		}
	}
	if epoch < hwm {
		return fmt.Errorf("%w: group %q offered epoch %d < high-water mark %d",
			ErrBorgEpochRollback, groupID, epoch, hwm)
	}
	if epoch > hwm {
		g.floor[groupID] = epoch
		if g.store != nil {
			if err := g.store.SaveEpochFloor(groupID, epoch); err != nil {
				return fmt.Errorf("borg epoch guard: persist floor for %q: %w", groupID, err)
			}
		}
	}
	return nil
}

// CheckPermissionGuarded wraps a live borg permission check with FreshTTL caching (default 30s),
// bounded stale grace (default 10m) on transient transport outages, and immediate fail-closed
// eviction if the org reports halted/disputed or explicit denial.
func (g *BorgEpochGuard) CheckPermissionGuarded(
	ctx context.Context,
	groupID, pubHex, permission string,
	liveCheck func(context.Context) (*enforce.Verdict, error),
) (*enforce.Verdict, error) {
	if g == nil {
		return liveCheck(ctx)
	}
	cacheKey := strings.ToLower(strings.TrimSpace(groupID)) + "|" +
		strings.ToLower(strings.TrimSpace(pubHex)) + "|" +
		strings.ToLower(strings.TrimSpace(permission))
	now := g.policy.NowFn()

	g.mu.RLock()
	cached, hasCached := g.verdicts[cacheKey]
	g.mu.RUnlock()
	if hasCached && now.Sub(cached.checkedAt) <= g.policy.FreshTTL {
		return cached.verdict, nil
	}

	verdict, err := liveCheck(ctx)
	if err == nil {
		if verdict != nil && !verdict.Allow {
			g.evictCache(cacheKey)
			return verdict, fmt.Errorf("borg enforce %q denied (%s)", groupID, verdict.Reason)
		}
		g.mu.Lock()
		g.verdicts[cacheKey] = cachedBorgVerdict{verdict: verdict, checkedAt: now}
		g.mu.Unlock()
		return verdict, nil
	}

	// Halted, disputed, or explicit revocation/denial NEVER falls back to stale cache.
	if isHardBorgDenial(err, verdict) {
		g.evictCache(cacheKey)
		if isHaltedOrDisputed(err, verdict) {
			return verdict, fmt.Errorf("%w: %w", ErrBorgOrgHalted, err)
		}
		return verdict, err
	}

	// Transient outage: honor cached positive verdict only within MaxStaleWindow.
	if hasCached && now.Sub(cached.checkedAt) <= g.policy.MaxStaleWindow {
		return cached.verdict, nil
	}
	g.evictCache(cacheKey)
	return nil, fmt.Errorf("%w: %w", ErrBorgStaleTimeout, err)
}

func (g *BorgEpochGuard) evictCache(cacheKey string) {
	g.mu.Lock()
	delete(g.verdicts, cacheKey)
	g.mu.Unlock()
}

func isHaltedOrDisputed(err error, v *enforce.Verdict) bool {
	msg := ""
	if err != nil {
		msg += " " + strings.ToLower(err.Error())
	}
	if v != nil {
		msg += " " + strings.ToLower(v.Reason)
	}
	return strings.Contains(msg, "halted") || strings.Contains(msg, "dispute")
}

func isHardBorgDenial(err error, v *enforce.Verdict) bool {
	if isHaltedOrDisputed(err, v) {
		return true
	}
	if v != nil && !v.Allow {
		return true
	}
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "denied") ||
		strings.Contains(lower, "revoked") ||
		strings.Contains(lower, "invalid subject") ||
		errors.Is(err, ErrBorgOnChainRequired)
}

// SetEpochGuard attaches a BorgEpochGuard to a GroupRegistry.
func (r *GroupRegistry) SetEpochGuard(guard *BorgEpochGuard) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.epochGuard = guard
	r.mu.Unlock()
}

// EpochGuard returns the GroupRegistry's active BorgEpochGuard (auto-initialized with safe defaults).
func (r *GroupRegistry) EpochGuard() *BorgEpochGuard {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.epochGuard == nil {
		r.epochGuard = NewBorgEpochGuard(BorgEpochGuardPolicy{}, nil)
	}
	return r.epochGuard
}

// ObserveGroupEpoch validates epoch against the registry's monotonic high-water mark and max age.
func (r *GroupRegistry) ObserveGroupEpoch(groupID string, epoch int64, epochCreatedAt time.Time) error {
	if r == nil {
		return nil
	}
	return r.EpochGuard().ObserveAndValidateEpoch(groupID, epoch, epochCreatedAt)
}
