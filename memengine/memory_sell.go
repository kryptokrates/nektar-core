package memengine

import (
	"context"
	"fmt"
	"sync"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/store"
)

const maxSellEvalCacheEntries = 65536

var (
	sellCacheMu       sync.RWMutex
	sellPolicyCache   = make(map[string]bool, 1024)
	sellPolicyKeys    []string
	sellPolicyHead    int
	scrubVerdictCache = make(map[string]string, 1024)
	scrubVerdictKeys  []string
	scrubVerdictHead  int
)

func lookupSellPolicyCache(key string) (bool, bool) {
	sellCacheMu.RLock()
	v, ok := sellPolicyCache[key]
	sellCacheMu.RUnlock()
	return v, ok
}

func putSellPolicyCache(key string, allow bool) {
	sellCacheMu.Lock()
	if _, exists := sellPolicyCache[key]; !exists {
		for len(sellPolicyCache) >= maxSellEvalCacheEntries && sellPolicyHead < len(sellPolicyKeys) {
			old := sellPolicyKeys[sellPolicyHead]
			sellPolicyKeys[sellPolicyHead] = ""
			sellPolicyHead++
			delete(sellPolicyCache, old)
		}
		if sellPolicyHead > 0 && sellPolicyHead*2 >= len(sellPolicyKeys) {
			rem := copy(sellPolicyKeys, sellPolicyKeys[sellPolicyHead:])
			sellPolicyKeys = sellPolicyKeys[:rem]
			sellPolicyHead = 0
		}
		sellPolicyKeys = append(sellPolicyKeys, key)
	}
	sellPolicyCache[key] = allow
	sellCacheMu.Unlock()
}

func lookupScrubVerdictCache(hdp string) (string, bool) {
	sellCacheMu.RLock()
	v, ok := scrubVerdictCache[hdp]
	sellCacheMu.RUnlock()
	return v, ok
}

func putScrubVerdictCache(hdp, blockedRule string) {
	sellCacheMu.Lock()
	if _, exists := scrubVerdictCache[hdp]; !exists {
		for len(scrubVerdictCache) >= maxSellEvalCacheEntries && scrubVerdictHead < len(scrubVerdictKeys) {
			old := scrubVerdictKeys[scrubVerdictHead]
			scrubVerdictKeys[scrubVerdictHead] = ""
			scrubVerdictHead++
			delete(scrubVerdictCache, old)
		}
		if scrubVerdictHead > 0 && scrubVerdictHead*2 >= len(scrubVerdictKeys) {
			rem := copy(scrubVerdictKeys, scrubVerdictKeys[scrubVerdictHead:])
			scrubVerdictKeys = scrubVerdictKeys[:rem]
			scrubVerdictHead = 0
		}
		scrubVerdictKeys = append(scrubVerdictKeys, hdp)
	}
	scrubVerdictCache[hdp] = blockedRule
	sellCacheMu.Unlock()
}

// SellEvaluation captures the fail-closed market egress verdict for a recalled fragment.
type SellEvaluation struct {
	Allowed bool
	Reason  string
}

func (s *Service) checkSellPolicyAllowed(f RecalledFragment, allowRaw bool) bool {
	polHash := ""
	if pc := s.PolicyCommit(); pc != nil {
		polHash = pc.Hash
	}
	cacheKey := fmt.Sprintf("%p|%s|%s#%d|%d|%s|%t|%t", s, polHash, f.Shard, f.Seq, f.Level, f.Class, f.Distilled, allowRaw)
	if allowed, cached := lookupSellPolicyCache(cacheKey); cached {
		return allowed
	}
	dec, aErr := s.AuthorizeSell(
		policy.Principal{Type: "Agent", ID: "market-seller", Level: 0},
		policy.Resource{
			Type:      "Fragment",
			ID:        fmt.Sprintf("%s#%d", f.Shard, f.Seq),
			Level:     int64(f.Level),
			Shard:     f.Shard,
			Class:     f.Class,
			Distilled: f.Distilled,
		},
		allowRaw,
	)
	ok := aErr == nil && dec.Allow
	putSellPolicyCache(cacheKey, ok)
	return ok
}

func checkScrubSellRule(f RecalledFragment) string {
	scrubKey := f.HDP
	if scrubKey == "" {
		scrubKey = core.ToHex(core.SHA256([]byte(f.Text)))
	}
	if blockedRule, cached := lookupScrubVerdictCache(scrubKey); cached {
		return blockedRule
	}
	sr := policy.Scrub(f.Text)
	rule := ""
	if sr.Verdict == policy.ScrubBlocked {
		rule = "secret"
		if len(sr.BlockedRules) > 0 {
			rule = sr.BlockedRules[0]
		}
	}
	putScrubVerdictCache(scrubKey, rule)
	return rule
}

// EvaluateSellableFragment enforces the single authoritative fail-closed sell egress gate:
//  1. Borg-group secrets and non-Level-0 fragments are unconditionally blocked.
//  2. Policy sell gate (requiring resource.distilled == true unless listing.AllowRaw).
//  3. Deterministic PII & secret scrubber (policy.Scrub != ScrubBlocked).
//  4. Tainted foreign fragments cannot be resold without explicit re-distillation.
func (s *Service) EvaluateSellableFragment(
	_ context.Context,
	f RecalledFragment,
	listing *store.SellListing,
	_ bool,
	_ string,
	_ int64,
) SellEvaluation {
	if s == nil {
		return SellEvaluation{Allowed: false, Reason: "service_nil"}
	}
	if f.BorgGroup != "" || f.Level > 0 {
		return SellEvaluation{Allowed: false, Reason: "restricted_level_or_borg"}
	}
	allowRaw := listing != nil && listing.AllowRaw
	if !s.checkSellPolicyAllowed(f, allowRaw) {
		return SellEvaluation{Allowed: false, Reason: "policy_sell_denied"}
	}
	if blockedRule := checkScrubSellRule(f); blockedRule != "" {
		return SellEvaluation{Allowed: false, Reason: "scrub_blocked:" + blockedRule}
	}
	if f.Tainted {
		return SellEvaluation{Allowed: false, Reason: "tainted_resale_forbidden"}
	}
	return SellEvaluation{Allowed: true}
}
