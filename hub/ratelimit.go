package hub

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/time/rate"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	defaultSubmitRatePerSec = 200.0
	defaultSubmitBurst      = 400.0
	defaultLookupRatePerSec = 300.0
	defaultLookupBurst      = 600.0
	maxRateLimiterBuckets   = 4096
	rateLimiterBucketTTL    = 10 * time.Minute
)

type rateBucketEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// submitRateLimiter bounds unauthenticated public POST /submit & POST /lookup traffic per client prefix
// using trusted-proxy-verified right-to-left X-Forwarded-For extraction, IPv6 /64 bucketing, and
// GDPR-safe HMAC keys backed by an O(1) bounded LRU (zero background goroutines) of x/time/rate token buckets.
type submitRateLimiter struct {
	mu             sync.Mutex
	rate           rate.Limit
	burst          int
	trustedProxies []netip.Prefix
	salt           [32]byte
	buckets        *lru.Cache[string, *rateBucketEntry]
}

func newSubmitRateLimiter(getenv func(string) string) *submitRateLimiter {
	return newEndpointRateLimiter(getenv, "OVERLAY_SUBMIT_RATE_LIMIT", defaultSubmitRatePerSec, defaultSubmitBurst)
}

func newLookupRateLimiter(getenv func(string) string) *submitRateLimiter {
	return newEndpointRateLimiter(getenv, "OVERLAY_LOOKUP_RATE_LIMIT", defaultLookupRatePerSec, defaultLookupBurst)
}

func newEndpointRateLimiter(getenv func(string) string, envKey string, defRate, defBurst float64) *submitRateLimiter {
	r := defRate
	b := defBurst
	var trusted []netip.Prefix
	if getenv != nil {
		if raw := strings.TrimSpace(getenv(envKey)); raw != "" {
			if n, err := strconv.ParseFloat(raw, 64); err == nil && n > 0 {
				r = n
				b = max(n*2, 1)
			}
		}
		if tp := strings.TrimSpace(getenv("NEKTAR_TRUSTED_PROXIES")); tp != "" {
			trusted = sysutil.ParseTrustedProxies(tp)
		} else if strings.TrimSpace(getenv("NEKTAR_TRUST_PROXY")) == "1" {
			trusted = sysutil.ParseTrustedProxies("127.0.0.0/8,::1/128")
		}
	}
	if len(trusted) == 0 {
		trusted = sysutil.TrustedProxiesFromEnv()
	}
	burstInt := max(int(b), 1)
	buckets, _ := lru.New[string, *rateBucketEntry](maxRateLimiterBuckets)
	return &submitRateLimiter{
		rate:           rate.Limit(r),
		burst:          burstInt,
		trustedProxies: trusted,
		salt:           sysutil.ProcessHMACSalt(),
		buckets:        buckets,
	}
}

func (l *submitRateLimiter) AllowRequest(r *http.Request) bool {
	if l == nil || r == nil {
		return true
	}
	if sysutil.IsStrictDirectLoopback(r) {
		return true
	}
	key := sysutil.ClientRateKey(r, l.trustedProxies, l.salt)
	return l.allowKey(key, time.Now())
}

func (l *submitRateLimiter) allowKey(key string, now time.Time) bool {
	l.mu.Lock()
	entry, ok := l.buckets.Get(key)
	if !ok || now.Sub(entry.lastSeen) > rateLimiterBucketTTL {
		entry = &rateBucketEntry{
			limiter:  rate.NewLimiter(l.rate, l.burst),
			lastSeen: now,
		}
		l.buckets.Add(key, entry)
	} else {
		entry.lastSeen = now
	}
	lim := entry.limiter
	l.mu.Unlock()
	return lim.AllowN(now, 1)
}
