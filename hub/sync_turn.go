package hub

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	defaultTURNFreeDailyPerPub = 1
	defaultTURNLeaseTTL        = time.Hour
	turnMaxIssuedPrefixes      = 4096
	turnIssuedPrefixTTL        = 10 * time.Minute
)

// SyncTURNCredentialsResponse returns short-lived TURN REST credentials issued
// after BRC-104 authentication and (above the daily free quota) BRC-105 payment.
type SyncTURNCredentialsResponse struct {
	OK         bool     `json:"ok"`
	URLs       []string `json:"urls"`
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
	Realm      string   `json:"realm"`
	TTLSec     int      `json:"ttlSec"`
	ExpiresAt  int64    `json:"expiresAt"`
	PriceSats  uint64   `json:"priceSats"`
	Paid       bool     `json:"paid,omitempty"`
}

// SyncTURNStats snapshots TURN relay metering counters for /metrics.
type SyncTURNStats struct {
	Allocations      int
	CredsIssued      uint64
	PaidLeases       uint64
	Refused402       uint64
	SatsEarned       uint64
	PermissionDenied uint64
}

type hubTURNMeter struct {
	priceSats       uint64
	freeDailyPerPub int
	leaseTTL        time.Duration
	dailyFreeMu     sync.Mutex
	dailyFreeUsed   *lru.Cache[string, int]
	prefixMu        sync.Mutex
	issuedPrefixes  map[string]syncIssuedPrefix
	payVerifier     syncPaymentVerifier
	paidLeases      atomic.Uint64
	refused402      atomic.Uint64
	satsEarned      atomic.Uint64
}

func newHubTURNMeter(getenv func(string) string) *hubTURNMeter {
	priceSats := uint64(0)
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("NEKTAR_HUB_TURN_PRICE_SATS")); raw != "" {
			if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
				priceSats = v
			}
		}
	}
	freeDaily := defaultTURNFreeDailyPerPub
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("NEKTAR_HUB_TURN_FREE_DAILY_PER_PUB")); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
				freeDaily = v
			}
		}
	}
	ttl := defaultTURNLeaseTTL
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("NEKTAR_HUB_TURN_TTL_SEC")); raw != "" {
			if sec, err := strconv.Atoi(raw); err == nil && sec >= 60 && sec <= 14400 {
				ttl = time.Duration(sec) * time.Second
			}
		}
	}
	df, _ := lru.New[string, int](8192)
	return &hubTURNMeter{
		priceSats:       priceSats,
		freeDailyPerPub: freeDaily,
		leaseTTL:        ttl,
		dailyFreeUsed:   df,
		issuedPrefixes:  make(map[string]syncIssuedPrefix),
	}
}

func (m *hubTURNMeter) hasFreeDailyQuota(callerPub string, now time.Time) bool {
	if m == nil || m.priceSats == 0 {
		return true
	}
	if m.freeDailyPerPub <= 0 {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(callerPub)) + "|" + now.UTC().Format("2006-01-02")
	m.dailyFreeMu.Lock()
	defer m.dailyFreeMu.Unlock()
	used, _ := m.dailyFreeUsed.Get(key)
	return used < m.freeDailyPerPub
}

func (m *hubTURNMeter) consumeFreeDailyQuota(callerPub string, now time.Time) {
	if m == nil || m.priceSats == 0 || m.freeDailyPerPub <= 0 {
		return
	}
	key := strings.ToLower(strings.TrimSpace(callerPub)) + "|" + now.UTC().Format("2006-01-02")
	m.dailyFreeMu.Lock()
	used, _ := m.dailyFreeUsed.Get(key)
	m.dailyFreeUsed.Add(key, used+1)
	m.dailyFreeMu.Unlock()
}

func issueBoundedBRC105Prefix(
	mu *sync.Mutex,
	prefixes map[string]syncIssuedPrefix,
	maxCap int,
	entry syncIssuedPrefix,
	now time.Time,
) string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	prefix := base64.StdEncoding.EncodeToString(raw[:])
	mu.Lock()
	if len(prefixes) >= maxCap {
		for k, v := range prefixes {
			if now.After(v.expires) {
				delete(prefixes, k)
			}
		}
		if len(prefixes) >= maxCap {
			for k := range prefixes {
				delete(prefixes, k)
				break
			}
		}
	}
	prefixes[prefix] = entry
	mu.Unlock()
	return prefix
}

func consumeBoundedBRC105PrefixFor(
	mu *sync.Mutex,
	prefixes map[string]syncIssuedPrefix,
	ownerLower string,
) func(prefix string) (uint64, bool) {
	return func(prefix string) (uint64, bool) {
		key := strings.TrimSpace(prefix)
		if key == "" {
			return 0, false
		}
		now := time.Now()
		mu.Lock()
		defer mu.Unlock()
		rec, ok := prefixes[key]
		if !ok {
			return 0, false
		}
		delete(prefixes, key)
		if now.After(rec.expires) || rec.owner != ownerLower {
			return 0, false
		}
		return rec.requiredSats, true
	}
}

func (m *hubTURNMeter) issueBRC105Prefix(ownerLower string, requiredSats uint64, now time.Time) string {
	prefix := issueBoundedBRC105Prefix(&m.prefixMu, m.issuedPrefixes, turnMaxIssuedPrefixes, syncIssuedPrefix{
		owner: ownerLower, requiredSats: requiredSats, expires: now.Add(turnIssuedPrefixTTL),
	}, now)
	m.refused402.Add(1)
	return prefix
}

func (m *hubTURNMeter) consumeBRC105PrefixFor(ownerLower string) func(prefix string) (uint64, bool) {
	return consumeBoundedBRC105PrefixFor(&m.prefixMu, m.issuedPrefixes, ownerLower)
}

// SetTURNPaymentVerifier overrides the BRC-105 payment verifier for /v1/sync/turn-credentials (primarily for tests).
func (n *Node) SetTURNPaymentVerifier(fn syncPaymentVerifier) {
	if n == nil || n.turnMeter == nil {
		return
	}
	n.turnMeter.payVerifier = fn
}

func (n *Node) enforceTURNBRC105(w http.ResponseWriter, r *http.Request, callerPub string, now time.Time) (uint64, bool) {
	reqSats := n.turnMeter.priceSats
	payHdr := strings.TrimSpace(r.Header.Get("X-BSV-Payment"))
	if payHdr == "" {
		prefix := n.turnMeter.issueBRC105Prefix(callerPub, reqSats, now)
		payee := n.hostIdentityPubHex(r.Context())
		w.Header().Set("X-BSV-Payment-Version", "1.0")
		w.Header().Set("X-BSV-Payment-Protocol", "BRC-105")
		w.Header().Set("X-BSV-Payment-Satoshis-Required", strconv.FormatUint(reqSats, 10))
		w.Header().Set("X-BSV-Payment-Derivation-Prefix", prefix)
		if payee != "" {
			w.Header().Set("X-BSV-Payment-Payee", payee)
		}
		writeJSON(w, http.StatusPaymentRequired, map[string]any{
			"code":             "ERR_PAYMENT_REQUIRED",
			"error":            fmt.Sprintf("daily free TURN relay lease quota (%d/day) exceeded; direct P2P/STUN is always 0 sats, or pay %d sats via BRC-105 X-BSV-Payment for a %d-minute relay lease", n.turnMeter.freeDailyPerPub, reqSats, int(n.turnMeter.leaseTTL.Minutes())),
			"satoshisRequired": reqSats,
			"freeDailyLimit":   n.turnMeter.freeDailyPerPub,
			"derivationPrefix": prefix,
			"payee":            payee,
		})
		return 0, false
	}
	verifier := n.turnMeter.payVerifier
	if verifier == nil {
		verifier = n.verifyBstoreBRC105Payment
	}
	if err := verifier(r.Context(), callerPub, reqSats, payHdr, n.turnMeter.consumeBRC105PrefixFor(callerPub)); err != nil {
		n.turnMeter.refused402.Add(1)
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"code":  "ERR_PAYMENT_INVALID",
			"error": "BRC-105 TURN payment verification failed: " + err.Error(),
		})
		return 0, false
	}
	return reqSats, true
}

func (n *Node) handleSyncTURNCredentials(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.turnSrv == nil || n.turnMeter == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "TURN relay not enabled on this hub"})
		return
	}
	if n.submitLimiter != nil && !n.submitLimiter.AllowRequest(r) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": ErrRateLimited.Error()})
		return
	}
	callerPub, hasBRC104 := n.BRC104Caller(r)
	if !hasBRC104 && !isLoopbackRemote(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 authentication required for /v1/sync/turn-credentials"})
		return
	}
	if callerPub == "" {
		callerPub = "loopback"
	}
	if n.denyList != nil {
		if reason, blocked := n.denyList.Check("pubkey", callerPub); blocked {
			writeJSON(w, http.StatusUnavailableForLegalReasons, map[string]string{"error": reason})
			return
		}
	}

	now := time.Now()
	paidSats := uint64(0)
	usedFree := false
	if n.turnMeter.priceSats > 0 {
		if n.turnMeter.hasFreeDailyQuota(callerPub, now) {
			usedFree = true
		} else {
			var ok bool
			paidSats, ok = n.enforceTURNBRC105(w, r, callerPub, now)
			if !ok {
				return
			}
		}
	}

	uname, cred, expiresAt, err := n.turnSrv.IssueCredentials(callerPub, n.turnMeter.leaseTTL)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "issue TURN credentials: " + err.Error()})
		return
	}
	if paidSats > 0 {
		n.turnMeter.paidLeases.Add(1)
		n.turnMeter.satsEarned.Add(paidSats)
		w.Header().Set("X-BSV-Payment-Satoshis-Paid", strconv.FormatUint(paidSats, 10))
	} else if usedFree {
		n.turnMeter.consumeFreeDailyQuota(callerPub, now)
	}

	host := strings.TrimSpace(r.Host)
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
	}
	if host == "" {
		host = "127.0.0.1"
	}
	port := n.turnSrv.Port()
	if port <= 0 {
		port = 3478
	}
	turnURL := fmt.Sprintf("turn:%s?transport=udp", net.JoinHostPort(host, strconv.Itoa(port)))
	writeJSON(w, http.StatusOK, SyncTURNCredentialsResponse{
		OK:         true,
		URLs:       []string{turnURL},
		Username:   uname,
		Credential: cred,
		Realm:      n.turnSrv.Realm(),
		TTLSec:     int(n.turnMeter.leaseTTL.Seconds()),
		ExpiresAt:  expiresAt.Unix(),
		PriceSats:  n.turnMeter.priceSats,
		Paid:       paidSats > 0,
	})
}

func (n *Node) turnStats() SyncTURNStats {
	if n == nil || n.turnSrv == nil {
		return SyncTURNStats{}
	}
	st := SyncTURNStats{
		Allocations:      n.turnSrv.Allocations(),
		CredsIssued:      n.turnSrv.CredsIssued(),
		PermissionDenied: n.turnSrv.PermissionDenied(),
	}
	if n.turnMeter != nil {
		st.PaidLeases = n.turnMeter.paidLeases.Load()
		st.Refused402 = n.turnMeter.refused402.Load()
		st.SatsEarned = n.turnMeter.satsEarned.Load()
	}
	return st
}
