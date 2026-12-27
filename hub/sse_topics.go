package hub

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lightwebinc/bcommon/boxrec"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/kryptokrates/nektar-core/bstack"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	defaultMaxSSESubscribers = 10000
	hardMaxSSESubscribers    = 100000
	defaultMaxSSEPerClient   = 32
	maxSSEKeysPerSub         = 64
	maxSSETopicsPerSub       = 64
	maxSSEKeyLength          = 160
	sseSubBufSize            = 64
	sseKeepaliveInterval     = 45 * time.Second
	defaultDynTopicIdleTTL   = 24 * time.Hour
)

// SSEWakeupEvent is a compact (~120-byte), zero-plaintext real-time wakeup frame pushed
// strictly to subscribers registered on Event.Key (O(1) inverted-index lookup, zero O(N^2) broadcast).
type SSEWakeupEvent struct {
	Key    string `json:"key"`
	Seq    uint64 `json:"seq,omitempty"`
	Writer string `json:"writer,omitempty"`
	Hash   string `json:"hash,omitempty"`
	HubTS  int64  `json:"hubTs,omitempty"`
}

type sseTopicSub struct {
	topics    []string
	keys      []string
	wildcard  bool
	clientKey string
	ch        chan []byte
}

// sseTopicHub fans out newly admitted overlay carrier BEEF objects and compact scoped wakeup
// signals to WAN/NAT clients over HTTP/2 Server-Sent Events (GET /v1/events/topics),
// complementing LAN/VPC BRC-223 UDP multicast with O(1) scoped fanout and zero steady-state polling.
type sseTopicHub struct {
	mu           sync.RWMutex
	maxSubs      int
	maxPerClient int
	subs         map[*sseTopicSub]struct{}
	byTopic      map[string]map[*sseTopicSub]struct{}
	wildcards    map[*sseTopicSub]struct{}
	byKey        map[string]map[*sseTopicSub]struct{}
	perClient    map[string]int
	wakeupSubs   atomic.Int64
	wakeupsSent  atomic.Uint64
	wakeupsDrop  atomic.Uint64
	stopCh       chan struct{}
	closeOnce    sync.Once
}

func newSSETopicHub(getenv func(string) string) *sseTopicHub {
	maxSubs := defaultMaxSSESubscribers
	maxPerClient := defaultMaxSSEPerClient
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("NEKTAR_HUB_MAX_SSE_SUBS")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				if n > hardMaxSSESubscribers {
					n = hardMaxSSESubscribers
				}
				maxSubs = n
			}
		}
		if raw := strings.TrimSpace(getenv("NEKTAR_HUB_MAX_SSE_PER_CLIENT")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				maxPerClient = n
			}
		}
	}
	return &sseTopicHub{
		maxSubs:      maxSubs,
		maxPerClient: maxPerClient,
		subs:         make(map[*sseTopicSub]struct{}),
		byTopic:      make(map[string]map[*sseTopicSub]struct{}),
		wildcards:    make(map[*sseTopicSub]struct{}),
		byKey:        make(map[string]map[*sseTopicSub]struct{}),
		perClient:    make(map[string]int),
		stopCh:       make(chan struct{}),
	}
}

func (h *sseTopicHub) Close() {
	if h == nil {
		return
	}
	h.closeOnce.Do(func() {
		if h.stopCh != nil {
			close(h.stopCh)
		}
	})
}

func (h *sseTopicHub) Count() int {
	if h == nil {
		return 0
	}
	h.mu.RLock()
	n := len(h.subs)
	h.mu.RUnlock()
	return n
}

func (h *sseTopicHub) HasWakeupSubscribers() bool {
	return h != nil && h.wakeupSubs.Load() > 0
}

func (h *sseTopicHub) WakeupStats() (sent, dropped uint64) {
	if h == nil {
		return 0, 0
	}
	return h.wakeupsSent.Load(), h.wakeupsDrop.Load()
}

// PublishWakeup pushes a compact zero-plaintext wakeup frame ONLY to subscribers
// registered on ev.Key via O(1) inverted-index lookup (zero cross-tenant broadcast).
func (h *sseTopicHub) PublishWakeup(ev SSEWakeupEvent) {
	if h == nil || strings.TrimSpace(ev.Key) == "" || h.wakeupSubs.Load() == 0 {
		return
	}
	ev.Key = strings.TrimSpace(ev.Key)
	if ev.HubTS == 0 {
		ev.HubTS = time.Now().Unix()
	}

	h.mu.RLock()
	targets := h.byKey[ev.Key]
	if len(targets) == 0 {
		h.mu.RUnlock()
		return
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		h.mu.RUnlock()
		return
	}
	frame := make([]byte, 0, len("event: wakeup\ndata: ")+len(payload)+2)
	frame = append(frame, "event: wakeup\ndata: "...)
	frame = append(frame, payload...)
	frame = append(frame, '\n', '\n')
	for sub := range targets {
		select {
		case sub.ch <- frame:
			h.wakeupsSent.Add(1)
		default:
			h.wakeupsDrop.Add(1)
		}
	}
	h.mu.RUnlock()
}

// PublishCarrierWakeups inspects admitted `tm_log_*` and `tm_bbox_*` carriers ONLY when
// scoped wakeup subscribers exist, extracting public routing keys (`log:<stream>:<producerPub>`
// and `bbox:<recipientPub>`) for O(1) wakeup delivery without decrypting any user payload.
func (h *sseTopicHub) PublishCarrierWakeups(admittedTopics []string, atomicBEEF []byte) {
	if h == nil || !h.HasWakeupSubscribers() || len(admittedTopics) == 0 || len(atomicBEEF) == 0 {
		return
	}
	wantLog := false
	wantBbox := false
	for _, t := range admittedTopics {
		if strings.HasPrefix(t, bstack.BlogsTopicPrefix) {
			wantLog = true
		} else if strings.HasPrefix(t, "tm_bbox_") {
			wantBbox = true
		}
	}
	if !wantLog && !wantBbox {
		return
	}
	_, tx, _, err := guard.ParseBEEF(atomicBEEF, guard.DefaultBound)
	if err != nil || tx == nil {
		return
	}
	txidHex := tx.TxID().String()
	nowUnix := time.Now().Unix()
	for _, out := range tx.Outputs {
		if out == nil || out.LockingScript == nil {
			continue
		}
		fields, ok := pushdrop.Fields(*out.LockingScript)
		if !ok || len(fields) == 0 {
			continue
		}
		raw := fields[0]
		if wantLog {
			if batch, bErr := bstack.DecodeBlogsBatch(raw); bErr == nil && batch != nil && len(batch.Producer) == 33 {
				pubHex := strings.ToLower(hex.EncodeToString(batch.Producer))
				h.PublishWakeup(SSEWakeupEvent{
					Key:    "log:" + batch.Stream + ":" + pubHex,
					Seq:    batch.Seq,
					Writer: pubHex,
					Hash:   txidHex,
					HubTS:  nowUnix,
				})
				continue
			}
		}
		if wantBbox {
			if env, eErr := boxrec.DecodeEnvelope(raw); eErr == nil && env != nil && len(env.To) == 33 {
				toHex := strings.ToLower(hex.EncodeToString(env.To))
				fromHex := ""
				if len(env.From) == 33 {
					fromHex = strings.ToLower(hex.EncodeToString(env.From))
				}
				h.PublishWakeup(SSEWakeupEvent{
					Key:    "bbox:" + toHex,
					Writer: fromHex,
					Hash:   txidHex,
					HubTS:  nowUnix,
				})
			}
		}
	}
}

func (h *sseTopicHub) Publish(admittedTopics []string, atomicBEEF []byte) {
	if h == nil || len(admittedTopics) == 0 || len(atomicBEEF) == 0 {
		return
	}
	h.mu.RLock()
	if len(h.subs) == 0 {
		h.mu.RUnlock()
		return
	}
	hasTarget := len(h.wildcards) > 0
	if !hasTarget {
		for _, t := range admittedTopics {
			if len(h.byTopic[t]) > 0 {
				hasTarget = true
				break
			}
		}
	}
	if !hasTarget {
		h.mu.RUnlock()
		return
	}
	payload, err := json.Marshal(struct {
		Topics []string `json:"topics"`
		BEEF   string   `json:"beef"`
	}{
		Topics: admittedTopics,
		BEEF:   base64.StdEncoding.EncodeToString(atomicBEEF),
	})
	if err != nil {
		h.mu.RUnlock()
		return
	}
	frame := append([]byte("event: carrier\ndata: "), payload...)
	frame = append(frame, '\n', '\n')

	if len(admittedTopics) == 1 && len(h.wildcards) == 0 {
		for sub := range h.byTopic[admittedTopics[0]] {
			select {
			case sub.ch <- frame:
			default:
			}
		}
		h.mu.RUnlock()
		return
	}

	sent := make(map[*sseTopicSub]struct{}, len(h.wildcards)+8)
	for sub := range h.wildcards {
		sent[sub] = struct{}{}
		select {
		case sub.ch <- frame:
		default:
		}
	}
	for _, t := range admittedTopics {
		for sub := range h.byTopic[t] {
			if _, dup := sent[sub]; dup {
				continue
			}
			sent[sub] = struct{}{}
			select {
			case sub.ch <- frame:
			default:
			}
		}
	}
	h.mu.RUnlock()
}

func parseSSEListParam(raw string, maxItems int) ([]string, bool) {
	if strings.TrimSpace(raw) == "" {
		return nil, false
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	hasWildcard := false
	for part := range strings.SplitSeq(raw, ",") {
		v := strings.TrimSpace(part)
		if v == "" {
			continue
		}
		if v == "*" {
			hasWildcard = true
			continue
		}
		if len(v) > maxSSEKeyLength {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
		if len(out) >= maxItems {
			break
		}
	}
	return out, hasWildcard
}

func sseClientIP(r *http.Request) (ip string, isLoopback bool) {
	if sysutil.IsStrictDirectLoopback(r) {
		host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
		if err != nil {
			host = strings.TrimSpace(r.RemoteAddr)
		}
		return host, true
	}
	for _, hdr := range []string{"X-Forwarded-For", "X-Real-IP"} {
		if raw := strings.TrimSpace(r.Header.Get(hdr)); raw != "" {
			first, _, _ := strings.Cut(raw, ",")
			if ipStr := strings.TrimSpace(first); ipStr != "" {
				return ipStr, false
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	return host, false
}

func (h *sseTopicHub) registerSub(sub *sseTopicSub, enforcePerClient bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= h.maxSubs {
		return false
	}
	if enforcePerClient && sub.clientKey != "" && h.maxPerClient > 0 && h.perClient[sub.clientKey] >= h.maxPerClient {
		return false
	}
	h.subs[sub] = struct{}{}
	if enforcePerClient && sub.clientKey != "" {
		h.perClient[sub.clientKey]++
	}
	if sub.wildcard {
		h.wildcards[sub] = struct{}{}
	}
	for _, t := range sub.topics {
		m := h.byTopic[t]
		if m == nil {
			m = make(map[*sseTopicSub]struct{})
			h.byTopic[t] = m
		}
		m[sub] = struct{}{}
	}
	if len(sub.keys) > 0 {
		h.wakeupSubs.Add(1)
		for _, k := range sub.keys {
			m := h.byKey[k]
			if m == nil {
				m = make(map[*sseTopicSub]struct{})
				h.byKey[k] = m
			}
			m[sub] = struct{}{}
		}
	}
	return true
}

func (h *sseTopicHub) unregisterSub(sub *sseTopicSub, enforcePerClient bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.subs[sub]; !exists {
		return
	}
	delete(h.subs, sub)
	if enforcePerClient && sub.clientKey != "" {
		if c := h.perClient[sub.clientKey]; c <= 1 {
			delete(h.perClient, sub.clientKey)
		} else {
			h.perClient[sub.clientKey] = c - 1
		}
	}
	if sub.wildcard {
		delete(h.wildcards, sub)
	}
	for _, t := range sub.topics {
		if m := h.byTopic[t]; m != nil {
			delete(m, sub)
			if len(m) == 0 {
				delete(h.byTopic, t)
			}
		}
	}
	if len(sub.keys) > 0 {
		h.wakeupSubs.Add(-1)
		for _, k := range sub.keys {
			if m := h.byKey[k]; m != nil {
				delete(m, sub)
				if len(m) == 0 {
					delete(h.byKey, k)
				}
			}
		}
	}
}

func (h *sseTopicHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	topics, topicWildcard := parseSSEListParam(r.URL.Query().Get("topics"), maxSSETopicsPerSub)
	keys, _ := parseSSEListParam(r.URL.Query().Get("keys"), maxSSEKeysPerSub)
	clientIP, isLoopback := sseClientIP(r)
	wildcard := topicWildcard || (len(topics) == 0 && len(keys) == 0)
	if wildcard && !isLoopback {
		http.Error(w, "explicit ?topics= or ?keys= parameter required for non-loopback SSE clients", http.StatusBadRequest)
		return
	}
	enforcePerClient := !isLoopback
	sub := &sseTopicSub{
		topics:    topics,
		keys:      keys,
		wildcard:  wildcard,
		clientKey: clientIP,
		ch:        make(chan []byte, sseSubBufSize),
	}
	if !h.registerSub(sub, enforcePerClient) {
		http.Error(w, "too many topic stream subscribers", http.StatusServiceUnavailable)
		return
	}
	defer h.unregisterSub(sub, enforcePerClient)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(": connected\n\n"))
	flusher.Flush()

	ticker := time.NewTicker(sseKeepaliveInterval)
	defer ticker.Stop()
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.stopCh:
			return
		case frame := <-sub.ch:
			if _, err := w.Write(frame); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func isDynamicEphemeralMarketTopic(netName, topic string) bool {
	tok := bstack.NetTopicToken(netName)
	return strings.HasPrefix(topic, "tm_nektar_"+tok+"_dom_") ||
		strings.HasPrefix(topic, "tm_nektar_"+tok+"_ont_") ||
		strings.HasPrefix(topic, "tm_nektar_"+tok+"_feed_")
}

// PruneIdleDynamicTopics evicts dynamic tm_nektar_<net>_{dom,ont,feed}_* topics from memory
// that have seen no traffic for maxAge (keeping Hub memory and manifest.json O(1)).
func (n *Node) PruneIdleDynamicTopics(maxAge time.Duration) int {
	if n == nil {
		return 0
	}
	if maxAge <= 0 {
		maxAge = defaultDynTopicIdleTTL
	}
	cutoff := time.Now().Add(-maxAge)
	n.mu.Lock()
	defer n.mu.Unlock()
	pruned := 0
	for name := range n.topics {
		if !isDynamicEphemeralMarketTopic(n.net, name) {
			continue
		}
		if last, ok := n.dynTopicSeen[name]; !ok || last.Before(cutoff) {
			delete(n.topics, name)
			delete(n.prechecks, name)
			delete(n.dynTopicSeen, name)
			pruned++
		}
	}
	return pruned
}
