package hub

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
)

const (
	maxSSESubscribers      = 256
	sseSubBufSize          = 64
	sseKeepaliveInterval   = 25 * time.Second
	defaultDynTopicIdleTTL = 24 * time.Hour
)

type sseTopicSub struct {
	topics map[string]bool // empty => wildcard (all market topics)
	ch     chan []byte
}

// sseTopicHub fans out newly admitted overlay carrier BEEF objects to WAN/NAT clients
// over HTTP/2 Server-Sent Events (GET /v1/events/topics?topics=...), complementing
// LAN/VPC BRC-223 UDP multicast with zero steady-state POST /lookup polling.
type sseTopicHub struct {
	mu        sync.RWMutex
	subs      map[*sseTopicSub]struct{}
	stopCh    chan struct{}
	closeOnce sync.Once
}

func newSSETopicHub() *sseTopicHub {
	return &sseTopicHub{
		subs:   make(map[*sseTopicSub]struct{}),
		stopCh: make(chan struct{}),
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

func (h *sseTopicHub) Publish(admittedTopics []string, atomicBEEF []byte) {
	if h == nil || len(admittedTopics) == 0 || len(atomicBEEF) == 0 {
		return
	}
	h.mu.RLock()
	if len(h.subs) == 0 {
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
	for sub := range h.subs {
		if len(sub.topics) > 0 {
			matched := false
			for _, t := range admittedTopics {
				if sub.topics[t] {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		select {
		case sub.ch <- frame:
		default:
			// Slow consumer: drop frame cleanly, never block overlay Submit.
		}
	}
	h.mu.RUnlock()
}

func (h *sseTopicHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	topicSet := make(map[string]bool)
	for _, raw := range strings.Split(r.URL.Query().Get("topics"), ",") {
		t := strings.TrimSpace(raw)
		if t != "" && t != "*" {
			topicSet[t] = true
		}
	}
	sub := &sseTopicSub{
		topics: topicSet,
		ch:     make(chan []byte, sseSubBufSize),
	}
	h.mu.Lock()
	if len(h.subs) >= maxSSESubscribers {
		h.mu.Unlock()
		http.Error(w, "too many topic stream subscribers", http.StatusServiceUnavailable)
		return
	}
	h.subs[sub] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.subs, sub)
		h.mu.Unlock()
	}()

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
