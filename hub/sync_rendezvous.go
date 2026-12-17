package hub

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	syncRendezvousTTL           = 2 * time.Minute
	syncRendezvousMaxCardBytes  = 4 << 10 // 4 KiB max encrypted ICE signaling card
	syncRendezvousMaxPerGroup   = 16
	syncRendezvousMaxGroups     = 8192
)

// SyncRendezvousCard is one ephemeral, RAM-only, E2E-encrypted ICE signaling knock stored
// transiently on a Hub so two paired devices behind NAT can punch a direct QUIC connection.
type SyncRendezvousCard struct {
	WriterPub string `json:"writerPub"`
	TargetPub string `json:"targetPub,omitempty"`
	SealedB64 string `json:"sealedB64"`
	CreatedAt int64  `json:"createdAt"`
}

// SyncRendezvousPostRequest submits an encrypted ICE signaling card to /v1/sync/rendezvous.
type SyncRendezvousPostRequest struct {
	GroupTag  string `json:"groupTag"`
	TargetPub string `json:"targetPub,omitempty"`
	SealedB64 string `json:"sealedB64"`
}

// SyncRendezvousListResponse returns active ephemeral signaling cards for a sync groupTag.
type SyncRendezvousListResponse struct {
	OK       bool                 `json:"ok"`
	GroupTag string               `json:"groupTag"`
	Cards    []SyncRendezvousCard `json:"cards"`
}

// hubSyncRendezvous holds strictly in-memory, 2-minute TTL ICE signaling knocks (zero disk writes!).
type hubSyncRendezvous struct {
	mu      sync.Mutex
	byTag   map[string][]SyncRendezvousCard
	knocks  atomic.Uint64
	fetches atomic.Uint64
}

func newHubSyncRendezvous() *hubSyncRendezvous {
	return &hubSyncRendezvous{
		byTag: make(map[string][]SyncRendezvousCard),
	}
}

func (r *hubSyncRendezvous) put(groupTag string, card SyncRendezvousCard, now time.Time) {
	cutoff := now.Add(-syncRendezvousTTL).Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.byTag) >= syncRendezvousMaxGroups {
		r.pruneLocked(cutoff)
	}
	if len(r.byTag) >= syncRendezvousMaxGroups {
		for k := range r.byTag {
			delete(r.byTag, k)
			break
		}
	}
	list := r.byTag[groupTag]
	kept := list[:0]
	for _, c := range list {
		if c.CreatedAt < cutoff {
			continue
		}
		// Keep latest announce/offer per (writerPub, targetPub) pair to prevent unbounded buildup.
		if c.WriterPub == card.WriterPub && c.TargetPub == card.TargetPub && len(kept) >= syncRendezvousMaxPerGroup/2 {
			continue
		}
		kept = append(kept, c)
	}
	kept = append(kept, card)
	if len(kept) > syncRendezvousMaxPerGroup {
		kept = kept[len(kept)-syncRendezvousMaxPerGroup:]
	}
	r.byTag[groupTag] = kept
	r.knocks.Add(1)
}

func (r *hubSyncRendezvous) list(groupTag string, now time.Time) []SyncRendezvousCard {
	cutoff := now.Add(-syncRendezvousTTL).Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.byTag[groupTag]
	if len(list) == 0 {
		r.fetches.Add(1)
		return []SyncRendezvousCard{}
	}
	out := make([]SyncRendezvousCard, 0, len(list))
	kept := list[:0]
	for _, c := range list {
		if c.CreatedAt < cutoff {
			continue
		}
		kept = append(kept, c)
		out = append(out, c)
	}
	if len(kept) == 0 {
		delete(r.byTag, groupTag)
	} else {
		r.byTag[groupTag] = kept
	}
	r.fetches.Add(1)
	return out
}

func (r *hubSyncRendezvous) prune(now time.Time) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.pruneLocked(now.Add(-syncRendezvousTTL).Unix())
	r.mu.Unlock()
}

func (r *hubSyncRendezvous) pruneLocked(cutoff int64) {
	for tag, list := range r.byTag {
		kept := list[:0]
		for _, c := range list {
			if c.CreatedAt >= cutoff {
				kept = append(kept, c)
			}
		}
		if len(kept) == 0 {
			delete(r.byTag, tag)
		} else {
			r.byTag[tag] = kept
		}
	}
}

func (n *Node) handleSyncRendezvousPost(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.syncRendezvous == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sync rendezvous not enabled on this hub"})
		return
	}
	if n.submitLimiter != nil && !n.submitLimiter.AllowRequest(r) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": ErrRateLimited.Error()})
		return
	}
	callerPub, hasBRC104 := n.BRC104Caller(r)
	if !hasBRC104 && !isLoopbackRemote(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 authentication required for /v1/sync/rendezvous"})
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, syncRendezvousMaxCardBytes*2+4096))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read body: " + err.Error()})
		return
	}
	var req SyncRendezvousPostRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	tag := strings.ToLower(strings.TrimSpace(req.GroupTag))
	if !syncGroupTagRe.MatchString(tag) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid groupTag: expected 32..64 lowercase hex chars"})
		return
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.SealedB64))
	if err != nil || len(sealed) == 0 || len(sealed) > syncRendezvousMaxCardBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or oversized sealedB64 (max 4 KiB)"})
		return
	}
	writerPub := strings.ToLower(strings.TrimSpace(callerPub))
	if writerPub == "" {
		writerPub = "loopback"
	}
	now := time.Now()
	card := SyncRendezvousCard{
		WriterPub: writerPub,
		TargetPub: strings.ToLower(strings.TrimSpace(req.TargetPub)),
		SealedB64: strings.TrimSpace(req.SealedB64),
		CreatedAt: now.Unix(),
	}
	n.syncRendezvous.put(tag, card, now)

	// Trigger O(1) scoped SSE wakeup so awake peer devices immediately initiate ICE hole punching!
	if n.sseTopics != nil {
		n.sseTopics.PublishWakeup(SSEWakeupEvent{
			Key:    "sync:" + tag,
			Seq:    0,
			Writer: writerPub,
			Hash:   "rdv:" + writerPub,
			HubTS:  card.CreatedAt,
		})
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":        true,
		"groupTag":  tag,
		"ttlSec":    int(syncRendezvousTTL.Seconds()),
		"createdAt": card.CreatedAt,
	})
}

func (n *Node) handleSyncRendezvousGet(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.syncRendezvous == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sync rendezvous not enabled on this hub"})
		return
	}
	if n.lookupLimiter != nil && !n.lookupLimiter.AllowRequest(r) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": ErrRateLimited.Error()})
		return
	}
	if _, ok := n.BRC104Caller(r); !ok && !isLoopbackRemote(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 authentication required for /v1/sync/rendezvous"})
		return
	}
	tag := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("tag")))
	if !syncGroupTagRe.MatchString(tag) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid groupTag: expected 32..64 lowercase hex chars"})
		return
	}
	cards := n.syncRendezvous.list(tag, time.Now())
	writeJSON(w, http.StatusOK, SyncRendezvousListResponse{
		OK:       true,
		GroupTag: tag,
		Cards:    cards,
	})
}
