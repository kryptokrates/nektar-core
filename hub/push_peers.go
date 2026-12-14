package hub

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lightwebinc/overlay-bridge/uptunnel"
	"github.com/lightwebinc/shard-common/objfmt"
)

const (
	// PushHopHeader marks an inter-Hub push submission for v0.1 backward compatibility.
	PushHopHeader = "X-Nektar-Push-Hop"
	// PushTTLHeader carries the remaining inter-Hub forward hop budget (0..maxAllowedPushHops).
	PushTTLHeader = "X-Nektar-Push-TTL"
	// PushVisitedHeader lists ephemeral per-boot 16-hex Hub IDs that already forwarded this carrier.
	PushVisitedHeader = "X-Nektar-Push-Visited"
	// PushNodeHeader reports a Hub's ephemeral 16-hex push ID on /submit responses to suppress direct echo POSTs.
	PushNodeHeader = "X-Nektar-Push-Node"

	defaultMaxPushHops        = 4
	maxAllowedPushHops        = 8
	maxVisitedPushNodes       = 16
	defaultPeerPushQueueDepth = 2048
	defaultPeerPushMaxBytes   = 32 << 20 // 32 MiB bounded async push backlog
	defaultPeerPushWorkers    = 16
	maxPeerPushWorkers        = 64
	defaultPeerPushTimeout    = 8 * time.Second
)

func newNodePushID() string {
	var b [8]byte
	if _, err := crand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

func parseMaxPushHops(raw string) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return defaultMaxPushHops
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return defaultMaxPushHops
	}
	if n > maxAllowedPushHops {
		return maxAllowedPushHops
	}
	return n
}

func parsePeerPushWorkers(raw string) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return defaultPeerPushWorkers
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return defaultPeerPushWorkers
	}
	if n > maxPeerPushWorkers {
		return maxPeerPushWorkers
	}
	return n
}

func parsePushVisitedHeader(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	for tok := range strings.SplitSeq(raw, ",") {
		id := strings.ToLower(strings.TrimSpace(tok))
		if id == "" || len(id) > 32 || slices.Contains(out, id) {
			continue
		}
		out = append(out, id)
		if len(out) >= maxVisitedPushNodes {
			break
		}
	}
	return out
}

type pushHopMeta struct {
	isPeerHop      bool
	hasTTL         bool
	forwardTTL     int
	visited        []string
	excludePeer    string
	relayBountyHdr string
	callerPubHex   string
	isOperatorAuth bool
}

type pushHopCtxKey struct{}

func withPushHopMeta(ctx context.Context, meta pushHopMeta) context.Context {
	return context.WithValue(ctx, pushHopCtxKey{}, meta)
}

func withPushExcludePeer(ctx context.Context, peerOrigin string, forwardTTL int) context.Context {
	meta, _ := ctx.Value(pushHopCtxKey{}).(pushHopMeta)
	meta.isPeerHop = true
	meta.hasTTL = true
	meta.forwardTTL = forwardTTL
	meta.excludePeer = strings.TrimRight(strings.TrimSpace(peerOrigin), "/")
	return context.WithValue(ctx, pushHopCtxKey{}, meta)
}

func parseIncomingPushHop(r *http.Request, selfNodeID string, defaultMaxHops int) pushHopMeta {
	if defaultMaxHops <= 0 {
		defaultMaxHops = defaultMaxPushHops
	}
	hopHdr := strings.TrimSpace(r.Header.Get(PushHopHeader))
	ttlHdr := strings.TrimSpace(r.Header.Get(PushTTLHeader))
	visited := parsePushVisitedHeader(r.Header.Get(PushVisitedHeader))
	if hopHdr == "" && ttlHdr == "" {
		return pushHopMeta{
			isPeerHop:  false,
			hasTTL:     true,
			forwardTTL: defaultMaxHops,
		}
	}
	if selfNodeID != "" && slices.Contains(visited, strings.ToLower(selfNodeID)) {
		return pushHopMeta{
			isPeerHop:  true,
			hasTTL:     true,
			forwardTTL: 0,
			visited:    visited,
		}
	}
	if ttlHdr != "" {
		ttl, err := strconv.Atoi(ttlHdr)
		if err != nil || ttl < 0 {
			ttl = 0
		}
		if ttl > maxAllowedPushHops {
			ttl = maxAllowedPushHops
		}
		return pushHopMeta{
			isPeerHop:  true,
			hasTTL:     true,
			forwardTTL: ttl,
			visited:    visited,
		}
	}
	// Legacy v0.1 Hub sent X-Nektar-Push-Hop: 1 without X-Nektar-Push-TTL: allow bounded
	// downstream relay across upgraded multi-hop chains while tagging visited node IDs.
	return pushHopMeta{
		isPeerHop:  true,
		hasTTL:     true,
		forwardTTL: max(0, defaultMaxHops-1),
		visited:    visited,
	}
}

func resolveForwardPushHop(ctx context.Context, selfNodeID string, defaultMaxHops int) (nextTTL int, visited []string, excludePeer string, shouldForward bool) {
	if defaultMaxHops <= 0 {
		defaultMaxHops = defaultMaxPushHops
	}
	forwardTTL := defaultMaxHops
	if ctx != nil {
		if meta, ok := ctx.Value(pushHopCtxKey{}).(pushHopMeta); ok {
			if meta.hasTTL {
				forwardTTL = meta.forwardTTL
			} else if meta.isPeerHop {
				forwardTTL = 0
			}
			visited = append([]string(nil), meta.visited...)
			excludePeer = meta.excludePeer
		}
	}
	if selfNodeID != "" {
		normID := strings.ToLower(strings.TrimSpace(selfNodeID))
		if slices.Contains(visited, normID) {
			return 0, visited, excludePeer, false
		}
		if normID != "" && len(visited) < maxVisitedPushNodes {
			visited = append(visited, normID)
		}
	}
	if forwardTTL <= 0 {
		return 0, visited, excludePeer, false
	}
	return forwardTTL - 1, visited, excludePeer, true
}

// PeerPushStats snapshots instantaneous Hub-to-Hub push & BRC-149 uptunnel telemetry.
type PeerPushStats struct {
	Sent         uint64
	Errors       uint64
	Shed         uint64
	UptunnelSent uint64
	UptunnelShed uint64
}

type peerPushJob struct {
	topics         []string
	beef           []byte
	nextTTL        int
	visited        []string
	excludePeer    string
	relayBountyHdr string
}

// peerPushHub forwards newly admitted independent-UTXO carriers asynchronously to:
//  1. Configured BRC-149 TCP fabric uptunnels (`overlay-bridge/uptunnel.Queue`), and
//  2. Sibling HTTPS overlay replicas (`OVERLAY_GASP_PEERS` / `OVERLAY_PUSH_PEERS`)
//     over `POST <peer>/submit` with loop-free bounded `X-Nektar-Push-TTL` & `X-Nektar-Push-Visited`.
//
// Both paths are strictly bounded and asynchronous so a slow or restarting peer
// never head-of-line blocks the synchronous local `POST /submit` path.
type peerPushHub struct {
	peers   []string
	client  *http.Client
	ch      chan peerPushJob
	bytes   atomic.Int64
	maxByte int64

	peerIDMu sync.RWMutex
	peerIDs  map[string]string // peer base URL -> remote X-Nektar-Push-Node ID

	utClient *uptunnel.Client
	utQueue  *uptunnel.Queue

	sent   atomic.Uint64
	errs   atomic.Uint64
	shed   atomic.Uint64
	utSent atomic.Uint64
	utShed atomic.Uint64

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newPeerPushHub(
	parentCtx context.Context,
	httpsPeers []string,
	uptunnelAddrs []string,
	httpClient *http.Client,
	workers int,
) *peerPushHub {
	if workers <= 0 {
		workers = defaultPeerPushWorkers
	}
	if workers > maxPeerPushWorkers {
		workers = maxPeerPushWorkers
	}
	cleanPeers := make([]string, 0, len(httpsPeers))
	seen := make(map[string]bool, len(httpsPeers))
	for _, raw := range httpsPeers {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" || seen[u] {
			continue
		}
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			seen[u] = true
			cleanPeers = append(cleanPeers, u)
		}
	}
	cleanUT := make([]string, 0, len(uptunnelAddrs))
	for _, a := range uptunnelAddrs {
		if a = strings.TrimSpace(a); a != "" {
			cleanUT = append(cleanUT, a)
		}
	}
	if len(cleanPeers) == 0 && len(cleanUT) == 0 {
		return nil
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultPeerPushTimeout}
	}
	ctx, cancel := context.WithCancel(parentCtx)
	h := &peerPushHub{
		peers:   cleanPeers,
		client:  httpClient,
		maxByte: defaultPeerPushMaxBytes,
		peerIDs: make(map[string]string, len(cleanPeers)),
		cancel:  cancel,
	}
	if len(cleanPeers) > 0 {
		h.ch = make(chan peerPushJob, defaultPeerPushQueueDepth)
		for range workers {
			h.wg.Go(func() { h.runHTTPWorker(ctx) })
		}
	}
	if len(cleanUT) > 0 {
		h.utClient = &uptunnel.Client{
			Addrs:       cleanUT,
			Prefer:      30 * time.Second,
			Timeout:     defaultPeerPushTimeout,
			UserTimeout: uptunnel.DefaultUserTimeout,
			Log:         slog.Default(),
		}
		h.utQueue = uptunnel.NewQueue(h.utClient, defaultPeerPushQueueDepth, slog.Default())
		h.utQueue.MaxBytes = defaultPeerPushMaxBytes
		h.wg.Go(func() { _ = h.utQueue.Run(ctx) })
	}
	return h
}

// Offer enqueues an admitted carrier non-blockingly with the default first-hop forward TTL.
func (h *peerPushHub) Offer(topics []string, atomicBEEF []byte) {
	h.OfferWithHopAndRelay(topics, atomicBEEF, defaultMaxPushHops-1, nil, "", "")
}

// OfferWithHop enqueues an admitted carrier non-blockingly for bounded multi-hop cross-Hub push replication.
func (h *peerPushHub) OfferWithHop(topics []string, atomicBEEF []byte, nextTTL int, visited []string, excludePeer string) {
	h.OfferWithHopAndRelay(topics, atomicBEEF, nextTTL, visited, excludePeer, "")
}

// OfferWithHopAndRelay enqueues an admitted carrier plus any sender-funded X-Nektar-Relay-Bounty sidecar header.
func (h *peerPushHub) OfferWithHopAndRelay(topics []string, atomicBEEF []byte, nextTTL int, visited []string, excludePeer, relayBountyHdr string) {
	if h == nil || len(topics) == 0 || len(atomicBEEF) == 0 || nextTTL < 0 {
		return
	}
	pushTopics := make([]string, 0, len(topics))
	for _, t := range topics {
		if !isReplayOnlyTopic(t) {
			pushTopics = append(pushTopics, t)
		}
	}
	if len(pushTopics) == 0 {
		return
	}

	if h.utQueue != nil && len(visited) <= 1 {
		if rec, err := objfmt.EncodeBEEFRecord(pushTopics, atomicBEEF); err == nil {
			if err := h.utQueue.Publish(context.Background(), rec, func() {
				h.utSent.Add(1)
			}); err != nil {
				h.utShed.Add(1)
			}
		}
	}

	if h.ch == nil {
		return
	}
	sz := int64(len(atomicBEEF))
	cur := h.bytes.Load()
	if cur > 0 && cur+sz > h.maxByte {
		h.shed.Add(1)
		return
	}
	cp := append([]byte(nil), atomicBEEF...)
	cpVis := append([]string(nil), visited...)
	h.bytes.Add(sz)
	select {
	case h.ch <- peerPushJob{
		topics:         pushTopics,
		beef:           cp,
		nextTTL:        nextTTL,
		visited:        cpVis,
		excludePeer:    strings.TrimRight(strings.TrimSpace(excludePeer), "/"),
		relayBountyHdr: strings.TrimSpace(relayBountyHdr),
	}:
	default:
		h.bytes.Add(-sz)
		h.shed.Add(1)
	}
}

func (h *peerPushHub) shouldSkipVisitedPeer(peer string, job peerPushJob) bool {
	if job.excludePeer != "" && strings.EqualFold(peer, job.excludePeer) {
		return true
	}
	if len(job.visited) == 0 {
		return false
	}
	h.peerIDMu.RLock()
	knownID := h.peerIDs[peer]
	h.peerIDMu.RUnlock()
	return knownID != "" && slices.Contains(job.visited, knownID)
}

func (h *peerPushHub) recordPeerNodeID(peer, rawID string) {
	id := strings.ToLower(strings.TrimSpace(rawID))
	if id == "" || len(id) > 32 {
		return
	}
	h.peerIDMu.Lock()
	h.peerIDs[peer] = id
	h.peerIDMu.Unlock()
}

func (h *peerPushHub) runHTTPWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job, ok := <-h.ch:
			if !ok {
				return
			}
			h.bytes.Add(-int64(len(job.beef)))
			h.pushJobHTTPS(ctx, job)
		}
	}
}

func (h *peerPushHub) pushJobHTTPS(ctx context.Context, job peerPushJob) {
	topicsHdr, err := json.Marshal(job.topics)
	if err != nil {
		return
	}
	ttlStr := strconv.Itoa(max(0, job.nextTTL))
	visStr := strings.Join(job.visited, ",")
	for _, peer := range h.peers {
		if h.shouldSkipVisitedPeer(peer, job) {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, defaultPeerPushTimeout)
		req, rErr := http.NewRequestWithContext(reqCtx, http.MethodPost, peer+"/submit", bytes.NewReader(job.beef))
		if rErr != nil {
			cancel()
			h.errs.Add(1)
			continue
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Topics", string(topicsHdr))
		req.Header.Set(PushHopHeader, "1")
		req.Header.Set(PushTTLHeader, ttlStr)
		if visStr != "" {
			req.Header.Set(PushVisitedHeader, visStr)
		}
		if job.relayBountyHdr != "" {
			req.Header.Set(RelayBountyHeader, job.relayBountyHdr)
		}
		resp, dErr := h.client.Do(req)
		if dErr != nil {
			cancel()
			h.errs.Add(1)
			continue
		}
		if remoteID := resp.Header.Get(PushNodeHeader); remoteID != "" {
			h.recordPeerNodeID(peer, remoteID)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			h.sent.Add(1)
		case resp.StatusCode == http.StatusPaymentRequired:
			// Paid peer refused unpaid transit cleanly (not a transport error).
		default:
			h.errs.Add(1)
		}
	}
}

func (h *peerPushHub) Stats() PeerPushStats {
	if h == nil {
		return PeerPushStats{}
	}
	st := PeerPushStats{
		Sent:         h.sent.Load(),
		Errors:       h.errs.Load(),
		Shed:         h.shed.Load(),
		UptunnelSent: h.utSent.Load(),
		UptunnelShed: h.utShed.Load(),
	}
	if h.utQueue != nil {
		qs := h.utQueue.Stats()
		if qs.Sent > st.UptunnelSent {
			st.UptunnelSent = qs.Sent
		}
		st.UptunnelShed += qs.Shed
	}
	return st
}

func (h *peerPushHub) Close() {
	if h == nil {
		return
	}
	h.cancel()
	h.wg.Wait()
	if h.utClient != nil {
		_ = h.utClient.Close()
	}
}
