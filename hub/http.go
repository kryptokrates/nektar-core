package hub

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth/brc104"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	bmodule "github.com/lightwebinc/bcommon/module"
	bdnsmod "github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bstore/auth104"
	"github.com/lightwebinc/bweb/siterec"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/buildinfo"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/telemetry"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	maxSubmitTopics    = 15
	maxSubmitBodyBytes = 4 << 20
)

// Handler returns the pure bare-origin LightBSV overlay-engine HTTP surface:
//   - POST /submit, POST /lookup
//   - GET /listTopicManagers, GET /listLookupServiceProviders (with ETag / 304)
//   - POST /requestSyncResponse, POST /requestForeignGASPNode (BRC-88 GASP)
//   - GET /healthz, GET /readyz, GET /metrics
//   - Loopback-only /admin/topics, /admin/gc, /admin/checkpoint, /admin/stats
//   - Bare-domain /manifest.json (BRC-180) + /.well-known/metanet-handles/resolve (BRC-169)
func (n *Node) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", n.handleHealthz)
	mux.HandleFunc("GET /readyz", n.handleReadyz)
	mux.Handle("GET /metrics", n.withBRC104Optional(http.HandlerFunc(n.handleMetrics)))

	mux.HandleFunc(auth104.HandshakePath, n.handleBRC104Handshake)
	mux.HandleFunc("GET /manifest.json", n.handleManifestJSON)
	mux.HandleFunc("GET /.well-known/metanet-handles/resolve", n.handleWellKnownResolve)
	mux.Handle("POST /.well-known/metanet-handles/register", n.withBRC104Optional(http.HandlerFunc(n.handleWellKnownRegister)))
	mux.HandleFunc("GET /.well-known/nektar/operator", n.handleOperatorInfo)
	mux.HandleFunc("GET /.well-known/nektar/relay", n.handleRelayInfo)

	mux.HandleFunc("GET /listTopicManagers", n.handleListTopicManagers)
	mux.HandleFunc("GET /listLookupServiceProviders", n.handleListLookupServiceProviders)
	mux.Handle("POST /submit", n.withBRC104Optional(http.HandlerFunc(n.handleSubmit)))
	mux.HandleFunc("POST /lookup", n.handleLookup)

	mux.HandleFunc("POST /requestSyncResponse", n.handleRequestSyncResponse)
	mux.HandleFunc("POST /requestForeignGASPNode", n.handleRequestForeignGASPNode)

	mux.Handle("GET /admin/topics", n.withBRC104Optional(http.HandlerFunc(n.handleAdminTopicsGet)))
	mux.Handle("POST /admin/topics", n.withBRC104Optional(http.HandlerFunc(n.handleAdminTopics)))
	mux.Handle("DELETE /admin/topics/{id}", n.withBRC104Optional(http.HandlerFunc(n.handleAdminTopicsDelete)))
	mux.Handle("POST /admin/gc", n.withBRC104Optional(http.HandlerFunc(n.handleAdminGC)))
	mux.HandleFunc("POST /admin/checkpoint", n.handleAdminCheckpoint)
	mux.Handle("POST /admin/tombstone", n.withBRC104Optional(http.HandlerFunc(n.handleAdminTombstone)))
	mux.Handle("GET /admin/stats", n.withBRC104Optional(http.HandlerFunc(n.handleAdminStats)))

	if n.sseTopics != nil {
		mux.Handle("GET /v1/events/topics", n.sseTopics)
	}
	if n.bboxFastlane != nil {
		mux.Handle("POST /v1/bbox/fastlane", n.withBRC104Optional(http.HandlerFunc(n.handleBboxFastlaneSubmit)))
		mux.Handle("GET /v1/bbox/fastlane/inbox", n.withBRC104Optional(http.HandlerFunc(n.handleBboxFastlaneInbox)))
		mux.Handle("POST /v1/bbox/fastlane/ack", n.withBRC104Optional(http.HandlerFunc(n.handleBboxFastlaneAck)))
	}
	if n.syncRing != nil {
		mux.Handle("POST /v1/sync/transfer", n.withBRC104Optional(http.HandlerFunc(n.handleSyncRingTransfer)))
		mux.Handle("POST /v1/sync/push", n.withBRC104Optional(http.HandlerFunc(n.handleSyncRingPush)))
		mux.Handle("GET /v1/sync/pull", n.withBRC104Optional(http.HandlerFunc(n.handleSyncRingPull)))
		mux.Handle("GET /v1/sync/head", n.withBRC104Optional(http.HandlerFunc(n.handleSyncRingHead)))
	}
	if n.syncRendezvous != nil {
		mux.Handle("POST /v1/sync/rendezvous", n.withBRC104Optional(http.HandlerFunc(n.handleSyncRendezvousPost)))
		mux.Handle("GET /v1/sync/rendezvous", n.withBRC104Optional(http.HandlerFunc(n.handleSyncRendezvousGet)))
	}
	if n.turnSrv != nil {
		mux.Handle("POST /v1/sync/turn-credentials", n.withBRC104Optional(http.HandlerFunc(n.handleSyncTURNCredentials)))
	}
	mux.Handle("POST /v1/notarize/root", n.withBRC104Optional(http.HandlerFunc(n.handleNotarizeRoot)))
	mux.HandleFunc("GET /v1/notarize/proof/{hubLeaf}", n.handleGetNotarizeProof)
	mux.HandleFunc("GET /v1/packs", n.handleListPacks)
	mux.HandleFunc("GET /v1/packs/{id}", n.handleGetPack)
	mux.Handle("POST /v1/packs", n.withBRC104Optional(http.HandlerFunc(n.handlePublishPack)))
	mux.HandleFunc("GET /v1/offers", n.handleListOffers)
	mux.HandleFunc("GET /v1/offers/fraud-proofs", n.handleListOfferFraudProofs)
	mux.HandleFunc("POST /v1/offers/fraud-proofs", n.handleReportOfferFraudProof)
	mux.HandleFunc("GET /v1/offers/{id}/manifest", n.handleGetOfferManifest)
	mux.Handle("POST /v1/offers", n.withBRC104Optional(http.HandlerFunc(n.handlePublishOffer)))
	mux.Handle("DELETE /v1/offers/{id}", n.withBRC104Optional(http.HandlerFunc(n.handleRevokeOffer)))
	mux.HandleFunc("GET /v1/offers/tunnel/stream", n.handleOfferTunnelStream)
	mux.HandleFunc("POST /v1/offers/tunnel/reply", n.handleOfferTunnelReply)
	mux.HandleFunc("POST /v1/offers/{id}/adjudicate", func(w http.ResponseWriter, r *http.Request) {
		n.handleOfferTunnelRelay(w, r, "/v1/adjudicate")
	})
	mux.HandleFunc("POST /v1/offers/{id}/adjudicate/batch", func(w http.ResponseWriter, r *http.Request) {
		n.handleOfferTunnelRelay(w, r, "/v1/adjudicate/batch")
	})
	if n.chirpHost != nil {
		n.chirpHost.RegisterUploadAndObjectRoutes(mux)
	}
	if n.headerHandler != nil {
		mux.Handle("GET /v1/tip", n.headerHandler)
		mux.Handle("GET /v1/root/{height}", n.headerHandler)
		mux.Handle("GET /v1/header/{hash}", n.headerHandler)
		mux.Handle("GET /chaintracks/v2/height", n.headerHandler)
		mux.Handle("GET /chaintracks/v2/header/height/{height}", n.headerHandler)
	}
	return withHubMaxBodyGuard(mux)
}

func withHubMaxBodyGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/v1/events/topics" || p == "/v1/offers/tunnel/stream" || strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
		}
		if r.Body != nil && r.Body != http.NoBody {
			maxBytes := int64(16 << 20) // 16 MiB default overlay/GASP ceiling
			if strings.HasPrefix(p, "/chirp/v1/uploads/") {
				maxBytes = 68 << 20 // 68 MiB for CHIRP object uploads
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func (n *Node) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"network":         n.net,
		"version":         buildinfo.CleanVersion(),
		"protocolVersion": buildinfo.APIProtocolVersion,
		"wireVersion":     buildinfo.MarketWireVersion,
	})
}

func (n *Node) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if !n.Ready() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "starting"})
		return
	}
	if n.dataDir != "" {
		if err := sysutil.CheckDiskCircuitBreaker(n.dataDir, 512<<20, 0); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "degraded",
				"reason": "disk_space_low",
				"detail": err.Error(),
			})
			return
		}
	}
	if n.net == "main" || n.net == "testnet" {
		if age, height, ok := n.LatestHeaderAge(); ok && age > 2*time.Hour {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status":       "degraded",
				"reason":       "spv_headers_stale",
				"tipHeight":    height,
				"headerAgeSec": int64(age.Seconds()),
			})
			return
		}
	}
	lastSync, lagSec, syncErrs, peerCnt := n.GASPSyncMetrics()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ready",
		"network":          n.net,
		"version":          buildinfo.CleanVersion(),
		"topics":           len(n.Topics()),
		"lookups":          len(n.Lookups()),
		"gaspPeers":        peerCnt,
		"gaspLastSyncUnix": lastSync,
		"gaspLagSeconds":   int64(lagSec),
		"gaspSyncErrors":   syncErrs,
		"sseSubscribers":   n.SSESubscriberCount(),
	})
}

// Telemetry returns the node's Prometheus/OpenMetrics collector.
func (n *Node) Telemetry() *telemetry.Collector {
	if n == nil {
		return nil
	}
	n.telMu.RLock()
	t := n.tel
	n.telMu.RUnlock()
	return t
}

// SetTelemetry binds a shared telemetry.Collector (e.g. when embedded in server.App).
func (n *Node) SetTelemetry(c *telemetry.Collector) {
	if n == nil || c == nil {
		return
	}
	n.telMu.Lock()
	n.tel = c
	n.telMu.Unlock()
}

type hubBRC104CallerKey struct{}

type hubBRC104Recorder struct {
	headers http.Header
	body    bytes.Buffer
	status  int
}

func (r *hubBRC104Recorder) Header() http.Header { return r.headers }
func (r *hubBRC104Recorder) WriteHeader(code int) {
	r.status = code
}
func (r *hubBRC104Recorder) Write(b []byte) (int, error) {
	return r.body.Write(b)
}

func (n *Node) handleBRC104Handshake(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.auth104 == nil {
		auth104.Write(w, auth104.Error(http.StatusNotFound, "ERR_NOT_FOUND", "this host offers no BRC-104 authentication"))
		return
	}
	n.auth104.Handshake(w, r)
}

func (n *Node) withBRC104Optional(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n == nil || n.auth104 == nil || r.Header.Get(brc104.HeaderRequestID) == "" {
			next.ServeHTTP(w, r)
			return
		}
		n.auth104.Serve(w, r, maxSubmitBodyBytes, func(ctx context.Context, req *http.Request, body []byte, who *auth104.Caller) auth104.Reply {
			if who != nil {
				ctx = context.WithValue(ctx, hubBRC104CallerKey{}, who)
			}
			cloned := req.Clone(ctx)
			cloned.Body = io.NopCloser(bytes.NewReader(body))
			rec := &hubBRC104Recorder{headers: make(http.Header), status: http.StatusOK}
			next.ServeHTTP(rec, cloned)
			return auth104.Reply{
				Status:  rec.status,
				Headers: rec.headers,
				Body:    rec.body.Bytes(),
			}
		})
	})
}

// BRC104Caller returns the verified 66-hex compressed BSV identity key when the request was mutually authenticated via BRC-104.
func (n *Node) BRC104Caller(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	if who, ok := r.Context().Value(hubBRC104CallerKey{}).(*auth104.Caller); ok && who != nil && strings.TrimSpace(who.Hex) != "" {
		return strings.ToLower(strings.TrimSpace(who.Hex)), true
	}
	return "", false
}

func (n *Node) isOperatorAuthorized(r *http.Request) bool {
	if isLoopbackRemote(r) {
		return true
	}
	if callerPub, ok := n.BRC104Caller(r); ok && len(n.operatorPubKeys) > 0 && n.operatorPubKeys[callerPub] {
		return true
	}
	return false
}

func (n *Node) isMetricsAuthorized(r *http.Request) bool {
	if n.isOperatorAuthorized(r) {
		return true
	}
	if n.metricsToken == "" {
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	bearer, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(bearer)), []byte(n.metricsToken)) == 1
}

func writeHubPromGauge(b *strings.Builder, name, help, netLbl string, val float64) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n%s{network=%q} %g\n", name, help, name, name, netLbl, val)
}

func writeHubPromCounter(b *strings.Builder, name, help, netLbl string, val float64) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s counter\n%s{network=%q} %g\n", name, help, name, name, netLbl, val)
}

func (n *Node) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !n.isMetricsAuthorized(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "metrics requires direct loopback or Authorization: Bearer <OVERLAY_METRICS_TOKEN>"})
		return
	}
	n.metricsCacheMu.Lock()
	if len(n.metricsCache) > 0 && time.Since(n.metricsCacheAt) < time.Second {
		cached := n.metricsCache
		n.metricsCacheMu.Unlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(cached)
		return
	}
	n.metricsCacheMu.Unlock()

	payload := n.buildHubMetricsPayload()
	n.metricsCacheMu.Lock()
	n.metricsCache = payload
	n.metricsCacheAt = time.Now()
	n.metricsCacheMu.Unlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (n *Node) buildHubMetricsPayload() []byte {
	lastSync, lagSec, syncErrs, peerCnt := n.GASPSyncMetrics()
	sseSubs := n.SSESubscriberCount()

	tel := n.Telemetry()
	netLbl := telemetry.NormalizeNetwork(n.net)
	if tel != nil {
		tel.SetGASPSyncLag(lagSec)
		tel.SetHubActiveSubscriptions(sseSubs)
		netLbl = tel.Network()
	}

	var b strings.Builder
	if tel != nil {
		if raw, err := tel.GatherText(); err == nil && len(raw) > 0 {
			b.Write(raw)
		}
	}

	writeHubPromGauge(&b, "overlay_go_ready", "1 if the LightBSV overlay host has finished restoring state and is ready.", netLbl, float64(boolToInt(n.Ready())))
	writeHubPromCounter(&b, "overlay_go_poison_skipped_total", "Total poison records skipped during overlay restore.", netLbl, float64(n.PoisonFramesSkipped()))
	if !n.startedAt.IsZero() {
		writeHubPromGauge(&b, "nektar_uptime_seconds", "Seconds since nektar hub started.", netLbl, time.Since(n.startedAt).Seconds())
	}
	writeHubPromGauge(&b, "nektar_hub_gasp_peers", "Number of configured BRC-88 GASP peer replicas.", netLbl, float64(peerCnt))
	writeHubPromGauge(&b, "nektar_hub_gasp_last_sync_unix", "Unix timestamp of last clean BRC-88 GASP peer sync round.", netLbl, float64(lastSync))
	writeHubPromGauge(&b, "nektar_hub_gasp_lag_seconds", "Seconds elapsed since last clean BRC-88 GASP sync with configured peers.", netLbl, lagSec)
	writeHubPromCounter(&b, "nektar_hub_gasp_errors_total", "Total failed BRC-88 GASP or Replayer sync rounds.", netLbl, float64(syncErrs))
	writeHubPromGauge(&b, "nektar_hub_sse_subscribers", "Connected WAN/NAT topic stream SSE subscribers on this Hub.", netLbl, float64(sseSubs))
	if n.sseTopics != nil {
		wSent, wDrop := n.sseTopics.WakeupStats()
		writeHubPromCounter(&b, "nektar_hub_sse_wakeups_sent_total", "Total O(1) scoped SSE wakeup frames sent.", netLbl, float64(wSent))
		writeHubPromCounter(&b, "nektar_hub_sse_wakeups_dropped_total", "Total scoped SSE wakeup frames dropped for slow consumers.", netLbl, float64(wDrop))
	}
	if n.syncRing != nil {
		sCtx, sCancel := context.WithTimeout(context.Background(), 2*time.Second)
		srs := n.syncRing.stats(sCtx)
		sCancel()
		writeHubPromCounter(&b, "nektar_hub_sync_pushes_total", "Total durable encrypted sync frames pushed.", netLbl, float64(srs.Pushes))
		writeHubPromCounter(&b, "nektar_hub_sync_pulls_total", "Total durable encrypted sync pull requests.", netLbl, float64(srs.Pulls))
		writeHubPromCounter(&b, "nektar_hub_sync_ring_paid_total", "Total BRC-105 paid Hub mailbox sync frames pushed.", netLbl, float64(srs.PaidPushes))
		writeHubPromCounter(&b, "nektar_hub_sync_ring_refused_402_total", "Total unpaid Hub mailbox sync pushes refused with HTTP 402.", netLbl, float64(srs.Refused402))
		writeHubPromCounter(&b, "nektar_hub_sync_ring_sats_earned_total", "Total satoshis earned via BRC-105 Hub mailbox sync metering.", netLbl, float64(srs.SatsEarned))
		writeHubPromGauge(&b, "nektar_hub_sync_ring_frames", "Stored encrypted delta frames in the Hub sync ring.", netLbl, float64(srs.TotalRows))
		writeHubPromGauge(&b, "nektar_hub_sync_ring_bytes", "Stored encrypted delta bytes in the Hub sync ring.", netLbl, float64(srs.TotalBytes))
	}
	if n.syncRendezvous != nil {
		writeHubPromCounter(&b, "nektar_hub_sync_rendezvous_knocks_total", "Total ephemeral RAM-only ICE signaling knocks posted.", netLbl, float64(n.syncRendezvous.knocks.Load()))
	}
	if n.stunSrv != nil {
		writeHubPromCounter(&b, "nektar_hub_stun_requests_total", "Total RFC 5389 STUN Binding responses served by this Hub.", netLbl, float64(n.stunSrv.Requests()))
	}
	if n.turnSrv != nil {
		ts := n.turnStats()
		writeHubPromGauge(&b, "nektar_hub_turn_allocations", "Active RFC 5766/8656 TURN relay allocations on this Hub.", netLbl, float64(ts.Allocations))
		writeHubPromCounter(&b, "nektar_hub_turn_credentials_issued_total", "Total TURN REST credential leases issued.", netLbl, float64(ts.CredsIssued))
		writeHubPromCounter(&b, "nektar_hub_turn_paid_leases_total", "Total BRC-105 paid TURN relay leases issued.", netLbl, float64(ts.PaidLeases))
		writeHubPromCounter(&b, "nektar_hub_turn_refused_402_total", "Total unpaid TURN lease requests refused with HTTP 402.", netLbl, float64(ts.Refused402))
		writeHubPromCounter(&b, "nektar_hub_turn_sats_earned_total", "Total satoshis earned from BRC-105 TURN relay leases.", netLbl, float64(ts.SatsEarned))
		writeHubPromCounter(&b, "nektar_hub_turn_ssrf_denied_total", "Total TURN permission requests to private/loopback/metadata IPs denied.", netLbl, float64(ts.PermissionDenied))
	}
	ps := n.PeerPushStats()
	writeHubPromCounter(&b, "nektar_hub_push_sent_total", "Total admitted carriers pushed asynchronously to sibling Hubs.", netLbl, float64(ps.Sent))
	writeHubPromCounter(&b, "nektar_hub_push_errors_total", "Total failed sibling Hub push deliveries (repaired by GASP).", netLbl, float64(ps.Errors))
	writeHubPromCounter(&b, "nektar_hub_push_shed_total", "Total sibling Hub push records shed due to bounded queue saturation.", netLbl, float64(ps.Shed))
	writeHubPromCounter(&b, "nektar_hub_uptunnel_sent_total", "Total BRC-149 records confirmed over overlay-bridge/uptunnel.", netLbl, float64(ps.UptunnelSent))
	rs := n.RelayBountyStats()
	writeHubPromCounter(&b, "nektar_hub_relay_bounties_accepted_total", "Total sender-funded NektarRelayBounty outputs accepted by this Hub.", netLbl, float64(rs.Accepted))
	writeHubPromCounter(&b, "nektar_hub_relay_bounties_claimed_total", "Total NektarRelayBounty outputs claimed on-chain upon bbr delivery receipt.", netLbl, float64(rs.Claimed))
	writeHubPromCounter(&b, "nektar_hub_relay_sats_claimed_total", "Total satoshis claimed on-chain from NektarRelayBounty delivery receipts.", netLbl, float64(rs.SatsClaimed))
	writeHubPromCounter(&b, "nektar_hub_relay_refused_402_total", "Total unpaid tm_bbox_* envelope submissions refused with HTTP 402.", netLbl, float64(rs.Refused402))

	if n.dataDir != "" {
		if ds, err := sysutil.DiskUsage(n.dataDir); err == nil {
			writeHubPromGauge(&b, "nektar_disk_free_bytes", "Free filesystem bytes on the Hub data directory mount.", netLbl, float64(ds.FreeBytes))
			writeHubPromGauge(&b, "nektar_disk_free_ratio", "Fraction of free filesystem capacity (0.0..1.0) on the Hub data mount.", netLbl, ds.AvailRatio)
		}
	}
	if age, height, ok := n.LatestHeaderAge(); ok {
		writeHubPromGauge(&b, "nektar_spv_tip_height", "Highest witnessed PoW block header height.", netLbl, float64(height))
		writeHubPromGauge(&b, "nektar_spv_tip_age_seconds", "Age in seconds of the highest witnessed PoW block header.", netLbl, age.Seconds())
	} else {
		writeHubPromGauge(&b, "nektar_spv_tip_height", "Highest witnessed PoW block header height.", netLbl, 0)
		writeHubPromGauge(&b, "nektar_spv_tip_age_seconds", "Age in seconds of the highest witnessed PoW block header.", netLbl, 0)
	}
	if sc, ok := any(n.tracker).(interface{ SourceCounts() (uint64, uint64) }); ok {
		laneHits, anchorHits := sc.SourceCounts()
		fmt.Fprintf(&b, "# HELP nektar_headers_source_total Block headers served by source.\n# TYPE nektar_headers_source_total counter\n")
		fmt.Fprintf(&b, "nektar_headers_source_total{network=%q,source=\"lane\"} %d\n", netLbl, laneHits)
		fmt.Fprintf(&b, "nektar_headers_source_total{network=%q,source=\"anchor\"} %d\n", netLbl, anchorHits)
	}
	n.writeSimpleHostMetrics(&b, netLbl)
	return []byte(b.String())
}

func (n *Node) writeSimpleHostMetrics(b *strings.Builder, netLbl string) {
	if n.host == nil {
		return
	}
	n.host.metricsMu.Lock()
	defer n.host.metricsMu.Unlock()

	ckeys := make([]string, 0, len(n.host.counters))
	for k := range n.host.counters {
		ckeys = append(ckeys, k)
	}
	sort.Strings(ckeys)
	for _, name := range ckeys {
		series := n.host.counters[name]
		if len(series) == 0 {
			continue
		}
		fmt.Fprintf(b, "# HELP %s LightBSV overlay module counter.\n# TYPE %s counter\n", name, name)
		lkeys := make([]string, 0, len(series))
		for l := range series {
			lkeys = append(lkeys, l)
		}
		sort.Strings(lkeys)
		for _, l := range lkeys {
			if l == "" {
				fmt.Fprintf(b, "%s{network=%q} %g\n", name, netLbl, series[l])
			} else {
				fmt.Fprintf(b, "%s{network=%q,%s} %g\n", name, netLbl, l, series[l])
			}
		}
	}

	gkeys := make([]string, 0, len(n.host.gauges))
	for k := range n.host.gauges {
		gkeys = append(gkeys, k)
	}
	sort.Strings(gkeys)
	for _, name := range gkeys {
		fn := n.host.gauges[name]
		if fn == nil {
			continue
		}
		writeHubPromGauge(b, name, "LightBSV overlay module gauge.", netLbl, fn())
	}
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func formatOverlayMeta(name, defaultDesc string, md *overlay.MetaData) map[string]any {
	meta := map[string]any{
		"name":             name,
		"shortDescription": defaultDesc,
		"version":          buildinfo.CleanVersion(),
	}
	if md == nil {
		return meta
	}
	if md.Name != "" {
		meta["name"] = md.Name
	}
	if md.Description != "" {
		meta["shortDescription"] = md.Description
	}
	if md.Version != "" {
		meta["version"] = md.Version
	}
	if md.Icon != "" {
		meta["iconURL"] = md.Icon
	}
	if md.InfoUrl != "" {
		meta["informationURL"] = md.InfoUrl
	}
	return meta
}

func writeJSONWithETag(w http.ResponseWriter, r *http.Request, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (n *Node) handleListTopicManagers(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	n.mu.Lock()
	out := make(map[string]map[string]any, len(n.topics))
	for name, tm := range n.topics {
		out[name] = formatOverlayMeta(name, "LightBSV overlay topic manager", tm.GetMetaData())
	}
	for askerID, leaseMap := range n.adminTopicLeases {
		for topic, exp := range leaseMap {
			if now.After(exp) {
				delete(leaseMap, topic)
				continue
			}
			if _, exists := out[topic]; !exists {
				out[topic] = formatOverlayMeta(topic, "Leased dynamic overlay topic", nil)
			}
		}
		if len(leaseMap) == 0 {
			delete(n.adminTopicLeases, askerID)
		}
	}
	n.mu.Unlock()
	writeJSONWithETag(w, r, out)
}

func (n *Node) handleListLookupServiceProviders(w http.ResponseWriter, r *http.Request) {
	n.mu.RLock()
	out := make(map[string]map[string]any, len(n.lookups))
	for name, ls := range n.lookups {
		out[name] = formatOverlayMeta(name, "LightBSV overlay lookup service", ls.GetMetaData())
	}
	n.mu.RUnlock()
	writeJSONWithETag(w, r, out)
}

func (n *Node) handleSubmit(w http.ResponseWriter, r *http.Request) {
	if !n.Ready() {
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "overlay host starting"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxSubmitBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if len(raw) > maxSubmitBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
			"error": fmt.Sprintf("submission exceeds max %d bytes", maxSubmitBodyBytes),
		})
		return
	}
	var topics []string
	if hdr := strings.TrimSpace(r.Header.Get("X-Topics")); hdr != "" {
		if err := json.Unmarshal([]byte(hdr), &topics); err != nil {
			for t := range strings.SplitSeq(hdr, ",") {
				if t = strings.TrimSpace(t); t != "" {
					topics = append(topics, t)
				}
			}
		}
	}
	if len(topics) == 0 || len(topics) > maxSubmitTopics {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "X-Topics header with 1..15 topics is required"})
		return
	}
	if n.nodePushID != "" {
		w.Header().Set(PushNodeHeader, n.nodePushID)
	}
	hopMeta := parseIncomingPushHop(r, n.nodePushID, n.maxPushHops)
	hopMeta.relayBountyHdr = strings.TrimSpace(r.Header.Get(RelayBountyHeader))
	if callerPub, ok := n.BRC104Caller(r); ok {
		hopMeta.callerPubHex = callerPub
		if len(n.operatorPubKeys) > 0 && n.operatorPubKeys[callerPub] {
			hopMeta.isOperatorAuth = true
		}
	}
	submitCtx := withPushHopMeta(r.Context(), hopMeta)
	var steak overlay.Steak
	if n.bridgeTrust != nil && n.bridgeTrust.Verify(r, raw) {
		steak, err = n.SubmitBridgeVerified(submitCtx, raw, topics)
	} else {
		if n.submitLimiter != nil && !n.submitLimiter.AllowRequest(r) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": ErrRateLimited.Error()})
			return
		}
		steak, err = n.Submit(submitCtx, raw, topics)
	}
	if err != nil {
		if errors.Is(err, ErrRelayFeeRequired) {
			n.writeRelay402Challenge(w)
			return
		}
		if errors.Is(err, ErrHubTakedown) && n.denyList != nil {
			n.denyList.WriteHTTP451(w, err.Error())
			return
		}
		code := http.StatusBadRequest
		switch {
		case errors.Is(err, ErrRateLimited):
			code = http.StatusTooManyRequests
		case errors.Is(err, ErrHubTransient):
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-BSV-Engine-Format")), "steak") {
		writeJSON(w, http.StatusOK, map[string]overlay.Steak{"STEAK": steak})
		return
	}
	writeJSON(w, http.StatusOK, steak)
}

func (n *Node) handleLookup(w http.ResponseWriter, r *http.Request) {
	if !n.Ready() {
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "overlay host starting"})
		return
	}
	if n.lookupLimiter != nil && !n.lookupLimiter.AllowRequest(r) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": ErrRateLimited.Error()})
		return
	}
	var q lookup.LookupQuestion
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&q); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if n.denyList != nil && len(q.Query) > 0 {
		var qm map[string]any
		if json.Unmarshal(q.Query, &qm) == nil {
			for _, field := range []struct{ key, kind string }{
				{"txid", policy.DenyKindTxID},
				{"pub", policy.DenyKindPubKey},
				{"identityKey", policy.DenyKindPubKey},
				{"handle", policy.DenyKindHandle},
			} {
				if v, _ := qm[field.key].(string); strings.TrimSpace(v) != "" {
					if reason, blocked := n.denyList.Check(field.kind, v); blocked {
						n.denyList.WriteHTTP451(w, reason)
						return
					}
				}
			}
		}
	}
	ans, err := n.Lookup(r.Context(), &q)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeLookupAnswerJSON(w, ans)
}

type hydratedOutputWire struct {
	Beef        []byte `json:"beef"`
	OutputIndex uint32 `json:"outputIndex"`
	Context     []byte `json:"context,omitempty"`
}

func writeLookupAnswerJSON(w http.ResponseWriter, ans *lookup.LookupAnswer) {
	if ans == nil {
		writeJSON(w, http.StatusOK, &lookup.LookupAnswer{Type: lookup.AnswerTypeOutputList})
		return
	}
	if ans.Type == lookup.AnswerTypeOutputList {
		if hydrated, ok := ans.Result.([]bmodule.HydratedOutput); ok {
			outs := make([]hydratedOutputWire, len(hydrated))
			for i, h := range hydrated {
				outs[i] = hydratedOutputWire{
					Beef:        h.Beef,
					OutputIndex: h.OutputIndex,
					Context:     h.Context,
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"type":    lookup.AnswerTypeOutputList,
				"outputs": outs,
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, ans)
}

func (n *Node) handleAdminTopicsGet(w http.ResponseWriter, r *http.Request) {
	if !n.isOperatorAuthorized(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin/topics requires loopback or BRC-104 operator identity"})
		return
	}
	now := time.Now()
	n.mu.Lock()
	leases := make(map[string][]string, len(n.adminTopicLeases))
	for askerID, m := range n.adminTopicLeases {
		for t, exp := range m {
			if now.After(exp) {
				delete(m, t)
				continue
			}
			leases[askerID] = append(leases[askerID], t)
		}
		if len(m) == 0 {
			delete(n.adminTopicLeases, askerID)
		}
	}
	n.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"topics": n.Topics(),
		"leases": leases,
	})
}

func (n *Node) handleAdminTopicsDelete(w http.ResponseWriter, r *http.Request) {
	if !n.isOperatorAuthorized(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin/topics requires loopback or BRC-104 operator identity"})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	n.mu.Lock()
	delete(n.adminTopicLeases, id)
	n.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (n *Node) handleAdminTopics(w http.ResponseWriter, r *http.Request) {
	if !n.isOperatorAuthorized(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin/topics requires loopback or BRC-104 operator identity"})
		return
	}
	var req struct {
		ID         string              `json:"id"`
		TTLSeconds int64               `json:"ttl_seconds"`
		Settings   map[string][]string `json:"settings"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	if req.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id is required"})
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > 7*24*time.Hour {
		ttl = 7 * 24 * time.Hour
	}
	exp := time.Now().Add(ttl)

	var requested, mounted []string
	seen := map[string]bool{}
	seenMounted := map[string]bool{}
	addMounted := func(tp string) {
		if tp != "" && !seenMounted[tp] {
			seenMounted[tp] = true
			mounted = append(mounted, tp)
		}
	}

	for key, list := range req.Settings {
		upperKey := strings.ToUpper(strings.TrimSpace(key))
		for _, item := range list {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			switch upperKey {
			case "BDNS_ZONES":
				z, ok := bdnsmod.ParseZone(strings.ToLower(item))
				if !ok {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "BDNS_ZONES item must be 64 lower-case hex digits"})
					return
				}
				tp, err := n.RegisterBdnsZone(r.Context(), z)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				requested = append(requested, tp)
				addMounted(tp)
			case "BWEB_SITES":
				s, ok := siterec.ParseSiteID(strings.ToLower(item))
				if !ok {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "BWEB_SITES item must be 64 lower-case hex digits"})
					return
				}
				tp, err := n.RegisterBwebSite(r.Context(), s)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				requested = append(requested, tp)
				addMounted(tp)
			default:
				if !seen[item] {
					seen[item] = true
					requested = append(requested, item)
				}
				if _, ok := n.resolveTopicManager(item); ok {
					addMounted(item)
				}
			}
		}
	}

	n.mu.Lock()
	if len(mounted) == 0 {
		delete(n.adminTopicLeases, req.ID)
	} else {
		lease := make(map[string]time.Time, len(mounted))
		for _, t := range mounted {
			lease[t] = exp
		}
		n.adminTopicLeases[req.ID] = lease
	}
	n.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"id":        req.ID,
		"topics":    requested,
		"mounted":   mounted,
		"expiresAt": exp.UTC().Format(time.RFC3339),
	})
}

func (n *Node) handleAdminGC(w http.ResponseWriter, r *http.Request) {
	if !n.isOperatorAuthorized(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin/gc requires loopback or BRC-104 operator identity"})
		return
	}
	res, ok, err := n.oeStore.TryGC(r.Context(), r.URL.Query().Get("dry_run") == "1", r.URL.Query().Get("rowless") == "1")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	prunedTopics := 0
	if r.URL.Query().Get("dry_run") != "1" {
		prunedTopics = n.PruneIdleDynamicTopics(defaultDynTopicIdleTTL)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "result": res, "prunedDynamicTopics": prunedTopics})
}

func (n *Node) handleAdminCheckpoint(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemote(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin/checkpoint is loopback-only"})
		return
	}
	var req struct {
		Dir   string `json:"dir"`
		Blobs bool   `json:"blobs"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.Dir) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "dir is required"})
		return
	}
	if err := n.Checkpoint(r.Context(), strings.TrimSpace(req.Dir), req.Blobs); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dir": req.Dir})
}

func (n *Node) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	if !n.isOperatorAuthorized(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin/stats requires loopback or BRC-104 operator identity"})
		return
	}
	st, err := n.oeStore.StatsJSON(r.Context(), r.URL.Query().Get("files") == "1")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (n *Node) handleOperatorInfo(w http.ResponseWriter, r *http.Request) {
	if n.denyList != nil {
		n.denyList.ServeOperatorInfo(w, r)
		return
	}
	policy.NewDenyList("", "", "").ServeOperatorInfo(w, r)
}

func (n *Node) handleAdminTombstone(w http.ResponseWriter, r *http.Request) {
	if !n.isOperatorAuthorized(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin/tombstone requires loopback or BRC-104 operator identity"})
		return
	}
	var req struct {
		Entry  string `json:"entry"`
		Reason string `json:"reason"`
		Blind  bool   `json:"blind"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	stored, err := n.Tombstone(r.Context(), req.Entry, req.Reason, req.Blind)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entry": stored})
}

func (n *Node) handleWellKnownResolve(w http.ResponseWriter, r *http.Request) {
	if n.denyList != nil {
		for _, qk := range []string{"handle", "name", "subject"} {
			if hv := strings.TrimSpace(r.URL.Query().Get(qk)); hv != "" {
				if reason, blocked := n.denyList.Check(policy.DenyKindHandle, hv); blocked {
					n.denyList.WriteHTTP451(w, reason)
					return
				}
			}
		}
	}
	n.mu.RLock()
	fn := n.handleResolver
	n.mu.RUnlock()
	if fn != nil {
		fn(w, r)
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "handle resolver not configured on this host"})
}

func (n *Node) handleWellKnownRegister(w http.ResponseWriter, r *http.Request) {
	n.mu.RLock()
	fn := n.handleRegistrar
	n.mu.RUnlock()
	if fn != nil {
		fn(w, r)
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "handle registrar not configured on this host"})
}

func isLoopbackHostHeader(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.HasPrefix(h, "127.0.0.1") || strings.HasPrefix(h, "localhost") || strings.HasPrefix(h, "[::1]")
}

// ManifestObject builds a strict BRC-180 + BRC-169 manifest document where every entry in
// metanet.overlays is strictly a bare origin (zero subpath prefixes).
func (n *Node) ManifestObject(domainOrigin, overlayOrigin string) map[string]any {
	domainOrigin = strings.TrimRight(strings.TrimSpace(domainOrigin), "/")
	overlayOrigin = strings.TrimRight(strings.TrimSpace(overlayOrigin), "/")
	if overlayOrigin == "" {
		overlayOrigin = domainOrigin
	}

	n.mu.RLock()
	overlays := make(map[string]string, len(n.topics)+len(n.lookups))
	for name := range n.topics {
		// Omit ephemeral dynamic dom_*/ont_*/feed_* topics from manifest.json so the manifest
		// stays O(1) constant size (dynamic topics route on-demand via the 16 fixed a..p lanes).
		if isDynamicEphemeralMarketTopic(n.net, name) {
			continue
		}
		overlays[name] = overlayOrigin
	}
	for name := range n.lookups {
		overlays[name] = overlayOrigin
	}
	hasFinger := n.lookups["ls_finger"] != nil
	hasResolver := n.handleResolver != nil
	bboxOffice := n.defaultBboxOffice
	bstoreBucket := n.defaultBstoreBucket
	borgHall := n.defaultBorgHall
	bsecretCrypt := n.defaultBsecretCrypt
	n.mu.RUnlock()

	metanet := map[string]any{
		"overlays": overlays,
	}
	if hasFinger || hasResolver || bboxOffice != "" {
		handles := map[string]any{
			"version": "1.0",
			"resolve": domainOrigin + "/.well-known/metanet-handles/resolve",
		}
		if bboxOffice != "" {
			handles["messagebox"] = bboxOffice
		}
		metanet["handles"] = handles
	}
	if bstoreBucket != "" {
		metanet["bstore"] = map[string]any{
			"defaultBucket": bstoreBucket,
			"url":           overlayOrigin,
		}
	}
	if borgHall != "" {
		metanet["borg"] = map[string]any{"defaultHall": borgHall}
	}
	if bsecretCrypt != "" {
		metanet["bsecret"] = map[string]any{"defaultCrypt": bsecretCrypt}
	}
	metanet["nektar"] = map[string]any{
		"buildVersion":        buildinfo.CleanVersion(),
		"protocolVersion":     buildinfo.APIProtocolVersion,
		"minSupportedVersion": buildinfo.MinSupportedAPIVersion,
		"wireVersion":         buildinfo.MarketWireVersion,
		"minWireVersion":      buildinfo.MinSupportedWireVersion,
		"transportMode":       "lightbsv-bare-origin",
		"supportedKinds":      []string{"want", "offer", "attestation", "retirement", "feed_update"},
		"cborExtensionRule":   "rfc9413-even-critical",
		"relay":               n.RelayDescriptor(),
		"offers": map[string]any{
			"catalogUrl":                 overlayOrigin + "/v1/offers",
			"manifestUrlTemplate":        overlayOrigin + "/v1/offers/{id}/manifest",
			"tunnelStreamUrl":            overlayOrigin + "/v1/offers/tunnel/stream",
			"tunnelReplyUrl":             overlayOrigin + "/v1/offers/tunnel/reply",
			"relayAdjudicateUrlTemplate": overlayOrigin + "/v1/offers/{id}/adjudicate",
			"capabilityManifestSchema":   RulebookCapabilityManifestSchema,
			"paymentProtocol":            "BRC-105",
			"paymentVersion":             "1.0",
			"count":                      n.offerCount(),
			"allowExternalProviders":     true,
		},
	}
	return map[string]any{"metanet": metanet}
}

func (n *Node) handleManifestJSON(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "http"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	bareOrigin := scheme + "://" + host
	doc := n.ManifestObject(bareOrigin, bareOrigin)
	metanet, _ := doc["metanet"].(map[string]any)
	brc223 := map[string]any{}
	if n.fabricSrv != nil {
		udpAP := n.fabricSrv.UDPAddr()
		if !udpAP.Addr().IsLoopback() || isLoopbackHostHeader(host) {
			brc223["udpAddr"] = udpAP.String()
		}
	}
	if n.lanRelay != nil {
		downAP := n.lanRelay.DownUDPAddr()
		if _, has := brc223["udpAddr"]; !has && (!downAP.Addr().IsLoopback() || isLoopbackHostHeader(host)) {
			brc223["udpAddr"] = downAP.String()
		}
		if pubAP := n.lanRelay.PublishAddr(); pubAP.IsValid() {
			if !pubAP.Addr().IsLoopback() || isLoopbackHostHeader(host) {
				brc223["publishAddr"] = pubAP.String()
			}
		}
	}
	if len(brc223) > 0 && metanet != nil {
		metanet["brc223"] = brc223
	}
	if n.headerHandler != nil && metanet != nil {
		metanet["headers"] = bareOrigin
	}
	if n.sseTopics != nil && metanet != nil {
		metanet["events"] = bareOrigin + "/v1/events/topics"
	}
	if n.syncRing != nil && metanet != nil {
		metanet["sync"] = bareOrigin + "/v1/sync"
		syncP2P := map[string]any{
			"rendezvousUrl":    bareOrigin + "/v1/sync/rendezvous",
			"transferUrl":      bareOrigin + "/v1/sync/transfer",
			"maxTransferBytes": bstack.MaxSyncPayloadBytes,
			"mailboxPriceSats": n.syncRing.priceSats,
			"freeDailyFrames":  n.syncRing.freeDailyPerPub,
		}
		if n.turnSrv != nil {
			syncP2P["stunAddr"] = n.turnSrv.Addr()
			syncP2P["turnCredentialsUrl"] = bareOrigin + "/v1/sync/turn-credentials"
			if n.turnMeter != nil {
				syncP2P["turnPriceSats"] = n.turnMeter.priceSats
				syncP2P["turnFreeDaily"] = n.turnMeter.freeDailyPerPub
			}
		} else if n.stunSrv != nil {
			syncP2P["stunAddr"] = n.stunSrv.Addr()
		}
		metanet["syncP2P"] = syncP2P
	}
	writeJSONWithETag(w, r, doc)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
