package telemetry

import (
	"bytes"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/expfmt"
)

// NormalizeNetwork maps Nektar's internal network names onto the canonical Prometheus
// network label values: "mainnet", "testnet", or "regtest".
func NormalizeNetwork(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "main", "mainnet":
		return "mainnet"
	case "test", "testnet":
		return "testnet"
	default:
		return "regtest"
	}
}

// WalletHealthSnapshot carries point-in-time wallet UTXO and balance gauges.
type WalletHealthSnapshot struct {
	UTXOCount     int
	ConfirmedSats uint64
	PendingSats   uint64
	SweepErrors   uint64
}

// Collector owns an isolated, per-node *prometheus.Registry exposing all Track 2
// multi-hub and node observability metrics with a consistent network="..." label.
type Collector struct {
	network string
	reg     *prometheus.Registry

	// Wallet & UTXO Health
	walletUTXOCount     prometheus.Gauge
	walletConfirmedSats prometheus.Gauge
	walletPendingSats   prometheus.Gauge
	postageTreeDepth    *prometheus.GaugeVec
	sweepErrorsTotal    prometheus.Counter
	lastSweepErrSync    atomic.Uint64

	// Hub & GASP Sync
	gaspSyncLagSeconds     prometheus.Gauge
	gaspPeerErrorsTotal    *prometheus.CounterVec
	peerLabelsMu           sync.Mutex
	seenPeerLabels         map[string]struct{}
	hubActiveSubscriptions prometheus.Gauge

	// BBox & NAT Delivery
	bboxRelayLatency prometheus.Histogram
	bboxDelivery     *prometheus.CounterVec

	// SPV & Trust
	spvVerifications  *prometheus.CounterVec
	reputationUpdates prometheus.Counter

	goOnce sync.Once
}

// NewCollector constructs an isolated Prometheus collector tagged with network="mainnet|testnet|regtest".
// Never touches prometheus.DefaultRegisterer so multi-node in-process tests remain collision-free.
func NewCollector(network string) *Collector {
	netLabel := NormalizeNetwork(network)
	constLabels := prometheus.Labels{"network": netLabel}
	reg := prometheus.NewRegistry()

	c := &Collector{
		network: netLabel,
		reg:     reg,
		walletUTXOCount: prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "nektar_wallet_utxo_count",
			Help:        "Spendable UTXO count in the wallet pool.",
			ConstLabels: constLabels,
		}),
		walletConfirmedSats: prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "nektar_wallet_confirmed_sats",
			Help:        "Confirmed BUMP-verified wallet balance in satoshis.",
			ConstLabels: constLabels,
		}),
		walletPendingSats: prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "nektar_wallet_pending_sats",
			Help:        "Unconfirmed and reserved pending wallet satoshis.",
			ConstLabels: constLabels,
		}),
		postageTreeDepth: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name:        "nektar_postage_tree_depth",
			Help:        "Remaining carrier slots in active and pre-warmed postage trees.",
			ConstLabels: constLabels,
		}, []string{"tree"}),
		sweepErrorsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "nektar_sweep_errors_total",
			Help:        "Total wallet sweep and dust-consolidation errors.",
			ConstLabels: constLabels,
		}),
		gaspSyncLagSeconds: prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "nektar_gasp_sync_lag_seconds",
			Help:        "Seconds elapsed since the last clean BRC-88 GASP peer sync round.",
			ConstLabels: constLabels,
		}),
		gaspPeerErrorsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "nektar_gasp_peer_errors_total",
			Help:        "Total failed BRC-88 GASP or Replayer peer sync attempts.",
			ConstLabels: constLabels,
		}, []string{"peer"}),
		hubActiveSubscriptions: prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "nektar_hub_active_subscriptions",
			Help:        "Active WAN/NAT topic SSE and Grade S market subscriptions.",
			ConstLabels: constLabels,
		}),
		bboxRelayLatency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:        "nektar_bbox_relay_latency_seconds",
			Help:        "Latency in seconds of BBox / NAT relay carrier deliveries.",
			ConstLabels: constLabels,
			Buckets:     []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
		}),
		bboxDelivery: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "nektar_bbox_delivery_total",
			Help:        "Total BBox and NAT relay delivery outcomes by status.",
			ConstLabels: constLabels,
		}, []string{"status"}),
		spvVerifications: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "nektar_spv_verifications_total",
			Help:        "Total SPV verification outcomes across hub, market, and memory.",
			ConstLabels: constLabels,
		}, []string{"result"}),
		reputationUpdates: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "nektar_reputation_updates_total",
			Help:        "Total reputation attestation persists, EigenTrust recomputes, and outcome updates.",
			ConstLabels: constLabels,
		}),
	}

	reg.MustRegister(
		c.walletUTXOCount,
		c.walletConfirmedSats,
		c.walletPendingSats,
		c.postageTreeDepth,
		c.sweepErrorsTotal,
		c.gaspSyncLagSeconds,
		c.gaspPeerErrorsTotal,
		c.hubActiveSubscriptions,
		c.bboxRelayLatency,
		c.bboxDelivery,
		c.spvVerifications,
		c.reputationUpdates,
	)

	// Pre-initialize bounded label values to 0 so rate()/increase() queries never miss initial transitions.
	for _, tree := range []string{"market", "bbox_sale", "bbox_wallet"} {
		c.postageTreeDepth.WithLabelValues(tree).Set(0)
	}
	c.gaspPeerErrorsTotal.WithLabelValues("all").Add(0)
	for _, st := range []string{"ok", "fallback", "failed"} {
		c.bboxDelivery.WithLabelValues(st).Add(0)
	}
	for _, res := range []string{"valid", "invalid", "timeout"} {
		c.spvVerifications.WithLabelValues(res).Add(0)
	}

	return c
}

// Network returns the normalized network label ("mainnet"|"testnet"|"regtest").
func (c *Collector) Network() string {
	if c == nil {
		return "regtest"
	}
	return c.network
}

// Registry returns the underlying isolated *prometheus.Registry.
func (c *Collector) Registry() *prometheus.Registry {
	if c == nil {
		return nil
	}
	return c.reg
}

// EnableRuntimeCollectors registers Go runtime collectors once on the isolated registry.
func (c *Collector) EnableRuntimeCollectors() {
	if c == nil {
		return
	}
	c.goOnce.Do(func() {
		_ = c.reg.Register(collectors.NewGoCollector())
	})
}

// SetWalletHealth updates point-in-time wallet UTXO/balance gauges and advances the monotonic sweep error counter.
func (c *Collector) SetWalletHealth(snap WalletHealthSnapshot) {
	if c == nil {
		return
	}
	c.walletUTXOCount.Set(float64(snap.UTXOCount))
	c.walletConfirmedSats.Set(float64(snap.ConfirmedSats))
	c.walletPendingSats.Set(float64(snap.PendingSats))
	c.SyncSweepErrors(snap.SweepErrors)
}

// SetPostageDepth updates remaining carrier slots for tree ("market"|"bbox_sale"|"bbox_wallet").
func (c *Collector) SetPostageDepth(tree string, depth int) {
	if c == nil {
		return
	}
	if depth < 0 {
		depth = 0
	}
	c.postageTreeDepth.WithLabelValues(strings.TrimSpace(tree)).Set(float64(depth))
}

// IncSweepError increments nektar_sweep_errors_total by 1.
func (c *Collector) IncSweepError() {
	if c == nil {
		return
	}
	c.sweepErrorsTotal.Inc()
}

// SyncSweepErrors monotonically advances nektar_sweep_errors_total to match an external atomic counter.
func (c *Collector) SyncSweepErrors(total uint64) {
	if c == nil {
		return
	}
	for {
		prev := c.lastSweepErrSync.Load()
		if total <= prev {
			return
		}
		if c.lastSweepErrSync.CompareAndSwap(prev, total) {
			c.sweepErrorsTotal.Add(float64(total - prev))
			return
		}
	}
}

// SetGASPSyncLag records seconds elapsed since the last clean BRC-88 GASP sync round.
func (c *Collector) SetGASPSyncLag(seconds float64) {
	if c == nil {
		return
	}
	if seconds < 0 {
		seconds = 0
	}
	c.gaspSyncLagSeconds.Set(seconds)
}

// IncGASPPeerError increments nektar_gasp_peer_errors_total for peer (plus aggregate "all").
func (c *Collector) IncGASPPeerError(peer string) {
	if c == nil {
		return
	}
	p := strings.TrimSpace(peer)
	if p == "" {
		p = "unknown"
	}
	if len(p) > 96 {
		p = p[:96]
	}
	if p != "all" && p != "unknown" {
		c.peerLabelsMu.Lock()
		if c.seenPeerLabels == nil {
			c.seenPeerLabels = make(map[string]struct{}, 64)
		}
		if _, ok := c.seenPeerLabels[p]; !ok {
			if len(c.seenPeerLabels) >= 64 {
				p = "other"
			} else {
				c.seenPeerLabels[p] = struct{}{}
			}
		}
		c.peerLabelsMu.Unlock()
	}
	c.gaspPeerErrorsTotal.WithLabelValues(p).Inc()
	if p != "all" {
		c.gaspPeerErrorsTotal.WithLabelValues("all").Inc()
	}
}

// SetHubActiveSubscriptions updates nektar_hub_active_subscriptions.
func (c *Collector) SetHubActiveSubscriptions(n int) {
	if c == nil {
		return
	}
	if n < 0 {
		n = 0
	}
	c.hubActiveSubscriptions.Set(float64(n))
}

// ObserveBBoxRelay records one BBox / NAT delivery duration and outcome ("ok"|"fallback"|"failed").
func (c *Collector) ObserveBBoxRelay(d time.Duration, status string) {
	if c == nil {
		return
	}
	sec := d.Seconds()
	if sec < 0 {
		sec = 0
	}
	c.bboxRelayLatency.Observe(sec)
	switch status {
	case "ok", "fallback", "failed":
		c.bboxDelivery.WithLabelValues(status).Inc()
	default:
		c.bboxDelivery.WithLabelValues("failed").Inc()
	}
}

// IncSPVVerification increments nektar_spv_verifications_total for result ("valid"|"invalid"|"timeout").
func (c *Collector) IncSPVVerification(result string) {
	if c == nil {
		return
	}
	switch result {
	case "valid", "invalid", "timeout":
		c.spvVerifications.WithLabelValues(result).Inc()
	default:
		c.spvVerifications.WithLabelValues("invalid").Inc()
	}
}

// IncReputationUpdate increments nektar_reputation_updates_total by 1.
func (c *Collector) IncReputationUpdate() {
	if c == nil {
		return
	}
	c.reputationUpdates.Inc()
}

// GatherText renders all registered metric families in Prometheus text exposition format 0.0.4.
func (c *Collector) GatherText() ([]byte, error) {
	if c == nil || c.reg == nil {
		return nil, nil
	}
	mfs, err := c.reg.Gather()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := expfmt.NewEncoder(&buf, expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, mf := range mfs {
		if err := enc.Encode(mf); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// HTTPHandler returns a Prometheus/OpenMetrics HTTP handler for this Collector's isolated registry.
func (c *Collector) HTTPHandler() http.Handler {
	return promhttp.HandlerFor(c.reg, promhttp.HandlerOpts{
		EnableOpenMetrics: true,
	})
}
