package hub

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	bboxmod "github.com/lightwebinc/bbox/module"
	"github.com/lightwebinc/bcommon/guard"
	bheaders "github.com/lightwebinc/bcommon/headers"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/termsroute"
	bdnsmod "github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
	bfingermod "github.com/lightwebinc/bfinger/module"
	blogsmod "github.com/lightwebinc/blogs/module"
	borgmod "github.com/lightwebinc/borg/module"
	bsecretmod "github.com/lightwebinc/bsecret/module"
	"github.com/lightwebinc/bstore/auth104"
	"github.com/lightwebinc/bstore/storerec"
	bstoremod "github.com/lightwebinc/bstore/module"
	bwebmod "github.com/lightwebinc/bweb/module"
	"github.com/lightwebinc/bweb/siterec"
	"github.com/lightwebinc/overlay-bridge/pkg/secpverify"
	oespv "github.com/lightwebinc/overlay-bridge/pkg/spv"
	oemodule "github.com/lightwebinc/overlay-engine/pkg/module"
	"github.com/lightwebinc/shard-common/interest"
	"github.com/lightwebinc/teranode-bridge/registry"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/eventbus"
	"github.com/kryptokrates/nektar-core/fabric"
	policy "github.com/kryptokrates/nektar-core/guard"
	nektarmod "github.com/kryptokrates/nektar-core/module"
	"github.com/kryptokrates/nektar-core/p2pgasp"
	"github.com/kryptokrates/nektar-core/telemetry"
)

func init() {
	oemodule.Register(nektarmod.Name, func(h oemodule.Host) (oemodule.Module, error) {
		m, err := nektarmod.New(h.Contract(), h.Env())
		if err != nil {
			return oemodule.Module{}, err
		}
		h.Go(func(ctx context.Context) { _ = m.Start(ctx) })
		return oemodule.Module{
			Topics:  m.Module.Topics,
			Lookups: m.Module.Lookups,
		}, nil
	})
}

const maxDynamicMarketTopics = 4096

type persistedDefaultTopics struct {
	BboxOffice   string `json:"bboxOffice"`
	BstoreBucket string `json:"bstoreBucket"`
	BorgHall     string `json:"borgHall"`
	BsecretCrypt string `json:"bsecretCrypt"`
	BlogsStream  string `json:"blogsStream"`
}

// noopChainTracker satisfies chaintracker.ChainTracker strictly for offline memory/regtest tests without a tracker.
type noopChainTracker struct{}

func (noopChainTracker) IsValidRootForHeight(context.Context, *chainhash.Hash, uint32) (bool, error) {
	return true, nil
}
func (noopChainTracker) CurrentHeight(context.Context) (uint32, error) { return 1, nil }

type simpleHost struct {
	store     *OverlayStore
	metricsMu sync.Mutex
	counters  map[string]map[string]float64 // metricName -> formattedLabels -> sum
	gauges    map[string]func() float64
	obsCount  map[string]map[string]uint64
	obsSum    map[string]map[string]float64
	reg       *prometheus.Registry
}

type simpleMetrics struct{ h *simpleHost }

func formatMetricLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%q", k, labels[k])
	}
	return b.String()
}

func (m simpleMetrics) Preset(string, map[string]string) {}
func (m simpleMetrics) Inc(name string, labels map[string]string, delta float64) {
	lbl := formatMetricLabels(labels)
	m.h.metricsMu.Lock()
	if m.h.counters[name] == nil {
		m.h.counters[name] = make(map[string]float64)
	}
	m.h.counters[name][lbl] += delta
	m.h.metricsMu.Unlock()
}
func (m simpleMetrics) Observe(name string, labels map[string]string, val float64) {
	lbl := formatMetricLabels(labels)
	m.h.metricsMu.Lock()
	if m.h.obsCount[name] == nil {
		m.h.obsCount[name] = make(map[string]uint64)
		m.h.obsSum[name] = make(map[string]float64)
	}
	m.h.obsCount[name][lbl]++
	m.h.obsSum[name][lbl] += val
	m.h.metricsMu.Unlock()
}
func (m simpleMetrics) Gauge(name string, fn func() float64) {
	m.h.metricsMu.Lock()
	m.h.gauges[name] = fn
	m.h.metricsMu.Unlock()
}

func (h *simpleHost) Metrics() bmodule.Metrics { return simpleMetrics{h: h} }
func (h *simpleHost) Log(msg string, fields map[string]any) {
	if len(fields) > 0 {
		raw, _ := json.Marshal(fields)
		log.Printf("hub: %s %s", msg, string(raw))
		return
	}
	log.Printf("hub: %s", msg)
}
func (h *simpleHost) OutputBytes(ctx context.Context, op transaction.Outpoint) ([]byte, error) {
	if h.store == nil {
		return nil, nil
	}
	o, err := h.store.FindOutput(ctx, &op, nil, nil, true)
	if err != nil || o == nil || o.Beef == nil {
		return nil, err
	}
	return o.Beef.AtomicBytes(&o.Outpoint.Txid)
}

// Node is a pure LightBSV overlay-engine host replica (unmodified go-overlay-services Engine +
// overlay-engine/pkg/store + overlay-bridge/pkg/spv + GASP + ordered Replayer + bcommon/termsroute).
type Node struct {
	mu                  sync.RWMutex
	topicLocks          sync.Map // topic -> *sync.Mutex
	holdGate            sync.RWMutex
	net                 string
	dataDir             string
	ephemeralDir        string
	host                *simpleHost
	oeStore             *OverlayStore
	oeEngine            *engine.Engine
	spvVerifier         *oespv.Verifier
	spvSkipScripts      *oespv.Verifier
	bridgeTrust         *bridgeTrustVerifier
	submitLimiter       *submitRateLimiter
	lookupLimiter       *submitRateLimiter
	denyList            *policy.DenyList
	minFeeSatPerKB      uint64
	tracker             chaintracker.ChainTracker
	headerHandler       http.Handler
	transportMode       TransportMode
	propagationOff      bool
	guard               *bridgeGuard
	fabricSrv           *fabric.HubInterestServer
	lanRelay            *fabric.LanRelayServer
	sseTopics           *sseTopicHub
	dynTopicSeen        map[string]time.Time
	eventBus            *eventbus.Bus
	auth104             *auth104.Server
	hostWallet          sdkwallet.Interface
	handleResolver      http.HandlerFunc
	handleRegistrar     http.HandlerFunc
	operatorPubKeys     map[string]bool
	nektarMounted       *nektarmod.Mounted
	marketLS            *bstack.MarketLookupService
	fingerLS            *bfingermod.Service
	bstoreMounted       *bstoremod.Mounted
	bstoreStateDir      string
	bstoreBuckets       []string
	bstoreServed        []string
	chirpHost           *bstack.ChirpHost
	bdnsMounted         *bdnsmod.Mounted
	bwebMounted         *bwebmod.Mounted
	bwebSites           [][32]byte
	defaultBboxOffice   string
	defaultBstoreBucket string
	defaultBorgHall     string
	defaultBsecretCrypt string
	defaultBlogsStream  string
	topics              map[string]bmodule.TopicManager
	prechecks           map[string]oemodule.Prechecker
	lookups             map[string]bmodule.LookupService
	restoreTopics       map[string][]string
	replayers           map[string]bmodule.Replayer
	replayWalkMu        sync.Mutex
	replayCursors       map[string]any
	adminTopicLeases    map[string]map[string]time.Time
	gaspPeers           []string
	gaspInterval        time.Duration
	packsMu             sync.RWMutex
	packs               map[string]HubRulebookPack
	packZips            map[string][]byte
	offersMu            sync.RWMutex
	offers              map[string]RulebookServiceOffer
	offerTunnelMu       sync.Mutex
	offerTunnel         *offerTunnelBroker
	gaspConcurrency     int
	gaspWakeCh          chan struct{}
	gaspBudget          *termsroute.HandshakeBudget
	gaspSkipped         *gaspSkipTracker
	nodePushID          string
	maxPushHops         int
	peerPusher          *peerPushHub
	relayMgr            *hubRelayManager
	bboxFastlane        *hubBboxFastlane
	syncRing            *hubSyncRing
	syncRendezvous      *hubSyncRendezvous
	stunSrv             *p2pgasp.STUNServer
	turnSrv             *p2pgasp.STUNTURNServer
	turnMeter           *hubTURNMeter
	notarizer           *hubSponsoredNotarizer
	httpClient          *http.Client
	metricsToken        string
	startedAt           time.Time
	telMu               sync.RWMutex
	tel                 *telemetry.Collector
	metricsCacheMu      sync.Mutex
	metricsCache        []byte
	metricsCacheAt      time.Time
	poisonSkipped       atomic.Uint64
	lastGASPSyncUnix    atomic.Int64
	gaspSyncErrors      atomic.Uint64
	ready               atomic.Bool
	modCtx              context.Context
	modCancel           context.CancelFunc
	modClosers          []io.Closer
	stopCh              chan struct{}
	closeOnce           sync.Once
	wg                  sync.WaitGroup
}

type verifiedBeefKey struct{}

var hubSecpVerifyOnce sync.Once

// NewNode constructs and restores a pure LightBSV overlay host replica.
func NewNode(cfg Config) (*Node, error) {
	netName := strings.ToLower(strings.TrimSpace(cfg.Network))
	if netName == "" {
		netName = "regtest"
	}
	if (netName == "main" || netName == "testnet") && cfg.ChainTracker == nil {
		return nil, fmt.Errorf("hub: witnessed ChainTracker is required on live network %q", netName)
	}
	getenv := cfg.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if !strings.EqualFold(strings.TrimSpace(getenv("OVERLAY_SIG_VERIFIER")), "sdk") {
		hubSecpVerifyOnce.Do(secpverify.Install)
	}
	dataDir, ephemeralDir, err := resolveNodeDataDir(cfg)
	if err != nil {
		return nil, err
	}
	cleanOnErr := func(retErr error) (*Node, error) {
		if ephemeralDir != "" {
			_ = os.RemoveAll(ephemeralDir)
		}
		return nil, retErr
	}

	ctx := context.Background()
	oes, err := OpenOverlayStoreWithEnv(ctx, filepath.Join(dataDir, "overlay", "index.sqlite"), filepath.Join(dataDir, "overlay", "blobs"), cfg.Getenv)
	if err != nil {
		return cleanOnErr(err)
	}

	trk := cfg.ChainTracker
	if trk == nil {
		trk = noopChainTracker{}
	}
	bridgeTrust, btErr := loadBridgeTrustFromEnv(getenv)
	if btErr != nil {
		return cleanOnErr(btErr)
	}
	spvNet := oespv.NetworkAll
	switch netName {
	case "main":
		spvNet = oespv.NetworkMain
	case "testnet":
		spvNet = oespv.NetworkTest
	}

	tMode := cfg.TransportMode
	if tMode == "" {
		tMode = TransportPlane
	}
	gaspPeers := parsePeersList(cfg.GASPPeers, getenv("OVERLAY_GASP_PEERS"))
	gaspInterval := cfg.GASPInterval
	if gaspInterval <= 0 {
		if s := strings.TrimSpace(getenv("OVERLAY_GASP_INTERVAL_SECONDS")); s != "" {
			if sec, pErr := strconv.Atoi(s); pErr == nil {
				if sec <= 0 {
					gaspInterval = 0 // startup + event-triggered gap catch-up only (DEV-06)
				} else if sec >= 5 {
					gaspInterval = time.Duration(sec) * time.Second
				}
			}
		} else if tMode == TransportUnicast {
			// Periodic GASP repair is only enabled by default when running without a BRC-149 plane.
			gaspInterval = 5 * time.Minute
		}
	}
	gaspConc := cfg.GASPConcurrency
	if gaspConc <= 0 {
		gaspConc = 4
	}
	budget, err := termsroute.NewHandshakeBudget(termsroute.BudgetConfig{
		PerSec: 4000, Burst: 8000, PerAddressPerSec: 2000, AddressBurst: 4000,
	}, nil)
	if err != nil {
		_ = oes.Close()
		return cleanOnErr(err)
	}

	modCtx, modCancel := context.WithCancel(context.Background())
	h := &simpleHost{
		store:    oes,
		counters: make(map[string]map[string]float64),
		gauges:   make(map[string]func() float64),
		obsCount: make(map[string]map[string]uint64),
		obsSum:   make(map[string]map[string]float64),
		reg:      prometheus.NewRegistry(),
	}
	hubTel := telemetry.NewCollector(netName)
	hubTel.EnableRuntimeCollectors()
	dl := cfg.DenyList
	if dl == nil {
		if envDeny := strings.TrimSpace(getenv("NEKTAR_DENY_FILE")); envDeny != "" {
			dl = policy.NewDenyList(envDeny, getenv("NEKTAR_TAKEDOWN_POLICY_URL"), getenv("NEKTAR_ABUSE_CONTACT"))
		} else {
			dl = policy.NewDenyListFromEnv(dataDir)
		}
	}
	hostWallet := cfg.Wallet
	if hostWallet == nil {
		keyPath := ""
		if strings.TrimSpace(dataDir) != "" {
			keyPath = filepath.Join(dataDir, "hub_auth.key")
		}
		pw, wErr := bstack.LoadOrCreateHostProtoWallet(keyPath)
		if wErr != nil {
			modCancel()
			_ = oes.Close()
			return cleanOnErr(fmt.Errorf("hub: init BRC-104 host wallet: %w", wErr))
		}
		hostWallet = pw
	}
	opPubs := parseOperatorPubKeys(cfg.OperatorPubKeys, getenv("OVERLAY_OPERATOR_PUBKEYS"))
	trustedProxies := core.TrustedProxiesFromEnv()
	if tp := strings.TrimSpace(getenv("NEKTAR_TRUSTED_PROXIES")); tp != "" {
		trustedProxies = core.ParseTrustedProxies(tp)
	} else if strings.TrimSpace(getenv("NEKTAR_TRUST_PROXY")) == "1" && len(trustedProxies) == 0 {
		trustedProxies = core.ParseTrustedProxies("127.0.0.0/8,::1/128")
	}
	authSrv, aErr := auth104.New(modCtx, auth104.Config{
		Wallet:     hostWallet,
		Handshakes: auth104.Budget{Rate: 200, Burst: 400},
		PerAddress: auth104.Budget{Rate: 100, Burst: 200},
		Responses:  auth104.Budget{Rate: 250, Burst: 500},
		ClientAddr: func(r *http.Request) string {
			if addr, ok := core.ExtractTrustedClientAddr(r, trustedProxies); ok {
				return addr.String()
			}
			return r.RemoteAddr
		},
	})
	if aErr != nil {
		modCancel()
		_ = oes.Close()
		return cleanOnErr(fmt.Errorf("hub: init auth104: %w", aErr))
	}

	n := &Node{
		net:              netName,
		dataDir:          dataDir,
		ephemeralDir:     ephemeralDir,
		host:             h,
		oeStore:          oes,
		spvVerifier:      &oespv.Verifier{Tracker: trk, Network: spvNet, Finality: oespv.FinalityIgnore, Timeout: 10 * time.Second},
		spvSkipScripts:   &oespv.Verifier{Tracker: trk, Network: spvNet, Finality: oespv.FinalityIgnore, Timeout: 10 * time.Second, SkipScripts: true},
		bridgeTrust:      bridgeTrust,
		denyList:         dl,
		minFeeSatPerKB:   cfg.MinFeeSatPerKB,
		tracker:          trk,
		headerHandler:    cfg.HeaderHandler,
		transportMode:    tMode,
		propagationOff:   true,
		guard:            newBridgeGuard(),
		eventBus:         cfg.EventBus,
		auth104:          authSrv,
		hostWallet:       hostWallet,
		handleResolver:   cfg.HandleResolver,
		handleRegistrar:  cfg.HandleRegistrar,
		operatorPubKeys:  opPubs,
		topics:           make(map[string]bmodule.TopicManager),
		prechecks:        make(map[string]oemodule.Prechecker),
		lookups:          make(map[string]bmodule.LookupService),
		sseTopics:        newSSETopicHub(getenv),
		dynTopicSeen:     make(map[string]time.Time),
		restoreTopics:    make(map[string][]string),
		replayers:        make(map[string]bmodule.Replayer),
		replayCursors:    make(map[string]any),
		adminTopicLeases: make(map[string]map[string]time.Time),
		gaspPeers:        gaspPeers,
		gaspInterval:     gaspInterval,
		gaspConcurrency:  gaspConc,
		gaspWakeCh:       make(chan struct{}, 1),
		gaspBudget:       budget,
		gaspSkipped:      newGASPSkipTracker(),
		nodePushID:       newNodePushID(),
		maxPushHops:      parseMaxPushHops(getenv("OVERLAY_PUSH_MAX_HOPS")),
		submitLimiter:    newSubmitRateLimiter(getenv),
		lookupLimiter:    newLookupRateLimiter(getenv),
		httpClient:       core.SafeHTTPClientForNetwork(netName, 30*time.Second),
		metricsToken:     strings.TrimSpace(getenv("OVERLAY_METRICS_TOKEN")),
		startedAt:        time.Now(),
		tel:              hubTel,
		modCtx:           modCtx,
		modCancel:        modCancel,
		stopCh:           make(chan struct{}),
	}

	defs, err := loadOrInitDefaultTopics(filepath.Join(dataDir, "topics.json"))
	if err != nil {
		_ = n.Close()
		return nil, err
	}
	stateBase := filepath.Join(dataDir, "state")
	rm, rErr := newHubRelayManager(ctx, cfg, getenv, hostWallet, stateBase)
	if rErr != nil {
		_ = n.Close()
		return nil, rErr
	}
	n.relayMgr = rm
	n.loadReplayCursors(filepath.Join(stateBase, "gasp-cursors.json"))
	if err := n.mountAllModules(cfg, getenv, stateBase, defs); err != nil {
		_ = n.Close()
		return nil, err
	}
	if err := n.buildEngineAndAssert(); err != nil {
		_ = n.Close()
		return nil, err
	}
	if err := n.restoreOverlayModules(ctx); err != nil {
		_ = n.Close()
		return nil, err
	}
	if err := n.initFabricServer(cfg, getenv); err != nil {
		_ = n.Close()
		return nil, err
	}
	utAddrs := parsePeersList(cfg.UptunnelAddrs, getenv("OVERLAY_UPTUNNEL_ADDRS"))
	var pushHTTPS []string
	if !cfg.DisablePeerPush {
		pushHTTPS = n.gaspPeers
	}
	n.peerPusher = newPeerPushHub(n.modCtx, pushHTTPS, utAddrs, n.httpClient, parsePeerPushWorkers(getenv("OVERLAY_PUSH_WORKERS")))
	if sr, sErr := openHubSyncRing(filepath.Join(stateBase, "sync"), getenv); sErr != nil {
		_ = n.Close()
		return nil, sErr
	} else {
		n.syncRing = sr
	}
	n.syncRendezvous = newHubSyncRendezvous()
	stunListen := strings.TrimSpace(cfg.STUNListenAddr)
	if stunListen == "" {
		stunListen = strings.TrimSpace(getenv("NEKTAR_HUB_STUN_LISTEN"))
	}
	turnPubIPRaw := strings.TrimSpace(cfg.TURNPublicIP)
	if turnPubIPRaw == "" {
		turnPubIPRaw = strings.TrimSpace(getenv("NEKTAR_HUB_TURN_PUBLIC_IP"))
	}
	if stunListen != "" {
		if turnPubIPRaw != "" || cfg.TURNAllowLoopback {
			var pubIP net.IP
			if turnPubIPRaw != "" {
				pubIP = net.ParseIP(turnPubIPRaw)
			}
			minPort := cfg.TURNMinPort
			if minPort == 0 {
				if v := parsePositiveEnvInt(getenv, "NEKTAR_HUB_TURN_PORT_MIN", int(p2pgasp.DefaultTURNMinPort)); v > 0 && v <= 65535 {
					minPort = uint16(v)
				}
			}
			maxPort := cfg.TURNMaxPort
			if maxPort == 0 {
				if v := parsePositiveEnvInt(getenv, "NEKTAR_HUB_TURN_PORT_MAX", int(p2pgasp.DefaultTURNMaxPort)); v > 0 && v <= 65535 {
					maxPort = uint16(v)
				}
			}
			realm := strings.TrimSpace(cfg.TURNRealm)
			if realm == "" {
				realm = strings.TrimSpace(getenv("NEKTAR_HUB_TURN_REALM"))
			}
			ts, tErr := p2pgasp.StartSTUNTURNServer(p2pgasp.TURNConfig{
				ListenAddr:    stunListen,
				PublicIP:      pubIP,
				Realm:         realm,
				SharedSecret:  strings.TrimSpace(getenv("NEKTAR_HUB_TURN_SECRET")),
				MinPort:       minPort,
				MaxPort:       maxPort,
				AllowLoopback: cfg.TURNAllowLoopback,
			})
			if tErr != nil {
				log.Printf("hub: optional STUN/TURN server %s failed (%v); falling back to STUN-only", stunListen, tErr)
				if ss, stErr := p2pgasp.StartSTUNServer(stunListen); stErr != nil {
					log.Printf("hub: optional STUN server %s skipped: %v", stunListen, stErr)
				} else {
					n.stunSrv = ss
				}
			} else {
				n.turnSrv = ts
				n.turnMeter = newHubTURNMeter(getenv)
			}
		} else {
			if ss, stErr := p2pgasp.StartSTUNServer(stunListen); stErr != nil {
				log.Printf("hub: optional STUN server %s skipped: %v", stunListen, stErr)
			} else {
				n.stunSrv = ss
			}
		}
	}
	n.startSyncRingForwarder()
	n.ready.Store(true)

	if len(n.gaspPeers) > 0 {
		n.wg.Go(func() { n.gaspSyncLoop() })
	}
	n.wg.Go(func() { n.blobGCLoop() })
	n.initPacksFromDisk()
	n.initOffersFromDisk()
	return n, nil
}

func (n *Node) blobGCLoop() {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-n.stopCh:
			return
		case <-ticker.C:
			if n.syncRing != nil {
				pCtx, pCancel := context.WithTimeout(n.modCtx, 10*time.Second)
				n.syncRing.pruneExpired(pCtx, time.Now())
				pCancel()
			}
			if n.syncRendezvous != nil {
				n.syncRendezvous.prune(time.Now())
			}
			if n.oeStore != nil {
				gcCtx, cancel := context.WithTimeout(n.modCtx, 30*time.Second)
				_, _, _ = n.oeStore.TryGC(gcCtx, false, true)
				cancel()
			}
		}
	}
}

// DenyList exposes the active operator takedown denylist.
func (n *Node) DenyList() *policy.DenyList {
	if n == nil {
		return nil
	}
	return n.denyList
}

// Tombstone adds entry (`txid:<hex>`, `sha256:<hex>`, `root:<hex>`, `pubkey:<hex>`, `handle:<h>`)
// to the Hub's persistent DenyList and purges matching indexed outputs and raw blobs from disk
// without deleting `applied` markers (so GASP peers never resurrect tombstoned transactions).
func (n *Node) Tombstone(ctx context.Context, rawEntry, reason string, blind bool) (string, error) {
	if n == nil || n.denyList == nil {
		return "", errors.New("hub: denylist unavailable")
	}
	kind, val, _, err := policy.NormalizeDenyEntry(rawEntry)
	if err != nil {
		return "", err
	}
	stored, err := n.denyList.AddRule(rawEntry, reason, blind)
	if err != nil {
		return "", err
	}
	switch kind {
	case policy.DenyKindTxID:
		if n.marketLS != nil {
			n.marketLS.TombstoneEvict(ctx, val, "")
		}
		if h, hErr := chainhash.NewHashFromHex(val); hErr == nil && n.oeStore != nil {
			_ = n.oeStore.TombstoneTx(ctx, *h, n.Topics())
		}
	case policy.DenyKindPubKey:
		if n.marketLS != nil {
			n.marketLS.TombstoneEvict(ctx, "", val)
		}
	case policy.DenyKindSHA256, policy.DenyKindRoot:
		if hb, dErr := hex.DecodeString(val); dErr == nil && len(hb) == 32 && n.chirpHost != nil {
			var h32 [32]byte
			copy(h32[:], hb)
			n.chirpHost.TombstoneHash(h32)
		}
	}
	return stored, nil
}

func resolveNodeDataDir(cfg Config) (string, string, error) {
	if d := strings.TrimSpace(cfg.DataDir); d != "" && d != ":memory:" {
		abs, err := filepath.Abs(d)
		if err != nil {
			return "", "", err
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", "", err
		}
		return abs, "", nil
	}
	if dbp := strings.TrimSpace(cfg.DBPath); dbp != "" && dbp != ":memory:" {
		abs, err := filepath.Abs(filepath.Join(filepath.Dir(dbp), strings.TrimSuffix(filepath.Base(dbp), filepath.Ext(dbp))+"_host"))
		if err != nil {
			return "", "", err
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", "", err
		}
		return abs, "", nil
	}
	tmp, err := os.MkdirTemp("", "nektar-hub-*")
	if err != nil {
		return "", "", err
	}
	return tmp, tmp, nil
}

func loadOrInitDefaultTopics(path string) (persistedDefaultTopics, error) {
	var defs persistedDefaultTopics
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &defs)
	}
	changed := false
	if bstack.CheckBRC87Topic("tm_bbox_"+defs.BboxOffice) != nil || len(defs.BboxOffice) < 12 {
		defs.BboxOffice = bstack.NewBboxOffice("nektar")
		changed = true
	}
	if bstack.CheckBRC87Topic("tm_bstore_"+defs.BstoreBucket) != nil || len(defs.BstoreBucket) < 12 {
		defs.BstoreBucket = bstack.NewBstoreBucket("nektar")
		changed = true
	}
	if bstack.CheckBRC87Topic("tm_borg_"+defs.BorgHall) != nil || len(defs.BorgHall) < 12 {
		defs.BorgHall = bstack.NewBorgHall("nektar")
		changed = true
	}
	if bstack.CheckBRC87Topic("tm_bsecret_"+defs.BsecretCrypt) != nil || len(defs.BsecretCrypt) < 12 {
		defs.BsecretCrypt = bstack.NewBsecretCrypt("nektar")
		changed = true
	}
	if bstack.CheckBRC87Topic("tm_log_"+defs.BlogsStream) != nil || len(defs.BlogsStream) < 12 {
		defs.BlogsStream = bstack.NewBlogsStream("nektar")
		changed = true
	}
	if changed {
		raw, err := json.MarshalIndent(defs, "", "  ")
		if err != nil {
			return defs, err
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return defs, err
		}
	}
	return defs, nil
}

func withModuleDefaults(base func(string) string, defaults map[string]string) func(string) string {
	return func(k string) string {
		if v := strings.TrimSpace(base(k)); v != "" {
			return v
		}
		return defaults[k]
	}
}

// resolveModuleHeadersURL selects the headers URL passed to mounted LightBSV modules (DEV-09, Paper 008 §4):
//   1. Explicit NEKTAR_LOCAL_HEADERS_URL (sovereign local header bridge / lane server)
//   2. First `lane:<url>` or `anchor:<url>` entry in NEKTAR_HEADERS_SOURCE
//   3. Fallback per network (loopback on local/regtest, Arcade only when no sovereign source is configured)
func resolveModuleHeadersURL(network string, getenv func(string) string) string {
	if u := lookupEnvModuleHeadersURL(getenv); u != "" {
		return u
	}
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "main", "mainnet":
		return "https://arcade-v2-us-1.bsvblockchain.tech"
	case "testnet", "test":
		return "https://arcade-testnet-us-1.bsvblockchain.tech"
	default:
		return "http://127.0.0.1:8080"
	}
}

func lookupEnvModuleHeadersURL(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	if u := strings.TrimRight(strings.TrimSpace(getenv("NEKTAR_LOCAL_HEADERS_URL")), "/"); u != "" {
		return u
	}
	spec := strings.TrimSpace(getenv("NEKTAR_HEADERS_SOURCE"))
	if spec == "" {
		return ""
	}
	var fallbackAnchor string
	for part := range strings.SplitSeq(spec, ",") {
		p := strings.TrimSpace(part)
		if u, ok := strings.CutPrefix(p, "lane:"); ok {
			if u = strings.TrimRight(strings.TrimSpace(u), "/"); u != "" {
				return u
			}
		}
		if u, ok := strings.CutPrefix(p, "anchor:"); ok && fallbackAnchor == "" {
			fallbackAnchor = strings.TrimRight(strings.TrimSpace(u), "/")
		}
	}
	return fallbackAnchor
}

func (n *Node) mountAllModules(cfg Config, getenv func(string) string, stateBase string, defs persistedDefaultTopics) error {
	// 1. Nektar market module (top-level `module/` package — exact bcommon/module + bcommon/termsroute contract).
	nektarStateDir := filepath.Join(stateBase, "nektar")
	_ = os.MkdirAll(nektarStateDir, 0o700)
	lanesCSV := strings.Join(cfg.Lanes, ",")
	hallsCSV := strings.Join(cfg.Halls, ",")
	nmEnv := withModuleDefaults(getenv, map[string]string{
		"NEKTAR_NETWORK":   n.net,
		"NEKTAR_LANES":     lanesCSV,
		"NEKTAR_HALLS":     hallsCSV,
		"NEKTAR_STATE_DIR": nektarStateDir,
	})
	nmCfg, err := nektarmod.ParseConfig(nmEnv)
	if err != nil {
		return fmt.Errorf("hub: nektar module config: %w", err)
	}
	if len(cfg.DynamicTopics) > 0 {
		nmCfg.DynamicTopics = append(nmCfg.DynamicTopics, cfg.DynamicTopics...)
	}
	nmMounted, err := nektarmod.Mount(n.host, nmCfg, nil, nil, n.tracker, nil)
	if err != nil {
		return fmt.Errorf("hub: mount nektar module: %w", err)
	}
	n.nektarMounted = nmMounted
	n.marketLS = nmMounted.LS
	n.marketLS.SetBEEFLoader(n.loadMarketRecordBEEF)
	n.marketLS.SetDenyList(n.denyList)
	for _, tm := range nmMounted.Module.Topics {
		if mtm, ok := tm.(*bstack.MarketTopicManager); ok {
			mtm.Deny = n.denyList
		}
	}
	n.marketLS.SetStorageEvictor(func(eCtx context.Context, op transaction.Outpoint, topic string) {
		if n.oeStore != nil {
			_ = n.oeStore.DeleteOutput(eCtx, &op, topic)
			if d, ok := any(n.oeStore).(interface {
				DeleteAppliedTransaction(context.Context, *chainhash.Hash, string) error
			}); ok {
				_ = d.DeleteAppliedTransaction(eCtx, &op.Txid, topic)
			}
		}
	})
	n.mountModule(nmMounted.Module)
	n.modClosers = append(n.modClosers, nmMounted)
	n.startModuleBackground(nmMounted)

	// 2. bfinger (tm_finger, ls_finger).
	if cfg.EnableFinger || strings.TrimSpace(getenv("BFINGER_ENABLE")) == "1" {
		m, fErr := bfingermod.Mount(n.host, nil)
		if fErr != nil {
			return fmt.Errorf("hub: mount bfinger: %w", fErr)
		}
		n.fingerLS = m.LS
		n.mountModule(m.Module)
		n.startModuleBackground(m)
	}

	modHdrURL := resolveModuleHeadersURL(cfg.Network, getenv)

	// 3. bbox (tm_bbox_<office>, ls_bbox + BBOX_LISTEN termsroute).
	if cfg.EnableBbox || strings.TrimSpace(getenv("BBOX_OFFICES")) != "" {
		stDir := filepath.Join(stateBase, "bbox")
		_ = os.MkdirAll(stDir, 0o700)
		bCfg, bErr := bboxmod.ParseConfig(withModuleDefaults(getenv, map[string]string{
			"BBOX_OFFICES":     defs.BboxOffice,
			"BBOX_STATE_DIR":   stDir,
			"BBOX_HEADERS_URL": modHdrURL,
		}))
		if bErr != nil {
			return fmt.Errorf("hub: bbox config: %w", bErr)
		}
		m, mErr := bboxmod.Mount(n.host, bCfg, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount bbox: %w", mErr)
		}
		n.mountModule(m.Module)
		n.modClosers = append(n.modClosers, m)
		n.startModuleBackground(m)
		if len(bCfg.Offices) > 0 {
			n.defaultBboxOffice = bCfg.Offices[0]
		}
		n.bboxFastlane = newHubBboxFastlane()
	}

	// 4. blogs (tm_log_<stream>, ls_log).
	if cfg.EnableBlogs || strings.TrimSpace(getenv("BLOGS_STREAMS")) != "" {
		stDir := filepath.Join(stateBase, "blogs")
		_ = os.MkdirAll(stDir, 0o700)
		blEnv := withModuleDefaults(getenv, map[string]string{
			"BLOGS_STREAMS":   defs.BlogsStream + "=open",
			"BLOGS_STATE_DIR": stDir,
			"BLOGS_KEEP_DAYS": "30",
		})
		streams, sErr := blogsmod.ParseStreams(blEnv("BLOGS_STREAMS"))
		if sErr != nil {
			return fmt.Errorf("hub: parse BLOGS_STREAMS: %w", sErr)
		}
		ret, rErr := blogsmod.ParseRetention(blEnv)
		if rErr != nil {
			return fmt.Errorf("hub: parse blogs retention: %w", rErr)
		}
		m, mErr := blogsmod.Mount(n.host, &blogsmod.Config{Streams: streams, Retention: ret}, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount blogs: %w", mErr)
		}
		n.mountModule(m.Module)
		if cl, ok := any(m).(io.Closer); ok {
			n.modClosers = append(n.modClosers, cl)
		}
		n.startModuleBackground(m)
		if len(streams) > 0 {
			n.defaultBlogsStream = streams[0].Stream
		}
	}

	// 5. borg (tm_borg_<hall>, ls_borg + BORG_LISTEN termsroute + Replayer).
	if cfg.EnableBorg || strings.TrimSpace(getenv("BORG_HALLS")) != "" {
		stDir := filepath.Join(stateBase, "borg")
		_ = os.MkdirAll(stDir, 0o700)
		oCfg, oErr := borgmod.ParseConfig(withModuleDefaults(getenv, map[string]string{
			"BORG_HALLS":       defs.BorgHall,
			"BORG_STATE_DIR":   stDir,
			"BORG_HEADERS_URL": modHdrURL,
		}))
		if oErr != nil {
			return fmt.Errorf("hub: borg config: %w", oErr)
		}
		m, mErr := borgmod.Mount(n.host, oCfg, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount borg: %w", mErr)
		}
		n.mountModule(m.Module)
		n.modClosers = append(n.modClosers, m)
		n.startModuleBackground(m)
		if len(oCfg.Halls) > 0 {
			n.defaultBorgHall = oCfg.Halls[0]
		}
	}

	// 6. bsecret (tm_bsecret_<crypt>, ls_bsecret + BSECRET_LISTEN termsroute + Replayer).
	if cfg.EnableBsecret || strings.TrimSpace(getenv("BSECRET_CRYPTS")) != "" {
		stDir := filepath.Join(stateBase, "bsecret")
		_ = os.MkdirAll(stDir, 0o700)
		sCfg, sErr := bsecretmod.ParseConfig(withModuleDefaults(getenv, map[string]string{
			"BSECRET_CRYPTS":      defs.BsecretCrypt,
			"BSECRET_STATE_DIR":   stDir,
			"BSECRET_HEADERS_URL": modHdrURL,
		}))
		if sErr != nil {
			return fmt.Errorf("hub: bsecret config: %w", sErr)
		}
		m, mErr := bsecretmod.Mount(n.host, sCfg, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount bsecret: %w", mErr)
		}
		n.mountModule(m.Module)
		n.modClosers = append(n.modClosers, m)
		n.startModuleBackground(m)
		if len(sCfg.Crypts) > 0 {
			n.defaultBsecretCrypt = sCfg.Crypts[0]
		}
	}

	// 7. bstore (tm_bstore_<bucket>, ls_bstore + BSTORE_LISTEN termsroute + Replayer; never admits tm_bstoreblob_*).
	if cfg.EnableBstore || strings.TrimSpace(getenv("BSTORE_BUCKETS")) != "" {
		stDir := filepath.Join(stateBase, "bstore")
		_ = os.MkdirAll(stDir, 0o700)
		bsCfg, bsErr := bstoremod.ParseConfig(withModuleDefaults(getenv, map[string]string{
			"BSTORE_BUCKETS":     defs.BstoreBucket,
			"BSTORE_STATE_DIR":   stDir,
			"BSTORE_HEADERS_URL": modHdrURL,
		}))
		if bsErr != nil {
			return fmt.Errorf("hub: bstore config: %w", bsErr)
		}
		m, mErr := bstoremod.Mount(n.host, bsCfg, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount bstore: %w", mErr)
		}
		n.bstoreMounted = m
		n.bstoreStateDir = stDir
		n.bstoreBuckets = append([]string(nil), bsCfg.Buckets...)
		n.bstoreServed = append([]string(nil), bsCfg.Served...)
		n.mountModule(m.Module)
		n.modClosers = append(n.modClosers, m)
		n.startModuleBackground(m)
		if len(bsCfg.Buckets) > 0 {
			n.defaultBstoreBucket = bsCfg.Buckets[0]
		}
		var chirpDir string
		if strings.TrimSpace(n.dataDir) != "" {
			chirpDir = filepath.Join(n.dataDir, "bstore_chirp")
		}
		chHost, chErr := bstack.NewChirpHost(context.Background(), chirpDir, "", n.hostWallet)
		if chErr != nil {
			return fmt.Errorf("hub: init bstore chirp host: %w", chErr)
		}
		chHost.SetAuth104(n.auth104)
		chHost.SetDenyList(n.denyList)
		n.chirpHost = chHost
		n.configureChirpPayments(cfg, getenv)
		n.modClosers = append(n.modClosers, chHost)
	}

	// 8. bdns & bweb.
	if cfg.EnableBdns || strings.TrimSpace(getenv("BDNS_ZONES")) != "" {
		if err := n.mountBdnsModule(getenv); err != nil {
			return err
		}
	}
	if cfg.EnableBweb || strings.TrimSpace(getenv("BWEB_SITES")) != "" {
		if err := n.mountBwebModule(getenv); err != nil {
			return err
		}
	}
	return nil
}

func (n *Node) mountBdnsModule(getenv func(string) string) error {
	var zones [][32]byte
	seen := make(map[[32]byte]bool)
	for entry := range strings.SplitSeq(getenv("BDNS_ZONES"), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		z, ok := bdnsmod.ParseZone(strings.ToLower(entry))
		if !ok {
			return fmt.Errorf("hub: BDNS_ZONES: %q is not 64 lower-case hex digits", entry)
		}
		if !seen[z] {
			seen[z] = true
			zones = append(zones, z)
		}
	}
	m, err := bdnsmod.Mount(n.host, &bdnsmod.Config{Zones: zones, MaxBEEF: zonerec.DefaultMaxBEEF}, n.tracker, nil)
	if err != nil {
		return fmt.Errorf("hub: mount bdns: %w", err)
	}
	n.bdnsMounted = m
	n.mountModule(m.Module)
	n.startModuleBackground(m)
	return nil
}

func (n *Node) mountBwebModule(getenv func(string) string) error {
	if err := bwebmod.CheckNoSync(getenv("OVERLAY_SYNC_PEERS")); err != nil {
		return fmt.Errorf("hub: %w", err)
	}
	var sites [][32]byte
	seen := make(map[[32]byte]bool)
	for entry := range strings.SplitSeq(getenv("BWEB_SITES"), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		site, ok := siterec.ParseSiteID(strings.ToLower(entry))
		if !ok {
			return fmt.Errorf("hub: BWEB_SITES: %q is not 64 lower-case hex digits", entry)
		}
		if !seen[site] {
			seen[site] = true
			sites = append(sites, site)
		}
	}
	m, err := bwebmod.Mount(n.host, &bwebmod.Config{Sites: sites, MaxBEEF: siterec.DefaultMaxBEEF}, n.tracker, nil)
	if err != nil {
		return fmt.Errorf("hub: mount bweb: %w", err)
	}
	if m.LS != nil && n.tracker != nil {
		m.LS.Tip = n.tracker.CurrentHeight
	}
	n.bwebMounted = m
	n.bwebSites = sites
	n.mountModule(m.Module)
	n.startModuleBackground(m)
	return nil
}

func (n *Node) mountModule(m bmodule.Module) {
	var modTopics []string
	for t, tm := range m.Topics {
		n.topics[t] = tm
		if pc, ok := any(tm).(oemodule.Prechecker); ok {
			n.prechecks[t] = pc
		}
		modTopics = append(modTopics, t)
	}
	for name, ls := range m.Lookups {
		n.lookups[name] = ls
		n.restoreTopics[name] = append(n.restoreTopics[name], modTopics...)
		if rep, ok := ls.(bmodule.Replayer); ok {
			for _, t := range modTopics {
				n.replayers[t] = rep
			}
		}
	}
}

func (n *Node) startModuleBackground(m any) {
	if s, ok := m.(interface{ Start(context.Context) error }); ok {
		n.wg.Go(func() {
			if err := s.Start(n.modCtx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("hub: module background exited: %v", err)
			}
		})
	}
}

func (n *Node) buildEngineAndAssert() error {
	mgrs := make(map[string]engine.TopicManager, len(n.topics))
	syncCfg := make(map[string]engine.SyncConfiguration, len(n.topics))
	for t, tm := range n.topics {
		mgrs[t] = oemodule.TopicManager(tm)
		syncCfg[t] = engine.SyncConfiguration{Type: engine.SyncConfigurationNone}
	}
	lsvcs := make(map[string]engine.LookupService, len(n.lookups))
	for name, ls := range n.lookups {
		lsvcs[name] = wrapTopicScopedLookup(name, oemodule.LookupService(ls))
	}
	eng := engine.NewEngine(&engine.Config{
		Managers:          mgrs,
		LookupServices:    lsvcs,
		Storage:           n.oeStore,
		ChainTracker:      n.tracker,
		SHIPTrackers:      []string{},
		SLAPTrackers:      []string{},
		SyncConfiguration: syncCfg,
	})
	eng.Verifier = n.engineVerifier

	// LightBSV Ruling #55 & Ruling R-h startup assertions (overlay-engine/internal/host/host.go:212-220).
	switch {
	case eng.ChainTracker == nil:
		return errors.New("hub startup assertion failed: engine has no chain tracker")
	case eng.Verifier == nil:
		return errors.New("hub startup assertion failed: engine has no verifier")
	case engine.GetAdmissionStorage(eng.Storage) != nil:
		return errors.New("hub startup assertion failed: storage advertises overlay-admission-v1; must run engine ordinary path")
	case eng.Advertiser != nil || eng.Broadcaster != nil:
		return errors.New("hub startup assertion failed: advertiser or broadcaster configured; overlay host never propagates")
	}
	n.oeEngine = eng
	return nil
}

func (n *Node) engineVerifier(ctx context.Context, tx *transaction.Transaction, txid *chainhash.Hash) error {
	if b, ok := ctx.Value(verifiedBeefKey{}).(*transaction.Beef); ok && b != nil && txid != nil {
		if _, in := b.Transactions[*txid]; in {
			return nil
		}
	}
	if n.spvVerifier == nil || tx == nil {
		return nil
	}
	raw, err := tx.BEEF()
	if err != nil {
		return fmt.Errorf("%w: rebuild BEEF: %w", ErrHubRefused, err)
	}
	vd := n.spvVerifier.Verify(ctx, raw)
	switch vd.Result {
	case oespv.ResultOK:
		n.Telemetry().IncSPVVerification("valid")
		return nil
	case oespv.ResultError:
		n.Telemetry().IncSPVVerification("timeout")
		return fmt.Errorf("%w (%s): %w", ErrHubTransient, vd.Reason, vd.Err)
	default:
		n.Telemetry().IncSPVVerification("invalid")
		return fmt.Errorf("%w (%s): %w", ErrHubRefused, vd.Reason, vd.Err)
	}
}

type oeRestoreSeam struct {
	st engine.Storage
}

func (s *oeRestoreSeam) FindOutput(ctx context.Context, outpoint *transaction.Outpoint, topic string) (*bmodule.Output, error) {
	if s.st == nil || outpoint == nil {
		return nil, nil
	}
	var tp *string
	if topic != "" {
		tp = &topic
	}
	o, err := s.st.FindOutput(ctx, outpoint, tp, nil, true)
	if err != nil || o == nil {
		return nil, err
	}
	return oemodule.Output(o)
}

func (s *oeRestoreSeam) DeleteOutput(ctx context.Context, outpoint *transaction.Outpoint, topic string) error {
	if s.st == nil || outpoint == nil {
		return nil
	}
	return s.st.DeleteOutput(ctx, outpoint, topic)
}

func (s *oeRestoreSeam) DoesAppliedTransactionExist(ctx context.Context, txid *chainhash.Hash, topic string) (bool, error) {
	if s.st == nil || txid == nil {
		return false, nil
	}
	return s.st.DoesAppliedTransactionExist(ctx, &overlay.AppliedTransaction{Txid: txid, Topic: topic})
}

func (s *oeRestoreSeam) DeleteAppliedTransaction(ctx context.Context, txid *chainhash.Hash, topic string) error {
	if s.st == nil || txid == nil {
		return nil
	}
	if d, ok := s.st.(interface {
		DeleteAppliedTransaction(context.Context, *chainhash.Hash, string) error
	}); ok {
		return d.DeleteAppliedTransaction(ctx, txid, topic)
	}
	return oemodule.ErrCannotEvict
}

func (n *Node) restoreOverlayModules(ctx context.Context) error {
	if n.oeStore == nil {
		return nil
	}
	seam := &oeRestoreSeam{st: n.oeStore}
	for name, ls := range n.lookups {
		r, ok := ls.(bmodule.Restorer)
		if !ok {
			continue
		}
		ownTopics := n.restoreTopics[name]
		if len(ownTopics) == 0 {
			continue
		}
		// Stream per-topic batches and release each module's rows immediately after Restore
		// instead of caching all historical BEEF bytes across every lookup simultaneously in RAM.
		for _, topic := range ownTopics {
			var since float64
			for {
				outs, err := n.oeStore.FindUTXOsForTopic(ctx, topic, since, 512, true)
				if err != nil {
					return fmt.Errorf("hub: restore topic %s: %w", topic, err)
				}
				if len(outs) == 0 {
					break
				}
				batch := make([]bmodule.Output, 0, len(outs))
				for _, o := range outs {
					row, cErr := oemodule.Output(o)
					if cErr != nil {
						return cErr
					}
					batch = append(batch, *row)
					if o.Score+1 > since {
						since = o.Score + 1
					}
				}
				if _, err := r.Restore(ctx, batch, seam); err != nil {
					return fmt.Errorf("hub: restore lookup %s topic %s: %w", name, topic, err)
				}
				if len(outs) < 512 {
					break
				}
			}
		}
	}
	return nil
}

func (n *Node) loadOverlayTopicRows(ctx context.Context, topic string) ([]bmodule.Output, error) {
	var rows []bmodule.Output
	var since float64
	for {
		outs, err := n.oeStore.FindUTXOsForTopic(ctx, topic, since, 1000, true)
		if err != nil {
			return nil, fmt.Errorf("hub: restore topic %s: %w", topic, err)
		}
		for _, o := range outs {
			r, cErr := oemodule.Output(o)
			if cErr != nil {
				return nil, cErr
			}
			rows = append(rows, *r)
			if o.Score+1 > since {
				since = o.Score + 1
			}
		}
		if len(outs) < 1000 {
			break
		}
	}
	return rows, nil
}

func (n *Node) loadMarketRecordBEEF(ctx context.Context, op transaction.Outpoint, topic string) ([]byte, error) {
	if n.oeStore == nil {
		return nil, nil
	}
	if n.oeStore.Blobs != nil {
		if raw, err := n.oeStore.Blobs.Get(ctx, op.Txid); err == nil && len(raw) > 0 {
			return raw, nil
		}
	}
	var tp *string
	if topic != "" {
		tp = &topic
	}
	o, err := n.oeStore.FindOutput(ctx, &op, tp, nil, true)
	if err != nil || o == nil || o.Beef == nil {
		return nil, err
	}
	return o.Beef.AtomicBytes(&o.Outpoint.Txid)
}

func (n *Node) lockTopics(topics []string) func() {
	sorted := append([]string(nil), topics...)
	sort.Strings(sorted)
	held := make([]*sync.Mutex, 0, len(sorted))
	for i, t := range sorted {
		if i > 0 && sorted[i-1] == t {
			continue
		}
		v, _ := n.topicLocks.LoadOrStore(t, &sync.Mutex{})
		mu := v.(*sync.Mutex)
		mu.Lock()
		held = append(held, mu)
	}
	return func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i].Unlock()
		}
	}
}

func isAtomicBEEF(raw []byte) bool {
	return len(raw) >= 4 && raw[0] == 0x01 && raw[1] == 0x01 && raw[2] == 0x01 && raw[3] == 0x01
}

// Submit runs one BRC-22 submission through LightBSV's exact pipeline:
// single-pass ParseBeef -> overlay-bridge/pkg/spv (FinalityIgnore) -> MinFeeSatPerKB -> bmodule.WithSubmission ->
// Precheck (outside topic lock) -> sorted per-topic locks -> oestore.WithAppliedMemo -> Engine.SubmitParsedBeef.
func (n *Node) Submit(ctx context.Context, rawBEEF []byte, topics []string) (overlay.Steak, error) {
	return n.submit(ctx, rawBEEF, topics, false)
}

// SubmitBridgeVerified is Submit for a loopback submission whose X-Overlay-Bridge-Verified HMAC
// passed bridgeTrust.Verify: runs every SPV check except re-executing scripts (SkipScripts: true).
func (n *Node) SubmitBridgeVerified(ctx context.Context, rawBEEF []byte, topics []string) (overlay.Steak, error) {
	return n.submit(ctx, rawBEEF, topics, true)
}

func (n *Node) submit(ctx context.Context, rawBEEF []byte, topics []string, skipScripts bool) (overlay.Steak, error) {
	cleanTopics, err := n.normalizeAndResolveTopics(topics)
	if err != nil {
		return nil, err
	}
	if len(rawBEEF) == 0 {
		return nil, fmt.Errorf("%w: empty BEEF", ErrHubRefused)
	}
	if n.dataDir != "" {
		if dErr := core.CheckDiskCircuitBreaker(n.dataDir, 256<<20, 0.02); dErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrHubTransient, dErr)
		}
	}
	beef, tx, txid, err := guard.ParseBEEF(rawBEEF, guard.DefaultBound)
	if err != nil || tx == nil || txid == nil {
		return nil, fmt.Errorf("%w: malformed BEEF: %w", ErrHubRefused, err)
	}
	if n.denyList != nil {
		if reason, blocked := n.denyList.Check(policy.DenyKindTxID, txid.String()); blocked {
			return nil, fmt.Errorf("%w: %s", ErrHubTakedown, reason)
		}
	}
	linked := beef.FindAtomicTransactionByHash(txid)
	if linked == nil {
		linked = tx
	}

	verifier := n.spvVerifier
	if skipScripts && n.spvSkipScripts != nil {
		verifier = n.spvSkipScripts
	}
	if verifier != nil && n.tracker != nil {
		vd := verifier.Verify(ctx, rawBEEF)
		switch vd.Result {
		case oespv.ResultOK:
			n.Telemetry().IncSPVVerification("valid")
		case oespv.ResultError:
			n.Telemetry().IncSPVVerification("timeout")
			return nil, fmt.Errorf("%w: SPV reached no verdict (%s): %w", ErrHubTransient, vd.Reason, vd.Err)
		default:
			n.Telemetry().IncSPVVerification("invalid")
			return nil, fmt.Errorf("%w: SPV refused (%s): %w", ErrHubRefused, vd.Reason, vd.Err)
		}
	}

	if n.minFeeSatPerKB > 0 {
		fee, fErr := linked.GetFee()
		if fErr != nil {
			return nil, fmt.Errorf("%w: fee: %w", ErrHubRefused, fErr)
		}
		sz := uint64(linked.Size())
		if fee*1000 < n.minFeeSatPerKB*sz {
			return nil, fmt.Errorf("%w: fee %d sat for %d bytes is below %d sat/kB", ErrHubRefused, fee, sz, n.minFeeSatPerKB)
		}
	}

	admittedRcpt, forwardRelayHdr, relayErr := n.inspectAndGateBboxRelayBounty(ctx, linked, cleanTopics, skipScripts)
	if relayErr != nil {
		return nil, relayErr
	}

	ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	ectx = context.WithValue(ectx, verifiedBeefKey{}, beef)
	ectx = bmodule.WithSubmission(ectx, rawBEEF)
	ectx = bstack.WithParsedMarketTx(ectx, linked, txid)

	var pcs [4]oemodule.Prechecker
	pcSlice := pcs[:0]
	n.mu.RLock()
	for _, t := range cleanTopics {
		if pc := n.prechecks[t]; pc != nil {
			pcSlice = append(pcSlice, pc)
		}
	}
	n.mu.RUnlock()
	for _, pc := range pcSlice {
		ectx = pc.Precheck(ectx)
	}

	atomicBytes := rawBEEF
	if !isAtomicBEEF(rawBEEF) {
		atomicBytes, err = beef.AtomicBytes(txid)
		if err != nil {
			return nil, fmt.Errorf("%w: atomic BEEF: %w", ErrHubRefused, err)
		}
	}

	n.holdGate.RLock()
	defer n.holdGate.RUnlock()

	if n.oeStore != nil {
		if preCtx, pErr := n.oeStore.PrestageBlob(ectx, *txid, atomicBytes); pErr == nil {
			ectx = preCtx
		}
	}

	dir := registry.Submitted
	if skipScripts {
		dir = registry.Delivered
	}
	unseenBytes := make(map[string]bool, len(cleanTopics))
	for _, t := range cleanTopics {
		unseenBytes[t] = n.guard == nil || !n.guard.Seen(atomicBytes, t)
	}

	unlock := n.lockTopics(cleanTopics)
	defer unlock()

	ectx = n.oeStore.WithAppliedMemo(ectx)
	applied := make(map[string]bool, len(cleanTopics))
	anyAppliedBefore := false
	for _, t := range cleanTopics {
		ok, aErr := n.oeStore.DoesAppliedTransactionExist(ectx, &overlay.AppliedTransaction{Txid: txid, Topic: t})
		if aErr == nil {
			applied[t] = ok
			if ok {
				anyAppliedBefore = true
			}
			n.oeStore.RememberApplied(ectx, *txid, t, ok)
		}
	}

	steak, err := n.oeEngine.SubmitParsedBeef(ectx, beef, txid, cleanTopics, atomicBytes, nil, engine.SubmitModeCurrent, nil)
	if err != nil {
		if !anyAppliedBefore && n.oeStore != nil && n.oeStore.Blobs != nil {
			if existing, fErr := n.oeStore.FindOutputsForTransaction(ectx, txid, false); fErr == nil && len(existing) == 0 {
				_ = n.oeStore.Blobs.Delete(ectx, *txid)
			}
		}
		if errors.Is(err, bstack.ErrMarketTakedown) {
			return nil, fmt.Errorf("%w: %w", ErrHubTakedown, err)
		}
		var rf oemodule.Refusal
		switch {
		case errors.Is(err, engine.ErrUnknownTopic):
			return nil, fmt.Errorf("%w: %w", ErrHubRefused, err)
		case errors.Is(err, context.DeadlineExceeded):
			return nil, fmt.Errorf("%w: %w", ErrHubTransient, err)
		case errors.As(err, &rf) && rf.Refused():
			return nil, fmt.Errorf("%w: %w", ErrHubRefused, err)
		default:
			return nil, fmt.Errorf("%w: %w", ErrHubRefused, err)
		}
	}
	// If zero outputs were admitted across all topics, unlink the prestaged blob only when no other topic holds txid.
	admittedAny := false
	for _, instr := range steak {
		if instr != nil && len(instr.OutputsToAdmit) > 0 {
			admittedAny = true
			break
		}
	}
	if !admittedAny && !anyAppliedBefore && n.oeStore != nil && n.oeStore.Blobs != nil {
		if existing, fErr := n.oeStore.FindOutputsForTransaction(ectx, txid, false); fErr == nil && len(existing) == 0 {
			_ = n.oeStore.Blobs.Delete(ectx, *txid)
		}
	}

	// DEV-04 & DEV-10 (Paper 006 §4.1, Paper 008 §3):
	//  - Suppress byte-identical echo loops via overlay-bridge/guard (keyed on SHA-256d(atomicBytes), TopicID).
	//  - Accept and fan out proof-refreshed BEEFs (same txid, new atomicBytes carrying a verified mined MerklePath).
	hasMinedProof := linked.MerklePath != nil
	var admittedTopics []string
	for _, t := range cleanTopics {
		ai := steak[t]
		firstSight := ai != nil && len(ai.OutputsToAdmit) > 0 && !applied[t]
		proofUpgrade := applied[t] && unseenBytes[t] && hasMinedProof
		if proofUpgrade && n.oeStore != nil {
			_ = n.oeStore.PutRawBlob(ectx, *txid, atomicBytes)
			if n.marketLS != nil {
				for vout := range linked.Outputs {
					_ = n.marketLS.RefreshProof(transaction.Outpoint{Txid: *txid, Index: uint32(vout)}, t, atomicBytes)
				}
			}
		}
		if (firstSight || proofUpgrade) && (n.guard == nil || n.guard.MarkIfUnseen(atomicBytes, t, dir)) {
			admittedTopics = append(admittedTopics, t)
		}
	}
	if admittedRcpt != nil {
		n.sweepRelayBountiesForReceipt(ectx, admittedRcpt)
	}
	if len(admittedTopics) > 0 {
		n.notifyLocalAdmissions(admittedTopics, atomicBytes)
		if n.peerPusher != nil {
			if nextTTL, visited, excludePeer, ok := resolveForwardPushHop(ctx, n.nodePushID, n.maxPushHops); ok {
				n.peerPusher.OfferWithHopAndRelay(admittedTopics, atomicBytes, nextTTL, visited, excludePeer, forwardRelayHdr)
			}
		}
	}
	return steak, nil
}

func (n *Node) notifyLocalAdmissions(admittedTopics []string, atomicBytes []byte) {
	if n.fabricSrv != nil {
		n.fabricSrv.Fanout(admittedTopics, atomicBytes, netip.Addr{})
	}
	if n.sseTopics != nil {
		n.sseTopics.Publish(admittedTopics, atomicBytes)
		n.sseTopics.PublishCarrierWakeups(admittedTopics, atomicBytes)
	}
	now := time.Now()
	n.mu.Lock()
	for _, t := range admittedTopics {
		if isDynamicEphemeralMarketTopic(n.net, t) {
			n.dynTopicSeen[t] = now
		}
	}
	bus := n.eventBus
	n.mu.Unlock()
	if bus != nil {
		for _, t := range admittedTopics {
			bus.Publish("hub:admit", t, nil)
		}
	}
}

func (n *Node) normalizeAndResolveTopics(topics []string) ([]string, error) {
	clean := make([]string, 0, len(topics))
	seen := make(map[string]bool, len(topics))
	for _, t := range topics {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		if _, ok := n.resolveTopicManager(t); !ok {
			if err := bstack.CheckBRC87Topic(t); err != nil {
				return nil, fmt.Errorf("%w: %q: %w", ErrHubRefused, t, err)
			}
			return nil, fmt.Errorf("%w: topic %q is not carried on this host", ErrHubRefused, t)
		}
		seen[t] = true
		clean = append(clean, t)
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("%w: X-Topics header with 1..15 topics is required", ErrHubRefused)
	}
	if len(clean) > 15 {
		return nil, fmt.Errorf("%w: X-Topics exceeds BRC-149 maximum of 15 topics", ErrHubRefused)
	}
	return clean, nil
}

func (n *Node) resolveTopicManager(topic string) (bmodule.TopicManager, bool) {
	n.mu.RLock()
	if tm, ok := n.topics[topic]; ok {
		n.mu.RUnlock()
		return tm, true
	}
	netTok := bstack.NetTopicToken(n.net)
	feedPrefix := "tm_nektar_" + netTok + "_feed_"
	var ownerLane string
	if after, ok := strings.CutPrefix(topic, feedPrefix); ok && len(after) > 0 {
		ownerLane = "tm_nektar_" + netTok + "_" + after[:1]
	} else if hall, ok := strings.CutPrefix(topic, bstack.TopicPrefix); ok && bstack.CheckMarketHall(hall) == nil {
		ownerLane = bstack.LaneOf(n.net, hall)
	} else {
		n.mu.RUnlock()
		return nil, false
	}
	if ownerLane != "" {
		if _, owns := n.topics[ownerLane]; !owns {
			n.mu.RUnlock()
			return nil, false
		}
	}
	n.mu.RUnlock()

	dyn := bstack.DynamicTopicForMarket(n.net, topic)
	if dyn == nil {
		return nil, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if existing, exists := n.topics[topic]; exists {
		return existing, true
	}
	if ownerLane != "" {
		if _, owns := n.topics[ownerLane]; !owns {
			return nil, false
		}
	}
	dyn.Outpoints = n.marketLS
	dyn.Deny = n.denyList
	if len(n.topics) < maxDynamicMarketTopics {
		n.topics[topic] = dyn
		n.prechecks[topic] = dyn
		if n.dynTopicSeen != nil {
			n.dynTopicSeen[topic] = time.Now()
		}
		if n.oeEngine != nil {
			n.oeEngine.RegisterTopicManager(topic, oemodule.TopicManager(dyn))
		}
	}
	return dyn, true
}

// Lookup delegates BRC-24 lookup questions directly to go-overlay-services Engine.Lookup (single execution).
func (n *Node) Lookup(ctx context.Context, question *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	if question == nil || strings.TrimSpace(question.Service) == "" {
		return nil, errors.New("hub: lookup service is required")
	}
	return n.oeEngine.Lookup(ctx, question)
}

// Hold pauses admissions at the engine door while a consistent store + state-dir checkpoint runs.
func (n *Node) Hold() func() {
	n.holdGate.Lock()
	var once sync.Once
	return func() { once.Do(n.holdGate.Unlock) }
}

// Checkpoint writes an atomic snapshot of the overlay-engine index and optionally BEEF blobs into destDir.
func (n *Node) Checkpoint(ctx context.Context, destDir string, includeBlobs bool) error {
	release := n.Hold()
	defer release()
	if n.oeStore == nil {
		return nil
	}
	return n.oeStore.CheckpointTo(ctx, destDir, includeBlobs)
}

// RegisterBdnsZone dynamically mounts a 32-byte bdns zone onto ls_bdns and Engine.
func (n *Node) RegisterBdnsZone(ctx context.Context, zone [32]byte) (string, error) {
	if n == nil {
		return "", errors.New("hub: nil node")
	}
	topic := zonerec.Topic(zone)
	n.mu.Lock()
	if _, exists := n.topics[topic]; exists {
		n.mu.Unlock()
		return topic, nil
	}
	if n.bdnsMounted == nil {
		m, err := bdnsmod.Mount(n.host, &bdnsmod.Config{MaxBEEF: zonerec.DefaultMaxBEEF}, n.tracker, nil)
		if err != nil {
			n.mu.Unlock()
			return "", err
		}
		n.bdnsMounted = m
		n.mountModule(m.Module)
		n.startModuleBackground(m)
	}
	tm, err := bdnsmod.NewTopicManager(n.host, zonerec.Admitter{
		Zone:    zone,
		Headers: n.tracker,
		MaxBEEF: zonerec.DefaultMaxBEEF,
		View:    n.bdnsMounted.LS.Carry(zone),
	})
	if err != nil {
		n.mu.Unlock()
		return "", err
	}
	n.topics[topic] = tm
	n.restoreTopics[zonerec.LookupService] = append(n.restoreTopics[zonerec.LookupService], topic)
	n.oeEngine.RegisterTopicManager(topic, oemodule.TopicManager(tm))
	ls := n.bdnsMounted.LS
	n.mu.Unlock()

	if rows, rErr := n.loadOverlayTopicRows(ctx, topic); rErr == nil && len(rows) > 0 {
		_, _ = ls.Restore(ctx, rows, &oeRestoreSeam{st: n.oeStore})
	}
	return topic, nil
}

// RegisterBwebSite dynamically mounts a 32-byte bweb site ID onto ls_bweb and Engine.
func (n *Node) RegisterBwebSite(ctx context.Context, site [32]byte) (string, error) {
	if n == nil {
		return "", errors.New("hub: nil node")
	}
	topic := siterec.Topic(site)
	n.mu.Lock()
	if _, exists := n.topics[topic]; exists {
		n.mu.Unlock()
		return topic, nil
	}
	nextSites := append(append([][32]byte(nil), n.bwebSites...), site)
	m, err := bwebmod.Mount(n.host, &bwebmod.Config{Sites: nextSites, MaxBEEF: siterec.DefaultMaxBEEF}, n.tracker, nil)
	if err != nil {
		n.mu.Unlock()
		return "", err
	}
	n.bwebMounted = m
	if m.LS != nil && n.tracker != nil {
		m.LS.Tip = n.tracker.CurrentHeight
	}
	n.bwebSites = nextSites
	n.mountModule(m.Module)
	for t, tm := range m.Module.Topics {
		n.oeEngine.RegisterTopicManager(t, oemodule.TopicManager(tm))
	}
	for name, ls := range m.Module.Lookups {
		n.oeEngine.RegisterLookupService(name, wrapTopicScopedLookup(name, oemodule.LookupService(ls)))
	}
	topicsToRestore := append([]string(nil), n.restoreTopics[siterec.LookupService]...)
	ls := m.LS
	n.mu.Unlock()

	var rows []bmodule.Output
	for _, tp := range topicsToRestore {
		if tpRows, rErr := n.loadOverlayTopicRows(ctx, tp); rErr == nil {
			rows = append(rows, tpRows...)
		}
	}
	if ls != nil {
		if _, rErr := ls.Restore(ctx, rows, &oeRestoreSeam{st: n.oeStore}); rErr != nil {
			log.Printf("hub: restore ls_bweb after RegisterBwebSite: %v", rErr)
		}
	}
	return topic, nil
}

// RegisterBstoreBucket dynamically mounts a bstore bucket and served chain (<bucket>|<owner>|<id>)
// onto tm_bstore_<bucket>, ls_bstore, and Engine so object/list queries return verifiable proofs.
func (n *Node) RegisterBstoreBucket(ctx context.Context, bucket string, ownerPub []byte, bucketID [32]byte) error {
	if n == nil {
		return errors.New("hub: nil node")
	}
	bucket = strings.TrimSpace(bucket)
	if err := storerec.CheckBucket(bucket); err != nil {
		return fmt.Errorf("hub: invalid bstore bucket %q: %w", bucket, err)
	}
	if len(ownerPub) != 33 {
		return errors.New("hub: RegisterBstoreBucket requires 33-byte compressed owner pubkey")
	}
	servedKey := bucket + "|" + hex.EncodeToString(ownerPub) + "|" + hex.EncodeToString(bucketID[:])

	n.mu.Lock()
	hasBucket := false
	for _, b := range n.bstoreBuckets {
		if b == bucket {
			hasBucket = true
			break
		}
	}
	hasServed := false
	for _, s := range n.bstoreServed {
		if s == servedKey {
			hasServed = true
			break
		}
	}
	if hasBucket && hasServed {
		n.mu.Unlock()
		return nil
	}
	nextBuckets := append([]string(nil), n.bstoreBuckets...)
	if !hasBucket {
		nextBuckets = append(nextBuckets, bucket)
	}
	nextServed := append([]string(nil), n.bstoreServed...)
	if !hasServed {
		nextServed = append(nextServed, servedKey)
	}
	stDir := n.bstoreStateDir
	if stDir == "" {
		stDir = filepath.Join(n.dataDir, "state", "bstore")
		_ = os.MkdirAll(stDir, 0o700)
		n.bstoreStateDir = stDir
	}
	oldMod := n.bstoreMounted
	if oldMod != nil {
		_ = oldMod.Close()
	}
	bsCfg := &bstoremod.Config{
		Buckets:        nextBuckets,
		Served:         nextServed,
		StateDir:       stDir,
		KeepDays:       bstoremod.FloorKeepDays,
		PendingDays:    bstoremod.FloorPendingDays,
		OtherHours:     bstoremod.FloorOtherHours,
		MaxBEEF:        storerec.DefaultMaxBEEF,
		MaxSweepInputs: storerec.DefaultMaxSweepInputs,
		JournalSync:    bstoremod.DefaultJournalSyncMs * time.Millisecond,
	}
	m, err := bstoremod.Mount(n.host, bsCfg, nil, nil, n.tracker, nil)
	if err != nil {
		n.mu.Unlock()
		return fmt.Errorf("hub: remount bstore for %s: %w", bucket, err)
	}
	n.bstoreMounted = m
	n.bstoreBuckets = nextBuckets
	n.bstoreServed = nextServed
	n.mountModule(m.Module)
	n.modClosers = append(n.modClosers, m)
	for t, tm := range m.Module.Topics {
		n.oeEngine.RegisterTopicManager(t, oemodule.TopicManager(tm))
	}
	for name, ls := range m.Module.Lookups {
		n.oeEngine.RegisterLookupService(name, wrapTopicScopedLookup(name, oemodule.LookupService(ls)))
	}
	topicsToRestore := append([]string(nil), n.restoreTopics[storerec.LookupService]...)
	ls := m.LS
	n.mu.Unlock()

	var rows []bmodule.Output
	for _, tp := range topicsToRestore {
		if tpRows, rErr := n.loadOverlayTopicRows(ctx, tp); rErr == nil {
			rows = append(rows, tpRows...)
		}
	}
	if ls != nil {
		if _, rErr := ls.Restore(ctx, rows, &oeRestoreSeam{st: n.oeStore}); rErr != nil {
			log.Printf("hub: restore ls_bstore after RegisterBstoreBucket(%s): %v", bucket, rErr)
		}
	}
	return nil
}

func (n *Node) initFabricServer(cfg Config, getenv func(string) string) error {
	allowCIDRs := cfg.FabricAllowCIDRs
	if len(allowCIDRs) == 0 {
		if raw := strings.TrimSpace(getenv("NEKTAR_FABRIC_ALLOW_CIDRS")); raw != "" {
			parsed, err := fabric.ParseAllowPrefixes(raw)
			if err != nil {
				return fmt.Errorf("hub: NEKTAR_FABRIC_ALLOW_CIDRS: %w", err)
			}
			allowCIDRs = parsed
		}
	}
	if cfg.LanRelayConfig != nil {
		lrCfg := *cfg.LanRelayConfig
		if len(lrCfg.AllowPrefixes) == 0 && len(allowCIDRs) > 0 {
			lrCfg.AllowPrefixes = allowCIDRs
		}
		lr, err := fabric.StartLanRelayServer(context.Background(), lrCfg)
		if err != nil {
			return fmt.Errorf("hub: start lan-relay: %w", err)
		}
		n.lanRelay = lr
	}
	udpListen := strings.TrimSpace(cfg.FabricUDPListen)
	if udpListen == "" {
		udpListen = strings.TrimSpace(getenv("NEKTAR_HUB_BRC223_UDP"))
	}
	if !cfg.EnableFabric && udpListen == "" {
		return nil
	}
	fSrv, fErr := fabric.StartHubInterestServer(context.Background(), fabric.HubConfig{
		UDPListen:       udpListen,
		AllowPrefixes:   allowCIDRs,
		OnTopicInterest: func(_ interest.TopicID, _ bool) {},
	})
	if fErr != nil {
		return fmt.Errorf("hub: start BRC-223 fabric: %w", fErr)
	}
	n.fabricSrv = fSrv
	return nil
}

type canonicalHeaderTracker interface {
	CurrentHeight(ctx context.Context) (uint32, error)
	HeaderAt(ctx context.Context, height uint32) (*bheaders.Header, error)
}

// ReconcileMerkleRoot reconciles indexed outputs at height against root (or queries ChainTracker when root == nil),
// strips orphaned MerklePaths from stored <txid>.beef blobs, and runs go-overlay-services Engine SyncInvalidatedOutputs.
func (n *Node) ReconcileMerkleRoot(ctx context.Context, height uint32, root *chainhash.Hash) error {
	if n == nil || n.oeEngine == nil {
		return nil
	}
	topics := n.Topics()
	if n.oeStore != nil && height > 0 {
		if root != nil {
			for _, t := range topics {
				if rErr := n.oeStore.ReconcileMerkleRoot(ctx, t, height, root); rErr != nil {
					log.Printf("hub: ReconcileMerkleRoot(%s, %d): %v", t, height, rErr)
				}
			}
		} else if ht, ok := n.tracker.(canonicalHeaderTracker); ok && ht != nil {
			tip, err := ht.CurrentHeight(ctx)
			if err == nil && tip >= height {
				endH := min(tip, height+32)
				for h := height; h <= endH; h++ {
					if hdr, hErr := ht.HeaderAt(ctx, h); hErr == nil && hdr != nil {
						mr := hdr.MerkleRoot
						for _, t := range topics {
							if rErr := n.oeStore.ReconcileMerkleRoot(ctx, t, h, &mr); rErr != nil {
								log.Printf("hub: ReconcileMerkleRoot(%s, %d): %v", t, h, rErr)
							}
						}
					}
				}
			}
		}
		n.stripInvalidatedOverlayBUMPs(ctx, topics, height)
	}
	for _, t := range topics {
		if err := n.oeEngine.SyncInvalidatedOutputs(ctx, t); err != nil {
			log.Printf("hub: SyncInvalidatedOutputs(%s): %v", t, err)
		}
	}
	return nil
}

func (n *Node) stripInvalidatedOverlayBUMPs(ctx context.Context, topics []string, forkHeight uint32) {
	if n == nil || n.oeStore == nil || forkHeight == 0 {
		return
	}
	seenTx := make(map[chainhash.Hash]bool)
	for _, t := range topics {
		ops, err := n.oeStore.FindOutpointsByMerkleState(ctx, t, engine.MerkleStateInvalidated, 1024)
		if err != nil {
			continue
		}
		for _, op := range ops {
			if op == nil || seenTx[op.Txid] {
				continue
			}
			seenTx[op.Txid] = true
			out, fErr := n.oeStore.FindOutput(ctx, op, &t, nil, true)
			if fErr != nil || out == nil || out.Beef == nil {
				continue
			}
			changed := false
			for _, btx := range out.Beef.Transactions {
				if btx != nil && btx.Transaction != nil && btx.Transaction.MerklePath != nil && btx.Transaction.MerklePath.BlockHeight >= forkHeight {
					btx.Transaction.MerklePath = nil
					btx.DataFormat = transaction.RawTx
					btx.BumpIndex = 0
					changed = true
				}
			}
			if changed {
				out.Beef.BUMPs = nil
				_ = n.oeStore.UpdateTransactionBEEF(ctx, &op.Txid, out.Beef)
			}
		}
	}
}

// HandleReorg invalidates cached SPV proofs at or above forkHeight and runs Engine proof reconciliation.
func (n *Node) HandleReorg(ctx context.Context, forkHeight uint32) error {
	return n.ReconcileMerkleRoot(ctx, forkHeight, nil)
}

// Topics returns a sorted snapshot of all mounted topic manager names.
func (n *Node) Topics() []string {
	if n == nil {
		return nil
	}
	n.mu.RLock()
	out := make([]string, 0, len(n.topics))
	for t := range n.topics {
		out = append(out, t)
	}
	n.mu.RUnlock()
	sort.Strings(out)
	return out
}

// Lookups returns a sorted snapshot of all mounted lookup service names.
func (n *Node) Lookups() []string {
	if n == nil {
		return nil
	}
	n.mu.RLock()
	out := make([]string, 0, len(n.lookups))
	for l := range n.lookups {
		out = append(out, l)
	}
	n.mu.RUnlock()
	sort.Strings(out)
	return out
}

func (n *Node) OverlayEngine() *engine.Engine               { return n.oeEngine }
func (n *Node) Store() *OverlayStore                        { return n.oeStore }
func (n *Node) DataDir() string                             { return n.dataDir }
func (n *Node) MarketLookup() *bstack.MarketLookupService   { return n.marketLS }
func (n *Node) FabricServer() *fabric.HubInterestServer     { return n.fabricSrv }
func (n *Node) LanRelayServer() *fabric.LanRelayServer      { return n.lanRelay }
func (n *Node) PoisonFramesSkipped() uint64                 { return n.poisonSkipped.Load() }
func (n *Node) Ready() bool                                 { return n != nil && n.ready.Load() }
func (n *Node) DefaultBboxOffice() string                   { return n.defaultBboxOffice }
func (n *Node) DefaultBstoreBucket() string                 { return n.defaultBstoreBucket }
func (n *Node) DefaultBorgHall() string                     { return n.defaultBorgHall }
func (n *Node) DefaultBsecretCrypt() string                 { return n.defaultBsecretCrypt }
func (n *Node) DefaultBlogsStream() string                  { return n.defaultBlogsStream }
func (n *Node) PeerPushStats() PeerPushStats {
	if n == nil || n.peerPusher == nil {
		return PeerPushStats{}
	}
	return n.peerPusher.Stats()
}

func (n *Node) SetEventBus(bus *eventbus.Bus) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.eventBus = bus
	n.mu.Unlock()
}

func parseOperatorPubKeys(cfgKeys []string, envRaw string) map[string]bool {
	out := make(map[string]bool)
	add := func(raw string) {
		k := strings.ToLower(strings.TrimSpace(raw))
		if k == "" {
			return
		}
		if _, err := guard.ParsePubKeyHex(k); err == nil {
			out[k] = true
		}
	}
	for _, k := range cfgKeys {
		add(k)
	}
	for part := range strings.SplitSeq(envRaw, ",") {
		add(part)
	}
	return out
}

func (n *Node) SetHandleResolver(fn http.HandlerFunc) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.handleResolver = fn
	n.mu.Unlock()
}

func (n *Node) SetHandleRegistrar(fn http.HandlerFunc) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.handleRegistrar = fn
	n.mu.Unlock()
}

// CloseSSE disconnects active /v1/events/topics and /v1/offers/tunnel/stream SSE streams immediately
// so http.Server.Shutdown does not stall waiting for long-lived clients before storage/journal close.
func (n *Node) CloseSSE() {
	if n != nil && n.sseTopics != nil {
		n.sseTopics.Close()
	}
	if n != nil {
		n.offerTunnelMu.Lock()
		bt := n.offerTunnel
		n.offerTunnelMu.Unlock()
		if bt != nil {
			bt.Close()
		}
	}
}

// Close stops background syncers & module termsroutes, flushes journals, closes storage, and cleans ephemeral temp dirs.
func (n *Node) Close() error {
	if n == nil {
		return nil
	}
	n.ready.Store(false)
	n.CloseSSE()
	n.closeOnce.Do(func() {
		if n.modCancel != nil {
			n.modCancel()
		}
		close(n.stopCh)
	})
	n.wg.Wait()
	if n.turnSrv != nil {
		_ = n.turnSrv.Close()
	}
	if n.stunSrv != nil {
		_ = n.stunSrv.Close()
	}
	if n.syncRing != nil {
		_ = n.syncRing.close()
	}
	if n.peerPusher != nil {
		n.peerPusher.Close()
	}
	if n.lanRelay != nil {
		_ = n.lanRelay.Close()
	}
	if n.fabricSrv != nil {
		_ = n.fabricSrv.Close()
	}
	for _, c := range n.modClosers {
		_ = c.Close()
	}
	var err error
	if n.oeStore != nil {
		err = n.oeStore.Close()
	}
	if n.ephemeralDir != "" {
		_ = os.RemoveAll(n.ephemeralDir)
	}
	return err
}
