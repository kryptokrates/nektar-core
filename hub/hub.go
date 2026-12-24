package hub

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/eventbus"
	"github.com/kryptokrates/nektar-core/fabric"
	policy "github.com/kryptokrates/nektar-core/guard"
	nektarmod "github.com/kryptokrates/nektar-core/module"
	"github.com/kryptokrates/nektar-core/p2pgasp"
	"github.com/kryptokrates/nektar-core/telemetry"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/termsroute"
	bdnsmod "github.com/lightwebinc/bdns/module"
	bfingermod "github.com/lightwebinc/bfinger/module"
	"github.com/lightwebinc/bstore/auth104"
	bstoremod "github.com/lightwebinc/bstore/module"
	bwebmod "github.com/lightwebinc/bweb/module"
	"github.com/lightwebinc/overlay-bridge/pkg/secpverify"
	oespv "github.com/lightwebinc/overlay-bridge/pkg/spv"
	oemodule "github.com/lightwebinc/overlay-engine/pkg/module"
	"github.com/prometheus/client_golang/prometheus"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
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
	offerFraudProofs    map[string]protocol.OracleFraudProof
	slashedProviders    map[string]string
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
	trustedProxies := sysutil.TrustedProxiesFromEnv()
	if tp := strings.TrimSpace(getenv("NEKTAR_TRUSTED_PROXIES")); tp != "" {
		trustedProxies = sysutil.ParseTrustedProxies(tp)
	} else if strings.TrimSpace(getenv("NEKTAR_TRUST_PROXY")) == "1" && len(trustedProxies) == 0 {
		trustedProxies = sysutil.ParseTrustedProxies("127.0.0.0/8,::1/128")
	}
	authSrv, aErr := auth104.New(modCtx, auth104.Config{
		Wallet:     hostWallet,
		Handshakes: auth104.Budget{Rate: 200, Burst: 400},
		PerAddress: auth104.Budget{Rate: 100, Burst: 200},
		Responses:  auth104.Budget{Rate: 250, Burst: 500},
		ClientAddr: func(r *http.Request) string {
			if addr, ok := sysutil.ExtractTrustedClientAddr(r, trustedProxies); ok {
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
		httpClient:       sysutil.SafeHTTPClientForNetwork(netName, 30*time.Second),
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
