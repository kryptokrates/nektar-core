package chain

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/lightwebinc/bcommon/acceptance"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/feepolicy"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/payee"
	"github.com/lightwebinc/bcommon/publish"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/shard-common/pow"

	"github.com/kryptokrates/nektar-core/core"
	nwallet "github.com/kryptokrates/nektar-core/wallet"

	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/spendguard"
	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	// Originator is the canonical DNS hostname presented on every BRC-100 wallet call
	// (bsvblockchain.com/docs/standards/brc-100: originator must be a canonical DNS hostname).
	Originator = nwallet.DefaultDesktopOriginator
)

// NektarWalletProfile is the canonical BRC-43/BRC-100 profile for Nektar v0.1 (bcommon/docs/registry.md: [1, "nektar"], key "fund", basket "nektar fund").
// All funding UTXOs derive cleanly from this profile with zero raw private keys leaving the wallet engine.
var NektarWalletProfile = bwallet.Profile{
	FundProtocol:   sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: "nektar"},
	FundKeyID:      "fund",
	FundBasket:     "nektar fund",
	Version:        "0.1.0",
	LegacyPoolFile: "nektar-pool.json",
}

// Config configures a ChainPort for memory/testchain, regtest, testnet, or main.
type Config struct {
	Network                  string // memory | regtest | testnet | main
	DataDir                  string
	WalletMode               string // embedded (default) | client (BRC-100 wire on localhost:3321)
	WalletWireURL            string // default http://127.0.0.1:3321
	WalletProfile            string // standard (default) | throughput
	FeeRateSatPerKB          uint64 // optional static sat/kB override (0 => live BSV Broadcaster /policy clamped [100,500] fallback 100)
	HeaderSource             string // comma-separated independent PoW header witnesses (default 2-of-3 on main: woc:main,arcade:https://arcade-v2-us-1.bsvblockchain.tech,arcade:https://arcade-eu-1.bsvblockchain.tech)
	ChainSpec                string // nodeapi.ParseChain spec (e.g. woc:main, teranode:http://...)
	SettleSpec               string // comma-separated BSV Broadcaster spec (e.g. broadcaster:https://arcade-v2-us-1.bsvblockchain.tech, rpc:http://...)
	SettleDepth              int    // confirmations required before value-final settlement (0 => network default)
	ZeroConfMaxSats          uint64 // optional per-tx 0-conf cap for direct paywalls (0 => require settleDepth)
	ZeroConfMaxAggregateSats uint64 // optional aggregate unconfirmed exposure cap
	MaxUnconfirmedAncestors  int    // optional counterparty 0-conf ancestor depth cap (0 => DefaultMaxUnconfirmedAncestors)
	ArcadeKey                string
	RPCUser                  string
	RPCPass                  string
	WoCKey                   string
	SpendGuard               spendguard.SpendGuardOpts
	// TestTracker optionally overrides the ChainTracker strictly for offline unit tests.
	TestTracker chaintracker.ChainTracker
	// FastBroadcaster optionally overrides the broadcaster (e.g. parallel non-blocking mock ARC in scale benchmarks).
	FastBroadcaster nwallet.Broadcaster
	// SharedMemoryChain optionally shares one in-process testchain across multiple memory-network nodes
	// so cross-node BRC-29 SPV verification runs against a single synchronized consensus chain.
	SharedMemoryChain *SharedMemoryChain
	// ForceDiskWalletStore forces wallet.sqlite onto disk WAL even when Network == "memory"
	// so local HFT simulations exercise real disk SQLite WAL locks and FuelKeeper 0-conf depth guards.
	ForceDiskWalletStore bool
	// ZeroInitialBalance skips auto-seeding testchain coins on Network == "memory" so 0-sat cold-start
	// and Zero-Wallet Sponsored Notarization flows can be tested against a shared consensus chain.
	ZeroInitialBalance bool
}

// SharedMemoryChain wraps a bcommon/testchain.Chain with a shared mutex so multiple
// in-process memory-network nodes can verify real cross-node BRC-29 SPV BUMPs race-free.
type SharedMemoryChain struct {
	mu    sync.Mutex
	chain *testchain.Chain
}

// NewSharedMemoryChain creates a synchronized in-process testchain for multi-node SPV tests.
func NewSharedMemoryChain() *SharedMemoryChain {
	return &SharedMemoryChain{chain: testchain.New(1)}
}

func (s *SharedMemoryChain) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if s == nil || s.chain == nil {
		return true, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chain.IsValidRootForHeight(ctx, root, height)
}

func (s *SharedMemoryChain) CurrentHeight(ctx context.Context) (uint32, error) {
	if s == nil || s.chain == nil {
		return 1, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chain.CurrentHeight(ctx)
}

// MineTx mines tx into the synchronized in-process testchain under s.mu.
func (s *SharedMemoryChain) MineTx(tx *transaction.Transaction) error {
	if s == nil || s.chain == nil || tx == nil {
		return errors.New("chain: nil SharedMemoryChain or transaction")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.chain.Tx(tx.TxID().String()) != nil {
		return nil
	}
	return s.chain.Send(tx)
}

// Proof looks up a mined MerklePath and block height on s.chain under s.mu.
func (s *SharedMemoryChain) Proof(txid string) (*transaction.MerklePath, uint32, bool) {
	if s == nil || s.chain == nil {
		return nil, 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chain.Proof(txid)
}

// Port is the single chain + BRC-100 custody abstraction consumed by the entire Nektar Go runtime.
// In embedded mode it wraps internal/wallet.Engine (pure-Go WAL SQLite, CanonicalChangeSelector,
// FuelKeeper, Monitor); in client mode it speaks standard BRC-100 binary wire (bcommon/wirewallet)
// to BSV Desktop, Metanet Desktop, or an external go-wallet-toolbox instance.
type Port struct {
	mu                sync.Mutex
	walletMu          sync.RWMutex
	tcMu              *sync.Mutex
	network           string
	mainnet           bool
	walletMode        string
	wireURL           string
	pinnedIdentityPub string
	pinnedHandle      string
	dataDir           string
	clientTxDir       string
	settleDepth       int
	zeroConfMax       uint64
	zeroConfAgg       uint64
	maxUnconfAnc      int
	guard             *spendguard.SpendGuard
	wallet            sdkwallet.Interface
	engine            *nwallet.Engine // active embedded engine (nil in client mode)
	embeddedEngine    *nwallet.Engine // retained when runtime-attached to a BRC-100 desktop signer
	signer            *bwallet.Signer
	tracker           chaintracker.ChainTracker
	witnessed         *WitnessedTracker
	testChain         *testchain.Chain
	nodeChain         nodeapi.Chain
	woc               *nodeapi.WoC
	broadcaster       nwallet.Broadcaster
	broadcasterURLs   []string
	feeSource         feepolicy.Source
	httpClient        *http.Client
	exposure          *acceptance.Exposure
	acceptMon         *acceptance.Monitor
	claimsMu          sync.Mutex
	zeroConfClaims    *payee.Claims

	reorgMu      sync.RWMutex
	reorgHooks   []ReorgHandler
	txMinedMu    sync.RWMutex
	txMinedHooks []nwallet.TxMinedHook
	payBuildMu   sync.Mutex

	approvalMu       sync.RWMutex
	approvalHook     func(WalletApprovalEvent)
	approvalDebounce time.Duration
	approvalSeq      uint64
	pendingApprovals map[string]WalletApprovalEvent

	proofCache *lru.Cache[string, *transaction.MerklePath] // reorg-evicting O(1) LRU cache of verified BUMPs (bounded 64k)

	// Lightweight bookkeeping for client-mode txs & memory-mode locktime-final covenant txs.
	clientBuilt      map[string]*transaction.Transaction // hot cache backed durably by clientTxDir
	memCovenantTxs   map[string]*transaction.Transaction // memory-mode locktime-final covenant txs (real IsFinalTx + Chronicle VM)
	memCovenantSpent map[string]string                   // memory-mode "txid:vout" -> spending txid double-spend guard
}

// Open constructs a Port for any network:
//   - "memory" (default for tests): in-process bcommon/testchain + pure-Go SQLite embedded wallet
//   - "regtest" | "testnet" | "main": bcommon/headers + bcommon/nodeapi + embedded wallet (or BRC-100 wirewallet)
func Open(ctx context.Context, cfg Config) (*Port, error) {
	netName := protocol.NormalizeNetwork(cfg.Network)
	if netName == "" {
		netName = "memory"
	}
	mainnet := netName == "main"

	dir := cfg.DataDir
	if dir != "" && (netName == "main" || netName == "testnet") {
		if sErr := protocol.VerifyOrInitDataDirSentinel(dir, netName); sErr != nil {
			return nil, sErr
		}
	}
	if dir == "" {
		var err error
		dir, err = os.MkdirTemp("", "nektar-wallet-*")
		if err != nil {
			return nil, err
		}
	}
	wireURL := strings.TrimSpace(cfg.WalletWireURL)
	if wireURL == "" {
		wireURL = nwallet.DefaultDesktopWireURL
	}
	walletMode, stickyMode, skipPersistMarker, err := resolveWalletMode(ctx, dir, netName, cfg.WalletMode, wireURL)
	if err != nil {
		return nil, err
	}
	walletDir := filepath.Join(dir, "wallet")
	if walletMode != "client" {
		if err := os.MkdirAll(walletDir, 0o700); err != nil {
			return nil, fmt.Errorf("chain: mkdir wallet: %w", err)
		}
	}

	spec := protocol.SpecForNetwork(netName)
	guardOpts := cfg.SpendGuard
	if (netName == "main" || netName == "testnet") && guardOpts.MaxFeeSatsPerTx == 0 {
		guardOpts.MaxFeeSatsPerTx = spec.MaxFeePerTx
	}
	if (netName == "main" || netName == "testnet") && guardOpts.MaxSpendSatsDay == 0 {
		guardOpts.MaxSpendSatsDay = spec.MaxSpendDay
	}
	if guardOpts.Burst == 0 && spec.BroadcastBurst > 0 {
		guardOpts.Burst = spec.BroadcastBurst
	}
	if guardOpts.StatePath == "" && cfg.DataDir != "" && guardOpts.Journal == nil && netName != "memory" {
		guardOpts.StatePath = filepath.Join(cfg.DataDir, "spend-guard.json")
	}
	if guardOpts.KillPath == "" && cfg.DataDir != "" && netName != "memory" {
		guardOpts.KillPath = filepath.Join(cfg.DataDir, "KILL")
	}
	guardInst := spendguard.NewSpendGuard(guardOpts)

	settleDepth := cfg.SettleDepth
	if settleDepth <= 0 {
		settleDepth = DefaultSettleDepth(netName)
	}
	maxUnconfAnc := cfg.MaxUnconfirmedAncestors
	if maxUnconfAnc <= 0 {
		maxUnconfAnc = DefaultMaxUnconfirmedAncestors
	}
	clientTxDir := filepath.Join(dir, "client-txs")

	var wrap func(http.RoundTripper) http.RoundTripper
	if strings.TrimSpace(cfg.WoCKey) == "" && netName != "memory" && netName != "regtest" {
		wrap = func(base http.RoundTripper) http.RoundTripper {
			return newWoCPacingTransport(base, 400*time.Millisecond)
		}
	}
	httpCli := sysutil.SafeHTTPClientForNetworkWithWrapper(netName, 20*time.Second, wrap)
	exp := acceptance.NewExposure()
	p := &Port{
		tcMu:             &sync.Mutex{},
		network:          netName,
		mainnet:          mainnet,
		walletMode:       walletMode,
		wireURL:          cfg.WalletWireURL,
		dataDir:          dir,
		clientTxDir:      clientTxDir,
		settleDepth:      settleDepth,
		zeroConfMax:      cfg.ZeroConfMaxSats,
		zeroConfAgg:      cfg.ZeroConfMaxAggregateSats,
		maxUnconfAnc:     maxUnconfAnc,
		guard:            guardInst,
		httpClient:       httpCli,
		exposure:         exp,
		zeroConfClaims:   &payee.Claims{},
		clientBuilt:      make(map[string]*transaction.Transaction),
		memCovenantTxs:   make(map[string]*transaction.Transaction),
		memCovenantSpent: make(map[string]string),
	}
	p.proofCache, _ = lru.New[string, *transaction.MerklePath](maxPortProofCacheEntries)

	// 1. Configure multi-witness chain tracker, chain view (WoC/node), settler (Arcade/RPC/TCP), and live feepolicy!
	if err := p.initNetwork(cfg); err != nil {
		return nil, err
	}
	p.acceptMon = &acceptance.Monitor{
		Verifier: &acceptance.Verifier{
			Exposure: exp,
			Headers:  p.tracker,
			Settler:  p.AcceptanceSettler(),
			Proofs:   portProofSource{p: p},
		},
		MaxAge: 2 * time.Hour,
	}
	p.initFeeSource(cfg)

	// 2. Open custody: external BRC-100 desktop wallet (NEKTAR_WALLET=client) OR embedded pure-Go Engine.
	if walletMode == "client" {
		if err := p.openClientWallet(ctx, cfg, dir, stickyMode); err != nil {
			return nil, err
		}
	} else {
		if err := p.openEmbeddedWallet(ctx, cfg, dir, walletDir, skipPersistMarker); err != nil {
			return nil, err
		}
	}

	// 3. Seed mature test coins when running in memory mode.
	if p.testChain != nil && p.engine != nil && !cfg.ZeroInitialBalance {
		if err := p.seedTestChainCoins(ctx); err != nil {
			_ = p.engine.CloseContext(ctx)
			return nil, fmt.Errorf("chain: seed testchain: %w", err)
		}
	}

	return p, nil
}

// FundTestChainCoins seeds mature testchain coins into a memory-network Port (e.g. testing 0-sat -> funded upgrade).
func (p *Port) FundTestChainCoins(ctx context.Context) error {
	if p == nil || p.testChain == nil || p.engine == nil {
		return errors.New("chain: FundTestChainCoins requires embedded memory-network port")
	}
	return p.seedTestChainCoins(ctx)
}

// StartBackground starts the FuelKeeper, Monitor, and WitnessedTracker active tip/reorg poller.
func (p *Port) StartBackground(ctx context.Context) {
	if p == nil || p.isOffline() {
		return
	}
	if p.engine != nil {
		p.engine.StartBackground(ctx)
	}
	if p.witnessed != nil {
		p.witnessed.StartBackground(ctx, 30*time.Second)
	}
}

// BroadcasterHealth returns per-endpoint ARC circuit-breaker and EWMA RTT telemetry when available.
func (p *Port) BroadcasterHealth() []EndpointHealthSnapshot {
	if p == nil {
		return nil
	}
	if b, ok := p.broadcaster.(*BSVBroadcaster); ok && b != nil {
		return b.EndpointHealth()
	}
	return nil
}

// Close stops background workers cleanly and closes wallet.sqlite and SpendGuard journal handle.
func (p *Port) Close() error {
	var firstErr error
	p.walletMu.Lock()
	eng := p.engine
	if eng == nil {
		eng = p.embeddedEngine
	}
	p.engine = nil
	p.embeddedEngine = nil
	p.walletMu.Unlock()
	if eng != nil {
		firstErr = eng.Close()
	}
	if p.guard != nil {
		if err := p.guard.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *Port) Network() string { return p.network }
func (p *Port) DataDir() string {
	if p == nil {
		return ""
	}
	return p.dataDir
}
func (p *Port) Mainnet() bool { return p.mainnet }
func (p *Port) WalletMode() string {
	p.walletMu.RLock()
	defer p.walletMu.RUnlock()
	return p.walletMode
}
func (p *Port) Tracker() chaintracker.ChainTracker       { return p.tracker }
func (p *Port) WitnessedTracker() *WitnessedTracker      { return p.witnessed }
func (p *Port) SettleDepth() int                         { return p.settleDepth }
func (p *Port) AcceptanceExposure() *acceptance.Exposure { return p.exposure }
func (p *Port) AcceptanceMonitor() *acceptance.Monitor   { return p.acceptMon }
func (p *Port) ZeroConfMaxSats() uint64                  { return p.zeroConfMax }
func (p *Port) ZeroConfMaxAggregateSats() uint64         { return p.zeroConfAgg }
func (p *Port) MaxUnconfirmedAncestors() int             { return p.maxUnconfAnc }
func (p *Port) SpendGuard() *spendguard.SpendGuard       { return p.guard }
func (p *Port) WalletInterface() sdkwallet.Interface {
	return p.guardedWalletInterface()
}
func (p *Port) Engine() *nwallet.Engine {
	p.walletMu.RLock()
	defer p.walletMu.RUnlock()
	return p.engine
}
func (p *Port) Signer() *bwallet.Signer {
	p.walletMu.RLock()
	defer p.walletMu.RUnlock()
	return p.signer
}
func (p *Port) TestChain() *testchain.Chain { return p.testChain }
func (p *Port) IdentityPubHex() string {
	p.walletMu.RLock()
	s := p.signer
	p.walletMu.RUnlock()
	if s == nil {
		return ""
	}
	return s.IdentityHex()
}

// PinnedIdentityPub returns the compressed BSV Desktop client identity public key pinned to this data directory, if any.
func (p *Port) PinnedIdentityPub() string {
	if p == nil {
		return ""
	}
	p.walletMu.RLock()
	pinned := p.pinnedIdentityPub
	dir := p.dataDir
	p.walletMu.RUnlock()
	if pinned != "" {
		return pinned
	}
	if m, ok := readWalletModeMarker(dir); ok && m.Mode == "client" {
		return strings.ToLower(strings.TrimSpace(m.IdentityPub))
	}
	return ""
}

// PinnedHandle returns the bfinger handle recorded alongside this workspace's pinned identity.
func (p *Port) PinnedHandle() string {
	if p == nil {
		return ""
	}
	p.walletMu.RLock()
	h := p.pinnedHandle
	dir := p.dataDir
	p.walletMu.RUnlock()
	if h != "" {
		return h
	}
	if m, ok := readWalletModeMarker(dir); ok {
		return strings.ToLower(strings.TrimSpace(m.Handle))
	}
	return ""
}

// IsIdentityPinned reports whether this workspace is strictly bound to a pinned BSV Desktop client identity.
func (p *Port) IsIdentityPinned() bool {
	if p == nil {
		return false
	}
	p.walletMu.RLock()
	mode := p.walletMode
	pinned := p.pinnedIdentityPub
	dir := p.dataDir
	p.walletMu.RUnlock()
	if mode == "client" && pinned != "" {
		return true
	}
	if m, ok := readWalletModeMarker(dir); ok {
		return m.Mode == "client" && strings.TrimSpace(m.IdentityPub) != ""
	}
	return false
}

// PinHandle persists the verified bfinger handle bound to the current active identity key.
func (p *Port) PinHandle(handle string) {
	if p == nil {
		return
	}
	clean := strings.ToLower(strings.TrimSpace(handle))
	p.walletMu.Lock()
	p.pinnedHandle = clean
	mode := p.walletMode
	wireURL := p.wireURL
	netName := p.network
	dir := p.dataDir
	idHex := p.pinnedIdentityPub
	if idHex == "" && p.signer != nil {
		idHex = strings.ToLower(strings.TrimSpace(p.signer.IdentityHex()))
	}
	p.walletMu.Unlock()
	if dir != "" && netName != "memory" {
		persistWalletModeMarker(dir, mode, wireURL, netName, idHex, clean)
	}
}

// ConsensusTipTime returns the witnessed BSV PoW tip header timestamp and 11-block MedianTimePast
// for consensus-anchored clock-skew & header-staleness supervision (zero external SNTP side-channels).
func (p *Port) ConsensusTipTime(ctx context.Context) (tipUnix uint32, mtpUnix uint32, err error) {
	if p == nil || p.witnessed == nil {
		return 0, 0, errors.New("chain: witnessed header tracker unavailable")
	}
	tip, err := p.witnessed.CurrentHeight(ctx)
	if err != nil {
		return 0, 0, err
	}
	hdr, err := p.witnessed.HeaderAt(ctx, tip)
	if err != nil {
		return 0, 0, err
	}
	mtp, err := p.witnessed.MedianTimePastAt(ctx, tip)
	if err != nil {
		return hdr.Time, hdr.Time, nil //nolint:nilerr // fall back to tip block timestamp when MTP unavailable
	}
	return hdr.Time, mtp, nil
}

// BlockHeaderForRoot resolves the PoW-verified 80-byte BSV block header, its uint32 header timestamp,
// and 11-block MedianTimePast at height (synthesizing a deterministic regtest-target 80-byte header
// committing merkleRoot on ephemeral in-memory testchains, Paper §12).
func (p *Port) BlockHeaderForRoot(
	ctx context.Context,
	height uint32,
	merkleRoot *chainhash.Hash,
) (raw80 []byte, headerUnix int64, mtpUnix int64, err error) {
	if p == nil || height == 0 {
		return nil, 0, 0, errors.New("chain: invalid port or zero block height")
	}
	if p.witnessed != nil {
		hdr, raw, _, hErr := p.witnessed.HeaderWithSourceAt(ctx, height)
		if hErr != nil {
			return nil, 0, 0, hErr
		}
		if merkleRoot != nil && hdr.MerkleRoot != *merkleRoot {
			return nil, 0, 0, fmt.Errorf("chain: header merkle root mismatch at height %d", height)
		}
		mtp, mErr := p.witnessed.MedianTimePastAt(ctx, height)
		if mErr != nil {
			mtp = hdr.Time
		}
		return raw, int64(hdr.Time), int64(mtp), nil
	}
	if p.network == "memory" && merkleRoot != nil {
		synth, ts := synthesizeTestchainHeader80(height, merkleRoot)
		return synth[:], ts, ts, nil
	}
	return nil, 0, 0, errors.New("chain: 80-byte block header source unavailable")
}

func synthesizeTestchainHeader80(height uint32, merkleRoot *chainhash.Hash) ([80]byte, int64) {
	const genesisBaseUnix int64 = 1231006505
	ts := genesisBaseUnix + int64(height)*600
	var raw [80]byte
	binary.LittleEndian.PutUint32(raw[0:4], 0x20000000)
	prevSeed := core.DSHA256(fmt.Appendf(nil, "nektar:testchain:prev:%d", height-1))
	copy(raw[4:36], prevSeed)
	copy(raw[36:68], merkleRoot[:])
	binary.LittleEndian.PutUint32(raw[68:72], uint32(ts)) //nolint:gosec // bounded testchain timestamp fits uint32 until 2106
	binary.LittleEndian.PutUint32(raw[72:76], 0x207fffff) // regtest max target (~50% PoW pass per nonce)
	for nonce := range uint32(1024) {
		binary.LittleEndian.PutUint32(raw[76:80], nonce)
		if pow.CheckHeader(raw[:], nil) {
			return raw, ts
		}
	}
	return raw, ts
}

// OnReorg registers a callback invoked when the witnessed header chain reorganizes.
func (p *Port) OnReorg(fn ReorgHandler) {
	if fn == nil {
		return
	}
	p.reorgMu.Lock()
	p.reorgHooks = append(p.reorgHooks, fn)
	p.reorgMu.Unlock()
}

// OnTxMined registers a callback invoked when Monitor proves a transaction mined with a verified BUMP.
func (p *Port) OnTxMined(fn nwallet.TxMinedHook) {
	if fn == nil {
		return
	}
	p.txMinedMu.Lock()
	p.txMinedHooks = append(p.txMinedHooks, fn)
	p.txMinedMu.Unlock()
}

func (p *Port) dispatchReorg(forkHeight uint32, orphanedHashes []string) {
	p.evictProofCacheFrom(forkHeight)
	if p.engine != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := p.engine.HandleReorg(ctx, forkHeight, orphanedHashes); err != nil {
			log.Printf("chain: engine HandleReorg height=%d: %v", forkHeight, err)
		}
		cancel()
	}
	p.reorgMu.RLock()
	hooks := append([]ReorgHandler(nil), p.reorgHooks...)
	p.reorgMu.RUnlock()
	for _, fn := range hooks {
		fn(forkHeight, orphanedHashes)
	}
}

func (p *Port) dispatchTxMined(txid string, height uint32, mp *transaction.MerklePath) {
	if mp != nil {
		p.putProofCache(txid, mp)
		p.recordZeroConfMined(txid, height)
	}
	p.txMinedMu.RLock()
	hooks := append([]nwallet.TxMinedHook(nil), p.txMinedHooks...)
	p.txMinedMu.RUnlock()
	for _, fn := range hooks {
		fn(txid, height, mp)
	}
}

func (p *Port) recordZeroConfMined(txid string, height uint32) {
	if p.exposure == nil {
		return
	}
	if p.settleDepth <= 1 {
		p.exposure.Release(txid)
		return
	}
	if p.tracker == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if tip, err := p.tracker.CurrentHeight(ctx); err == nil && tip >= height && int(tip-height)+1 >= p.settleDepth {
		p.exposure.Release(txid)
	}
}

// ReleaseZeroConfPayment releases a fast-path payment's exposure once settled or aborted.
func (p *Port) ReleaseZeroConfPayment(txid string) {
	if p != nil && p.exposure != nil && txid != "" {
		p.exposure.Release(txid)
	}
}

// ZeroConfExposure returns active unmined counterparty fast-path exposure in sats and watched count.
func (p *Port) ZeroConfExposure() (sats uint64, count int) {
	if p == nil || p.exposure == nil {
		return 0, 0
	}
	_, total := p.exposure.Unmined("", acceptance.DefaultWindow)
	if p.acceptMon != nil {
		count = len(p.acceptMon.Watching())
	}
	return total, count
}

// SweepZeroConf sweeps watched fast-path payments via LightBSV `bcommon/acceptance.Monitor`.
func (p *Port) SweepZeroConf(ctx context.Context) {
	if p != nil && p.acceptMon != nil {
		p.acceptMon.Sweep(ctx)
	}
}

// SweepErrorsTotal returns total failed wallet sweep and dust-consolidation errors (embedded mode).
func (p *Port) SweepErrorsTotal() uint64 {
	if p == nil || p.engine == nil {
		return 0
	}
	return p.engine.SweepErrorsTotal()
}

// ClaimZeroConfInputs checks and records 0-conf input outpoint claims via `bcommon/payee.Claims`.
func (p *Port) ClaimZeroConfInputs(txid string, inputs []string) error {
	if p == nil || txid == "" || len(inputs) == 0 {
		return nil
	}
	p.claimsMu.Lock()
	defer p.claimsMu.Unlock()
	if p.zeroConfClaims == nil {
		p.zeroConfClaims = &payee.Claims{}
	}
	switch p.zeroConfClaims.Refusal(txid, inputs) {
	case payee.Conflict:
		return fmt.Errorf("%w: tx %s spends a coin already claimed by another payment", ErrConflictDetected, txid)
	case payee.Replayed:
		return nil
	default:
		p.zeroConfClaims.Take(txid, inputs)
		return nil
	}
}

type portSettlerAdapter struct {
	p *Port
}

func (a portSettlerAdapter) Name() string {
	return "nektar-port"
}

func (a portSettlerAdapter) Submit(ctx context.Context, tx *transaction.Transaction) error {
	return a.p.RelayExternalTx(ctx, tx)
}

type portProofSource struct {
	p *Port
}

func (s portProofSource) Proof(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error) {
	mp, h, ok, err := s.p.ProofChecked(ctx, txid)
	if err != nil {
		return nil, 0, err
	}
	if !ok || mp == nil {
		return nil, 0, errors.New("not mined yet")
	}
	return mp, h, nil
}

// AcceptanceSettler returns a `bcommon/publish.Settler` backed by this Port's broadcaster / memory chain.
func (p *Port) AcceptanceSettler() publish.Settler {
	if p == nil {
		return nil
	}
	return portSettlerAdapter{p: p}
}

type portStatusSource struct {
	p *Port
}

func (s portStatusSource) Status(ctx context.Context, txid string) (*publish.ArcadeStatus, error) {
	if s.p == nil {
		return nil, errors.New("chain: nil port")
	}
	if b, ok := s.p.broadcaster.(*BSVBroadcaster); ok && b != nil {
		acc, st, err := b.Status(ctx, txid)
		if err != nil {
			if st != "" {
				return &publish.ArcadeStatus{TxID: txid, TxStatus: st, ExtraInfo: err.Error()}, nil
			}
			return nil, err
		}
		if acc {
			if st == "" {
				st = "SEEN_ON_NETWORK"
			}
			return &publish.ArcadeStatus{TxID: txid, TxStatus: st}, nil
		}
		return &publish.ArcadeStatus{TxID: txid, TxStatus: st}, nil
	}
	if s.p.testChain != nil || s.p.broadcaster != nil {
		return &publish.ArcadeStatus{TxID: txid, TxStatus: "SEEN_ON_NETWORK"}, nil
	}
	return nil, errors.New("chain: no status source configured")
}

// AcceptanceStatusSources returns `bcommon/acceptance.StatusSource` adapters backed by this Port's broadcaster.
func (p *Port) AcceptanceStatusSources() []acceptance.StatusSource {
	if p == nil {
		return nil
	}
	return []acceptance.StatusSource{portStatusSource{p: p}}
}

// LockPaymentBuild serializes local coin-selection across concurrent BRC-105 AuthFetch bursts.
func (p *Port) LockPaymentBuild() {
	if p != nil {
		p.payBuildMu.Lock()
	}
}

// UnlockPaymentBuild releases the BRC-105 payment build lock.
func (p *Port) UnlockPaymentBuild() {
	if p != nil {
		p.payBuildMu.Unlock()
	}
}
