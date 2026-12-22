package chain

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/feepolicy"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/bcommon/wirewallet"

	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

func (p *Port) initNetwork(cfg Config) error {
	if p.network == "memory" {
		p.initMemoryNetwork(cfg)
		return nil
	}
	return p.initLiveNetwork(cfg)
}

func (p *Port) initMemoryNetwork(cfg Config) {
	if cfg.SharedMemoryChain != nil {
		p.tcMu = &cfg.SharedMemoryChain.mu
		p.testChain = cfg.SharedMemoryChain.chain
		p.tracker = cfg.SharedMemoryChain
	} else {
		tc := testchain.New(1)
		p.testChain = tc
		p.tracker = tc
	}
	if cfg.TestTracker != nil {
		p.tracker = cfg.TestTracker
	}
}

func (p *Port) initLiveNetwork(cfg Config) error {
	netName := p.network
	spec := strings.TrimSpace(cfg.HeaderSource)
	if spec == "" {
		spec = DefaultHeaderSources(netName)
	}
	chainSpec := strings.TrimSpace(cfg.ChainSpec)
	if chainSpec == "" {
		switch netName {
		case "main":
			chainSpec = "woc:main"
		case "testnet":
			chainSpec = "woc:test"
		}
	}
	settleSpec := NormalizeSettleSpec(cfg.SettleSpec)
	if settleSpec == "" {
		settleSpec = DefaultSettleSpec(netName)
	}

	if cfg.TestTracker != nil {
		p.tracker = cfg.TestTracker
	} else {
		wt, err := NewWitnessedTrackerFromSpec(netName, spec, chainSpec, settleSpec, newHeaderWoCHTTPClient(p.httpClient))
		if err != nil {
			return fmt.Errorf("chain: witnessed header tracker: %w", err)
		}
		if strings.TrimSpace(cfg.DataDir) != "" && (netName == "main" || netName == "testnet") {
			localCache := filepath.Join(cfg.DataDir, "headers-pow-cache.bin")
			wt.AttachDiskCache(localCache)
			if os.Getenv("NEKTAR_SHARED_HEADER_CACHE") != "0" {
				if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
					sharedCache := filepath.Join(home, ".nektar", netName, "headers-pow-cache.bin")
					if filepath.Clean(sharedCache) != filepath.Clean(localCache) {
						wt.LoadExtraDiskCache(sharedCache)
					}
				}
			}
		}
		p.witnessed = wt
		p.tracker = wt
		wt.OnReorg(p.dispatchReorg)
	}

	p.initWoCClient(netName, cfg.WoCKey)
	if chainSpec != "" {
		src, err := nodeapi.ParseChain(chainSpec, nodeapi.ChainOptions{
			WoCKey:  cfg.WoCKey,
			Client:  p.httpClient,
			Headers: p.tracker,
		})
		if err != nil {
			return fmt.Errorf("chain: invalid chain spec: %w", redactSpecSecrets(err.Error()))
		}
		p.nodeChain = src
	}
	if settleSpec != "" {
		bcast, bcastURLs, err := ParseBroadcaster(settleSpec, BroadcasterOptions{
			APIKey:  cfg.ArcadeKey,
			RPCUser: cfg.RPCUser,
			RPCPass: cfg.RPCPass,
			Client:  p.httpClient,
		})
		if err != nil {
			return fmt.Errorf("chain: invalid settle spec: %w", redactSpecSecrets(err.Error()))
		}
		p.broadcaster = bcast
		p.broadcasterURLs = bcastURLs
	}
	return nil
}

func redactSpecSecrets(msg string) error {
	// Redact inline `://user:pass@` credentials and `?apikey=` / `?token=` query values from spec errors.
	out := msg
	if idx := strings.Index(out, "://"); idx >= 0 {
		rest := out[idx+3:]
		at := strings.IndexByte(rest, '@')
		slash := strings.IndexAny(rest, "/ ?\"'")
		if at > 0 && (slash < 0 || at < slash) && strings.Contains(rest[:at], ":") {
			out = out[:idx+3] + "***:***" + rest[at:]
		}
	}
	return errors.New(out)
}

func (p *Port) initWoCClient(netName, wocKey string) {
	var wocNet string
	switch netName {
	case "testnet":
		wocNet = "test"
	case "main":
		wocNet = "main"
	default:
		return
	}
	if w, wErr := nodeapi.NewWoC(wocNet, wocKey); wErr == nil {
		w.Client = p.httpClient
		p.woc = w
	}
}

func (p *Port) initFeeSource(cfg Config) {
	// Build fee policy: live multi-ARC /policy (cached 5m, dynamic [100, 1000] sat/kB corridor) or static override.
	baseFees := nwallet.DefaultNetworkFees
	maxFeeSatKB := uint64(1000)
	if raw := strings.TrimSpace(os.Getenv("NEKTAR_MAX_FEE_RATE_SAT_KB")); raw != "" {
		var parsed uint64
		if _, err := fmt.Sscanf(raw, "%d", &parsed); err == nil && parsed >= 100 {
			maxFeeSatKB = parsed
		}
	}
	baseFees.MaxRate = mint.Rate{Sats: maxFeeSatKB, Bytes: 1000}
	switch {
	case cfg.FeeRateSatPerKB > 0:
		baseFees.Rate = mint.Rate{Sats: cfg.FeeRateSatPerKB, Bytes: 1000}
		if baseFees.Rate.Cmp(baseFees.MaxRate) > 0 {
			baseFees.MaxRate = baseFees.Rate
		}
		p.feeSource = feepolicy.Static(baseFees)
	case len(p.broadcasterURLs) > 0:
		p.feeSource = &feepolicy.ARC{
			URLs:   p.broadcasterURLs,
			Key:    cfg.ArcadeKey,
			Client: p.httpClient,
			Base:   baseFees,
			Min:    mint.Rate{Sats: 100, Bytes: 1000},
			Max:    mint.Rate{Sats: maxFeeSatKB, Bytes: 1000},
		}
	default:
		p.feeSource = feepolicy.Static(baseFees)
	}
}

func (p *Port) openClientWallet(ctx context.Context, cfg Config, dir string, stickyMode bool) error {
	if p.network == "regtest" || p.network == "memory" {
		return errors.New("chain: client wallet custody is for testnet/main only")
	}
	wireURL := cfg.WalletWireURL
	if wireURL == "" {
		wireURL = nwallet.DefaultDesktopWireURL
	}
	p.wireURL = wireURL
	if err := wirewallet.CheckURL(wireURL); err != nil {
		return fmt.Errorf("chain: BRC-100 wire URL refused: %w", err)
	}
	w, err := nwallet.DialDesktopWallet(ctx, Originator, wireURL, 180*time.Second)
	if err != nil {
		return fmt.Errorf("chain: dial BRC-100 wallet at %s: %w", wireURL, err)
	}
	netRes, err := w.GetNetwork(ctx, nil, Originator)
	if err != nil {
		if stickyMode {
			return fmt.Errorf("chain: this node is bound to BSV Desktop (client custody at %s), but BSV Desktop is not reachable — open & unlock BSV Desktop or use a fresh --data-dir with --wallet embedded (%w)", wireURL, err)
		}
		return fmt.Errorf("chain: BRC-100 wallet network check failed: %w", err)
	}
	wantNet := sdkwallet.NetworkTestnet
	if p.mainnet {
		wantNet = sdkwallet.NetworkMainnet
	}
	if netRes == nil || netRes.Network != wantNet {
		gotNet := sdkwallet.Network("")
		if netRes != nil {
			gotNet = netRes.Network
		}
		return fmt.Errorf("chain: BRC-100 client wallet network mismatch: Nektar requires %q, desktop wallet is on %q", wantNet, gotNet)
	}
	idPub, err := wirewallet.IdentityKeyOf(ctx, w, Originator)
	if err != nil {
		return fmt.Errorf("chain: BRC-100 wallet identity key (is BSV Desktop unlocked?): %w", err)
	}
	signer := &bwallet.Signer{
		Interface:  w,
		Identity:   idPub,
		Originator: Originator,
		Mainnet:    p.mainnet,
		Profile:    NektarWalletProfile,
	}
	gotHex := strings.ToLower(strings.TrimSpace(signer.IdentityHex()))
	if err := validatePinnedIdentity(dir, gotHex); err != nil {
		return err
	}
	p.walletMu.Lock()
	p.wallet = w
	p.signer = signer
	p.walletMode = "client"
	p.wireURL = wireURL
	p.pinnedIdentityPub = gotHex
	if m, ok := readWalletModeMarker(dir); ok && strings.EqualFold(m.IdentityPub, gotHex) {
		p.pinnedHandle = strings.ToLower(strings.TrimSpace(m.Handle))
	}
	p.walletMu.Unlock()
	persistWalletModeMarker(dir, "client", wireURL, p.network, gotHex, "")
	return nil
}

// AttachClientSigner switches this live Port's active BRC-100 signer to a loopback BRC-100
// desktop wallet (BSV Desktop / Metanet Desktop / Cicada) without restarting the daemon,
// verifying GetNetwork == p.network and enforcing any pinned workspace identity key first.
func (p *Port) AttachClientSigner(ctx context.Context, wireURL string) (string, error) {
	if p == nil {
		return "", errors.New("chain: nil port")
	}
	if p.network == "regtest" || p.network == "memory" {
		return "", errors.New("chain: client wallet custody is for testnet/main only")
	}
	if strings.TrimSpace(wireURL) == "" {
		wireURL = nwallet.DefaultDesktopWireURL
	}
	if err := wirewallet.CheckURL(wireURL); err != nil {
		return "", fmt.Errorf("chain: BRC-100 wire URL refused: %w", err)
	}
	w, err := nwallet.DialDesktopWallet(ctx, Originator, wireURL, 180*time.Second)
	if err != nil {
		return "", fmt.Errorf("chain: dial BRC-100 wallet at %s: %w", wireURL, err)
	}
	netRes, err := w.GetNetwork(ctx, nil, Originator)
	if err != nil {
		return "", fmt.Errorf("chain: BRC-100 wallet network check failed: %w", err)
	}
	wantNet := sdkwallet.NetworkTestnet
	if p.mainnet {
		wantNet = sdkwallet.NetworkMainnet
	}
	if netRes == nil || netRes.Network != wantNet {
		gotNet := sdkwallet.Network("")
		if netRes != nil {
			gotNet = netRes.Network
		}
		return "", fmt.Errorf("chain: BRC-100 client wallet network mismatch: Nektar requires %q, desktop wallet is on %q", wantNet, gotNet)
	}
	idPub, err := wirewallet.IdentityKeyOf(ctx, w, Originator)
	if err != nil {
		return "", fmt.Errorf("chain: BRC-100 wallet identity key (is BSV Desktop unlocked?): %w", err)
	}
	signer := &bwallet.Signer{
		Interface:  w,
		Identity:   idPub,
		Originator: Originator,
		Mainnet:    p.mainnet,
		Profile:    NektarWalletProfile,
	}
	gotHex := strings.ToLower(strings.TrimSpace(signer.IdentityHex()))
	// Enforce any already-pinned client identity so switching seeds inside BSV Desktop cannot split-brain a workspace.
	if m, ok := readWalletModeMarker(p.dataDir); ok && m.Mode == "client" && strings.TrimSpace(m.IdentityPub) != "" {
		if err := validatePinnedIdentity(p.dataDir, gotHex); err != nil {
			return "", err
		}
	}
	p.walletMu.Lock()
	if p.pinnedIdentityPub != "" && !strings.EqualFold(p.pinnedIdentityPub, gotHex) {
		want := p.pinnedIdentityPub
		wantHandle := p.pinnedHandle
		p.walletMu.Unlock()
		who := shortHexPreview(want)
		if wantHandle != "" {
			who = fmt.Sprintf("%s (%s)", wantHandle, who)
		}
		return "", fmt.Errorf("%w: workspace is pinned to %s, but unlocked BSV Desktop wallet is %s", ErrIdentityKeyMismatch, who, shortHexPreview(gotHex))
	}
	if p.engine != nil && p.embeddedEngine == nil {
		p.embeddedEngine = p.engine
	}
	p.engine = nil
	p.wallet = w
	p.signer = signer
	p.walletMode = "client"
	p.wireURL = wireURL
	p.pinnedIdentityPub = gotHex
	dir := p.dataDir
	netName := p.network
	p.walletMu.Unlock()
	// Pin client mode + BSV Desktop identityPub on disk so restarts never silently morph back to an embedded key.
	persistWalletModeMarker(dir, "client", wireURL, netName, gotHex, "")
	return gotHex, nil
}

// DetachClientSigner pauses client signing without silently reverting a BSV Desktop-pinned workspace
// back to a different embedded identity key. Returns true only for unpinned dev/test ports.
func (p *Port) DetachClientSigner() bool {
	if p == nil {
		return false
	}
	p.walletMu.Lock()
	defer p.walletMu.Unlock()
	if p.pinnedIdentityPub != "" {
		return false
	}
	if m, ok := readWalletModeMarker(p.dataDir); ok && m.Mode == "client" && strings.TrimSpace(m.IdentityPub) != "" {
		return false
	}
	if p.embeddedEngine == nil {
		return false
	}
	p.engine = p.embeddedEngine
	p.wallet = p.embeddedEngine
	p.signer = p.embeddedEngine.Signer()
	p.walletMode = "embedded"
	return true
}

func (p *Port) openEmbeddedWallet(ctx context.Context, cfg Config, dir, walletDir string, skipPersistMarker bool) error {
	prof := nwallet.FuelProfileByName(cfg.WalletProfile)
	maxUnproven := cfg.MaxUnconfirmedAncestors
	if maxUnproven <= 0 && strings.EqualFold(strings.TrimSpace(cfg.WalletProfile), "throughput") {
		maxUnproven = 12
	}
	wCfg := nwallet.Config{
		Dir:              walletDir,
		InMemoryStore:    p.network == "memory" && !cfg.ForceDiskWalletStore,
		Mainnet:          p.mainnet,
		Originator:       Originator,
		Profile:          NektarWalletProfile,
		Tracker:          p.tracker,
		FeeSource:        p.feeSource,
		Broadcaster:      p.broadcaster,
		WoC:              p.woc,
		FuelProfile:      &prof,
		MaxUnprovenDepth: maxUnproven,
		SpendGuard: func(txid string, feeSats, spendSats uint64, overrideGuard bool) error {
			if err := p.guard.CheckEmergencyHalt(); err != nil {
				return err
			}
			if overrideGuard {
				return nil
			}
			return p.guard.CheckAndRecord(txid, feeSats, spendSats)
		},
		SpendGuardCheck:             p.guard.Check,
		SpendGuardRemainingInterval: p.guard.RemainingInterval,
		OnTxMined:                   p.dispatchTxMined,
		SettleDepth:                 p.settleDepth,
	}
	if cfg.FastBroadcaster != nil {
		p.broadcaster = cfg.FastBroadcaster
		wCfg.Broadcaster = cfg.FastBroadcaster
	}
	if p.nodeChain != nil {
		wCfg.Chain = p.nodeChain
	}
	if p.witnessed != nil {
		wCfg.HeaderBytes = p.witnessed.HeaderBytes
		wCfg.MedianTimePast = p.witnessed.MedianTimePast
	} else if p.testChain != nil && cfg.ForceDiskWalletStore {
		wCfg.HeaderBytes = syntheticTestChainHeaderBytes
		wCfg.MedianTimePast = func(_ context.Context) (uint32, error) {
			return uint32(time.Now().Unix()), nil
		}
	}
	if p.testChain != nil && cfg.FastBroadcaster == nil {
		wCfg.Broadcast = func(_ context.Context, tx *transaction.Transaction) error {
			p.tcMu.Lock()
			defer p.tcMu.Unlock()
			if err := p.testChain.Send(tx); err != nil {
				return fmt.Errorf("chain: testchain broadcast: %w", err)
			}
			if mp, _, ok := p.testChain.Proof(tx.TxID().String()); ok {
				tx.MerklePath = mp
			}
			return nil
		}
		wCfg.ProofLookup = func(_ context.Context, txid string) (*transaction.MerklePath, uint32, bool, error) {
			p.tcMu.Lock()
			defer p.tcMu.Unlock()
			mp, h, ok := p.testChain.Proof(txid)
			return mp, h, ok, nil
		}
	}
	eng, err := nwallet.OpenContext(ctx, wCfg)
	if err != nil {
		return fmt.Errorf("chain: open embedded wallet engine: %w", err)
	}
	p.engine = eng
	p.wallet = eng
	p.signer = eng.Signer()
	if !skipPersistMarker {
		persistWalletModeMarker(dir, "embedded", "", p.network, eng.IdentityPubHex(), "")
	}
	return nil
}

// seedTestChainCoins mines mature coinbases to the embedded wallet's funding address
// and reconciles wallet.sqlite against the fresh ephemeral testchain.
func (p *Port) seedTestChainCoins(ctx context.Context) error {
	if p.testChain == nil || p.engine == nil {
		return nil
	}
	addr := p.engine.FundAddress()
	lockHex := p.engine.FundScript().String()
	type seedCoinbase struct {
		tx *transaction.Transaction
		mp *transaction.MerklePath
		h  uint32
	}
	var toSeed []seedCoinbase
	known := make(map[string]bool)

	p.tcMu.Lock()
	startH := p.testChain.Height()
	// Generate 105 blocks so the earliest coinbases mature past testchain.Maturity (100).
	if _, err := p.testChain.Generate(testchain.Maturity+5, addr); err != nil {
		p.tcMu.Unlock()
		return err
	}
	tip := p.testChain.Height()
	for _, txid := range p.testChain.Txids() {
		known[txid] = true
		mp, h, ok := p.testChain.Proof(txid)
		if !ok || h <= startH || h+testchain.Maturity > tip {
			continue
		}
		cbTx := p.testChain.Tx(txid)
		if cbTx == nil || len(cbTx.Outputs) == 0 {
			continue
		}
		out0 := cbTx.Outputs[0]
		if out0.LockingScript == nil || out0.LockingScript.String() != lockHex || out0.Satoshis == 0 {
			continue
		}
		toSeed = append(toSeed, seedCoinbase{tx: cbTx, mp: mp, h: h})
	}
	p.tcMu.Unlock()

	// Prune outputs from previous ephemeral testchain sessions on the same DataDir (unlocked so tracker re-entry never deadlocks).
	if err := p.engine.PruneUnrecognizedTxs(ctx, func(txid string) bool {
		return known[txid]
	}); err != nil {
		return err
	}
	for _, cb := range toSeed {
		if err := p.engine.SeedCoinbaseOutputCtx(ctx, cb.tx, 0, cb.mp); err != nil {
			return err
		}
	}

	// Absorb seeded static coinbases into go-wallet-toolbox's native BRC-29 default basket in 1 tx.
	if _, err := p.engine.AbsorbFundingBasket(ctx); err != nil {
		return err
	}
	bal, err := p.BalanceChecked(ctx)
	if err != nil {
		return err
	}
	if bal == 0 {
		return errors.New("testchain seeded zero mature coinbase outputs")
	}
	return nil
}

func syntheticTestChainHeaderBytes(_ context.Context, height uint32) ([]byte, error) {
	hdr := make([]byte, 80)
	binary.LittleEndian.PutUint32(hdr[0:4], 1)
	binary.LittleEndian.PutUint32(hdr[68:72], uint32(time.Now().Unix()))
	binary.LittleEndian.PutUint32(hdr[72:76], 0x1d00ffff)
	binary.LittleEndian.PutUint32(hdr[76:80], height)
	return hdr, nil
}
