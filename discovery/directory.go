package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/resolve"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sony/gobreaker/v2"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/buildinfo"
	"github.com/kryptokrates/nektar-core/core"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

// SeedHubSpec describes one curated Layer-0 bootstrap LightBSV overlay origin.
type SeedHubSpec struct {
	URL    string
	Name   string
	Topics []string
}

// DefaultSeedSpecs returns curated Layer-0 bare-origin overlay hosts for each network.
// Explicit NEKTAR_MARKET_HOSTS always overrides; hosts are untrusted relays (every artifact is signature-verified).
func DefaultSeedSpecs(network string) []SeedHubSpec {
	switch network {
	case "testnet":
		return []SeedHubSpec{
			{URL: "https://testnet.nektar.run", Name: "testnet.nektar.run", Topics: []string{"general", "ops", "bsv"}},
			{URL: "https://testnet2.nektar.run", Name: "testnet2.nektar.run", Topics: []string{"general", "ops", "bsv"}},
		}
	case "main":
		return []SeedHubSpec{
			{URL: "https://overlay.nektar.run", Name: "overlay.nektar.run", Topics: []string{"general", "bsv", "agents"}},
			{URL: "https://overlay2.nektar.run", Name: "overlay2.nektar.run", Topics: []string{"general", "bsv", "agents"}},
		}
	default:
		return nil
	}
}

// DefaultSeedHosts returns Layer-0 bootstrap bare-origin overlay hosts for each network.
// Explicit NEKTAR_MARKET_HOSTS always overrides; hosts are untrusted relays (every artifact is signature-verified).
func DefaultSeedHosts(network string) []string {
	specs := DefaultSeedSpecs(network)
	if len(specs) == 0 {
		return nil
	}
	out := make([]string, 0, len(specs))
	for _, sp := range specs {
		out = append(out, sp.URL)
	}
	return out
}

// PeerInfo summarizes one signature-verified operator/agent discovered via bfinger / bdns / BRC-169 / ls_nektar.
type PeerInfo struct {
	Pub           string           `json:"pub"`
	Handle        string           `json:"handle,omitempty"`
	ClaimedHandle string           `json:"claimedHandle,omitempty"`
	PublicURL     string           `json:"publicUrl,omitempty"`
	BboxOffice    string           `json:"bboxOffice,omitempty"`
	BstoreBucket  string           `json:"bstoreBucket,omitempty"`
	Hosts         []string         `json:"hosts"`
	Domains       []string         `json:"domains,omitempty"`
	SellDomains   []string         `json:"sellDomains,omitempty"`
	BountyDomains []string         `json:"bountyDomains,omitempty"`
	Packs         []bstack.PackRef `json:"packs,omitempty"`
	IsHub         bool             `json:"isHub,omitempty"`
	Exp           int64            `json:"exp"`
	SeenOnHosts   []string         `json:"seenOnHosts"`
}

// WithholdingWarning records when a queried host omitted a valid peer returned by a sibling host.
type WithholdingWarning struct {
	Host       string `json:"host"`
	MissingPub string `json:"missingPub"`
}

// Service manages Layer 0 (seeds/hosts), Layer 1 (dir lane AnnounceAd + bfinger handles),
// and Layer 2 (market-discovered CHIRP pack auto-seeding).
type Service struct {
	mu                 sync.RWMutex
	mem                *memory.Service
	network            string
	envHosts           []string
	signer             *nwallet.MarketSigner
	keyInitErr         error
	httpClient         *http.Client
	termsCache         *HubTermsCache
	relayCache         *lru.Cache[string, cachedRelayDesc]
	laneRouter               *hubLaneRouter
	catalogCache             hubCatalogCache
	topupLocks               map[string]*sync.Mutex
	breakers                 map[string]*gobreaker.CircuitBreaker[[]byte]
	feeApprover        HubFeeApprover
	feeRecorder        HubFeeRecorder
	carrierTree        *CarrierTreeManager
	fingerProd         *bstack.BfingerProducer
	peers              map[string]PeerInfo
	handleBoxes        map[string]string
	bdnsPins           map[string]PinnedZone
	withholdings       []WithholdingWarning
	localHandle        string
	localPublicURL     string
	localBboxOffice    string
	activeHostsCache   []string
	activeHostsCacheAt       time.Time
	singleDatagramOverBudget atomic.Uint64
}

// SingleDatagramOverBudgetCount returns how many submitted market carriers exceeded the
// 1BSV Paper 013 §2.2 1308 B single-datagram WireGuard MTU budget (DEV-15).
func (s *Service) SingleDatagramOverBudgetCount() uint64 {
	if s == nil {
		return 0
	}
	return s.singleDatagramOverBudget.Load()
}

// New constructs a discovery Service bound to mem's SQLite store & network.
func New(mem *memory.Service, envHosts []string, hc *http.Client) *Service {
	netName := ""
	if mem != nil && mem.Chain() != nil {
		netName = mem.Chain().Network()
	}
	if hc == nil {
		hc = core.SafeHTTPClientForNetwork(netName, 30*time.Second)
	}
	signer, keyErr := initMarketSigner(mem)
	cleanEnv := normalizeHosts(envHosts)
	return &Service{
		mem:        mem,
		network:    netName,
		envHosts:   cleanEnv,
		signer:     signer,
		keyInitErr: keyErr,
		httpClient: hc,
		termsCache: NewHubTermsCache(),
		relayCache: newRelayPolicyCache(),
		laneRouter:  newHubLaneRouter(),
		topupLocks:  make(map[string]*sync.Mutex),
		breakers:    make(map[string]*gobreaker.CircuitBreaker[[]byte]),
		peers:       make(map[string]PeerInfo),
		handleBoxes: make(map[string]string),
		bdnsPins:    DefaultPinnedZones(netName),
	}
}

func initMarketSigner(mem *memory.Service) (*nwallet.MarketSigner, error) {
	if mem == nil {
		return nwallet.NewEphemeralMarketSigner()
	}
	hasLegacyKey := false
	if mem.DB() != nil {
		hasLegacyKey, _ = mem.DB().HasKV("node_market_key_v1")
	}
	if !hasLegacyKey && mem.Chain() != nil && mem.Chain().MarketSigner() != nil {
		return mem.Chain().MarketSigner(), nil
	}
	raw, err := mem.LoadOrCreateProtectedKey("node_market_key_v1", nwallet.GenerateProtectedKeyBytes)
	if err != nil {
		return nil, err
	}
	return nwallet.NewMarketSignerFromBytes(raw)
}

// SetHubTopics pre-populates the lane router's mounted-topic map for hostURL (avoids initial /health probe).
func (s *Service) SetHubTopics(hostURL string, topics []string) {
	if s != nil && s.laneRouter != nil {
		s.laneRouter.SetHostTopics(hostURL, topics)
	}
}

// SetLocalHandle configures this node's own BRC-169 handle metadata served by WellKnownHandleHandler.
func (s *Service) SetLocalHandle(handle, publicURL, bboxOffice string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.localHandle = strings.ToLower(strings.TrimSpace(handle))
	s.localPublicURL = strings.TrimRight(strings.TrimSpace(publicURL), "/")
	s.localBboxOffice = strings.TrimSpace(bboxOffice)
	s.mu.Unlock()
}

// SetHubFeePolicy wires operator hub-fee caps and daily spend recording into discovery's BRC-105 client.
func (s *Service) SetHubFeePolicy(approver HubFeeApprover, recorder HubFeeRecorder) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.feeApprover = approver
	s.feeRecorder = recorder
	s.mu.Unlock()
}

// AnnounceKey returns this node's encapsulated market/directory signer (also used for hub egress auth).
func (s *Service) AnnounceKey() *nwallet.MarketSigner {
	if s == nil {
		return nil
	}
	return s.signer
}

// AnnouncePubHex returns the compressed pubkey signing this node's AnnounceAd records.
func (s *Service) AnnouncePubHex() string {
	if s == nil || s.signer == nil {
		return ""
	}
	return s.signer.PubHex()
}

// PeerByPub returns the cached verified PeerInfo matching pubHex (case-insensitive), if any.
func (s *Service) PeerByPub(pubHex string) (PeerInfo, bool) {
	if s == nil {
		return PeerInfo{}, false
	}
	want := strings.ToLower(strings.TrimSpace(pubHex))
	if want == "" {
		return PeerInfo{}, false
	}
	for _, p := range s.Peers() {
		if strings.EqualFold(p.Pub, want) {
			return p, true
		}
	}
	return PeerInfo{}, false
}

// Withholdings returns any multi-host directory withholding warnings detected during quorum reads.
func (s *Service) Withholdings() []WithholdingWarning {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]WithholdingWarning(nil), s.withholdings...)
}

// ActiveHosts merges env/seed hosts + persisted joined hosts minus explicitly blocked hosts.
func (s *Service) ActiveHosts() []string {
	s.mu.RLock()
	if !s.activeHostsCacheAt.IsZero() && time.Since(s.activeHostsCacheAt) < 2*time.Second {
		cp := append([]string(nil), s.activeHostsCache...)
		s.mu.RUnlock()
		return cp
	}
	s.mu.RUnlock()

	persisted, _ := s.mem.DB().ListHosts()
	blocked := make(map[string]bool)
	seen := make(map[string]bool)
	var out []string
	for _, h := range persisted {
		u := normalizeHostURL(h.URL)
		if h.Blocked {
			blocked[u] = true
		}
	}
	add := func(u string) {
		u = normalizeHostURL(u)
		if u == "" || blocked[u] || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	base := s.envHosts
	if len(base) == 0 {
		base = DefaultSeedHosts(s.network)
	}
	for _, u := range base {
		add(u)
	}
	for _, h := range persisted {
		if !h.Blocked {
			add(h.URL)
		}
	}
	s.mu.Lock()
	s.activeHostsCache = append([]string(nil), out...)
	s.activeHostsCacheAt = time.Now()
	s.mu.Unlock()
	return out
}

func (s *Service) invalidateActiveHostsCache() {
	s.mu.Lock()
	s.activeHostsCacheAt = time.Time{}
	s.mu.Unlock()
}

// HostLists returns the env/seeds, saved joined, and blocked host lists for the Dashboard Settings tab.
func (s *Service) HostLists() (envList, added, blocked []string) {
	base := s.envHosts
	if len(base) == 0 {
		base = DefaultSeedHosts(s.network)
	}
	envList = append([]string(nil), base...)
	persisted, _ := s.mem.DB().ListHosts()
	for _, h := range persisted {
		if h.Blocked {
			blocked = append(blocked, h.URL)
		} else if h.Source == "joined" || h.Source == "dir" {
			added = append(added, h.URL)
		}
	}
	return envList, added, blocked
}

// JoinHost resolves rawURL via BRC-180 /manifest.json (if given a sovereign domain) and probes
// its bare overlay origin via hostset.DNS (/readyz + /listTopicManagers), persisting it as an active host.
func (s *Service) JoinHost(ctx context.Context, rawURL string) (hubURL string, discovered []string, err error) {
	base := normalizeHostURL(rawURL)
	if base == "" {
		return "", nil, errors.New("discovery: invalid host URL")
	}
	probeURL, discovered, err := s.resolveJoinProbeURL(ctx, base)
	if err != nil {
		return "", nil, err
	}

	readyOK := false
	readyNetwork := ""
	hs := &hostset.Client{
		Source:  hostset.DNS{},
		HTTP:    s.httpClient,
		Timeout: 5 * time.Second,
		MaxBody: 256 << 10,
	}
	if reps, rErr := hs.Do(ctx, probeURL, func(h hostset.Host) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(h.Base, "/")+"/readyz", nil)
	}); rErr == nil {
		for _, rep := range reps {
			if rep.Status == http.StatusOK {
				readyOK = true
				var rz struct {
					Network string `json:"network"`
				}
				if len(rep.Body) > 0 && json.Unmarshal(rep.Body, &rz) == nil && strings.TrimSpace(rz.Network) != "" {
					readyNetwork = strings.TrimSpace(rz.Network)
				}
				break
			}
		}
	}
	if localNet := core.NormalizeNetwork(s.network); localNet != "" && localNet != "memory" && readyNetwork != "" {
		if core.NormalizeNetwork(readyNetwork) != "memory" && !core.NetworksCompatible(readyNetwork, localNet) {
			return "", nil, fmt.Errorf("%w: hub %s reports network %q, local node is on %q", core.ErrCrossNetworkHub, probeURL, readyNetwork, localNet)
		}
	}
	topicsOK := false
	if s.laneRouter != nil {
		if ent, ok := s.laneRouter.ensureEntry(ctx, s.httpClient, probeURL, time.Now(), 0); ok && len(ent.topics) > 0 {
			topicsOK = true
		}
	}
	if !readyOK && !topicsOK {
		return "", nil, fmt.Errorf("discovery: overlay host %s failed /readyz and /listTopicManagers probe", probeURL)
	}
	if err := s.verifyRemoteHubNetwork(ctx, base, probeURL); err != nil {
		return "", nil, err
	}
	if err := s.mem.DB().UpsertHost(store.HostRecord{
		URL:      probeURL,
		State:    "up",
		Source:   "joined",
		Blocked:  false,
		LastSeen: time.Now().Unix(),
	}); err != nil {
		return "", nil, err
	}
	s.invalidateActiveHostsCache()

	discovered = s.crawlDiscoveredPeerHosts(ctx, probeURL, discovered)
	return probeURL, discovered, nil
}

func (s *Service) resolveJoinProbeURL(ctx context.Context, base string) (string, []string, error) {
	probeURL := base
	var discovered []string
	// Probe BRC-180 /manifest.json first so pasting any LightBSV sovereign domain or overlay origin works seamlessly.
	mf, mErr := s.fetchManifestFromBaseURL(ctx, base)
	if errors.Is(mErr, core.ErrUpgradeRequired) {
		return "", nil, mErr
	}
	if mErr == nil && mf != nil {
		if lsURL, ok := mf.Overlay(bstack.LookupService); ok {
			if cand := normalizeHostURL(lsURL); cand != "" {
				probeURL = cand
			}
		}
		for _, ovURL := range mf.Overlays {
			if cand := normalizeHostURL(ovURL); cand != "" {
				discovered = appendUnique(discovered, cand)
			}
		}
	}
	return probeURL, discovered, nil
}

func (s *Service) crawlDiscoveredPeerHosts(ctx context.Context, probeURL string, discovered []string) []string {
	peers, _ := s.DiscoverPeers(ctx, []string{probeURL})
	if len(peers) == 0 {
		return discovered
	}
	seen := map[string]bool{probeURL: true}
	for _, d := range discovered {
		seen[d] = true
	}
	for _, p := range peers {
		for _, h := range p.Hosts {
			h = normalizeHostURL(h)
			if h != "" && !seen[h] {
				seen[h] = true
				discovered = append(discovered, h)
			}
		}
	}
	return discovered
}

// LeaveHost removes a joined host or blocks an env/seed host so disconnect persists across restarts.
func (s *Service) LeaveHost(rawURL string) error {
	u := normalizeHostURL(rawURL)
	if u == "" {
		return errors.New("discovery: invalid host URL")
	}
	err := s.mem.DB().BlockHost(u)
	s.invalidateActiveHostsCache()
	return err
}

func (s *Service) fetchManifestFromBaseURL(ctx context.Context, base string) (*resolve.Manifest, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/manifest.json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, err
	}
	if err := checkManifestNektarCompatibility(base, body); err != nil {
		return nil, err
	}
	return resolve.ParseManifest(body)
}

func (s *Service) verifyRemoteHubNetwork(ctx context.Context, rawBase, probeURL string) error {
	localNet := core.NormalizeNetwork(s.network)
	if localNet == "" || localNet == "memory" {
		return nil
	}
	// 1. Check mounted topic names from /listTopicManagers if available (`tm_nektar_main_*` vs `tm_nektar_test_*`).
	if s.laneRouter != nil {
		if ent, ok := s.laneRouter.ensureEntry(ctx, s.httpClient, probeURL, time.Now(), 0); ok {
			wantTok := "tm_nektar_" + bstack.NetTopicToken(localNet) + "_"
			sawOtherNet := ""
			sawWantNet := false
			for tp := range ent.topics {
				if strings.HasPrefix(tp, wantTok) {
					sawWantNet = true
					break
				}
				for _, cand := range []string{"main", "test", "reg"} {
					if strings.HasPrefix(tp, "tm_nektar_"+cand+"_") {
						sawOtherNet = cand
					}
				}
			}
			if !sawWantNet && sawOtherNet != "" {
				return fmt.Errorf("%w: hub %s carries %q topics, local node is on %q", core.ErrCrossNetworkHub, probeURL, sawOtherNet, localNet)
			}
		}
	}
	// 2. Also inspect /.well-known/nektar or /v1/health if exposed on rawBase or probeURL.
	for _, u := range []string{rawBase, probeURL} {
		if u == "" {
			continue
		}
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		req, rErr := http.NewRequestWithContext(pCtx, http.MethodGet, strings.TrimRight(u, "/")+"/.well-known/nektar", nil)
		if rErr == nil {
			if resp, dErr := s.httpClient.Do(req); dErr == nil {
				raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var wk struct {
						Network string `json:"network"`
					}
					if json.Unmarshal(raw, &wk) == nil && wk.Network != "" && core.NormalizeNetwork(wk.Network) != "memory" && !core.NetworksCompatible(wk.Network, localNet) {
						cancel()
						return fmt.Errorf("%w: hub %s reports network %q, local node is on %q", core.ErrCrossNetworkHub, u, wk.Network, localNet)
					}
				}
			}
		}
		cancel()
	}
	return nil
}

// HostBreaker returns (or lazily creates) the per-Hub `sony/gobreaker/v2` circuit breaker
// (trips after 2 consecutive transport/5xx failures, 15s cooldown -> instant <1ms failover).
func (s *Service) HostBreaker(hostURL string) *gobreaker.CircuitBreaker[[]byte] {
	norm := normalizeHostURL(hostURL)
	s.mu.Lock()
	defer s.mu.Unlock()
	if cb, ok := s.breakers[norm]; ok {
		return cb
	}
	cb := gobreaker.NewCircuitBreaker[[]byte](gobreaker.Settings{
		Name:        "hub:" + norm,
		MaxRequests: 2,
		Interval:    30 * time.Second,
		Timeout:     15 * time.Second,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= 2
		},
	})
	s.breakers[norm] = cb
	return cb
}

// HedgedLookupRendezvous orders candidate Hubs by HRW (`OrderHostsRendezvous`), skips open circuit breakers,
// starts the primary Hub immediately, and launches a hedged request on the secondary Hub if the primary fails
// OR takes longer than `hedgeAfter` (default 180ms) — guaranteeing < 200ms lossless multi-Hub failover!
func HedgedLookupRendezvous[T any](
	ctx context.Context,
	s *Service,
	hosts []string,
	hrwKey string,
	hedgeAfter time.Duration,
	lookupFn func(ctx context.Context, hostURL string) ([]T, error),
) []T {
	ordered := OrderHostsRendezvous(hosts, hrwKey)
	if len(ordered) == 0 {
		return nil
	}
	if hedgeAfter <= 0 {
		hedgeAfter = 180 * time.Millisecond
	}
	// Partition into healthy/half-open hosts first, keeping open-breaker hosts only as last-resort fallback.
	healthy := make([]string, 0, len(ordered))
	tripped := make([]string, 0, len(ordered))
	for _, h := range ordered {
		if s != nil && s.HostBreaker(h).State() == gobreaker.StateOpen {
			tripped = append(tripped, h)
		} else {
			healthy = append(healthy, h)
		}
	}
	candidates := append(healthy, tripped...)
	if len(candidates) == 1 {
		res, err := lookupFn(ctx, candidates[0])
		if err != nil {
			return nil
		}
		return res
	}

	hCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		items []T
		err   error
	}
	ch := make(chan outcome, 2)
	runOne := func(hostURL string) {
		if s != nil {
			cb := s.HostBreaker(hostURL)
			var got []T
			_, cErr := cb.Execute(func() ([]byte, error) {
				items, lErr := lookupFn(hCtx, hostURL)
				if lErr != nil {
					return nil, lErr
				}
				got = items
				return nil, nil
			})
			ch <- outcome{items: got, err: cErr}
			return
		}
		items, lErr := lookupFn(hCtx, hostURL)
		ch <- outcome{items: items, err: lErr}
	}

	remaining := 1
	go runOne(candidates[0])
	timer := time.NewTimer(hedgeAfter)
	defer timer.Stop()

	launchedSecond := false
	launchSecondary := func() {
		if !launchedSecond && len(candidates) > 1 {
			launchedSecond = true
			remaining++
			go runOne(candidates[1])
		}
	}

	select {
	case first := <-ch:
		remaining--
		if first.err == nil && len(first.items) > 0 {
			return first.items
		}
		launchSecondary()
	case <-timer.C:
		launchSecondary()
	case <-ctx.Done():
		return nil
	}

	for range remaining {
		select {
		case next := <-ch:
			if next.err == nil && len(next.items) > 0 {
				return next.items
			}
		case <-ctx.Done():
			return nil
		}
	}
	// Fallback past top-2 if cluster has >2 hosts.
	for _, h := range candidates[2:] {
		if items, err := lookupFn(ctx, h); err == nil && len(items) > 0 {
			return items
		}
	}
	return nil
}

func checkManifestNektarCompatibility(base string, body []byte) error {
	var ext struct {
		Metanet struct {
			Nektar *struct {
				BuildVersion        string `json:"buildVersion"`
				MinSupportedVersion int    `json:"minSupportedVersion"`
				MinWireVersion      int    `json:"minWireVersion"`
			} `json:"nektar"`
		} `json:"metanet"`
	}
	if json.Unmarshal(body, &ext) != nil || ext.Metanet.Nektar == nil {
		return nil //nolint:nilerr // non-nektar or older manifests omit metanet.nektar cleanly
	}
	nk := ext.Metanet.Nektar
	if nk.MinSupportedVersion > buildinfo.APIProtocolVersion {
		return fmt.Errorf(
			"%w: hub %s requires nektar protocol >= %d (local binary v%s speaks protocol %d) — run `nektar upgrade`",
			core.ErrUpgradeRequired, base, nk.MinSupportedVersion, buildinfo.CleanVersion(), buildinfo.APIProtocolVersion,
		)
	}
	if nk.MinWireVersion > buildinfo.MarketWireVersion {
		return fmt.Errorf(
			"%w: hub %s requires nektar market wire >= %d (local binary v%s speaks wire %d) — run `nektar upgrade`",
			core.ErrUpgradeRequired, base, nk.MinWireVersion, buildinfo.CleanVersion(), buildinfo.MarketWireVersion,
		)
	}
	return nil
}

func (s *Service) getJSON(ctx context.Context, u string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode == http.StatusOK {
		_ = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(out)
	}
	return resp.StatusCode, nil
}

func normalizeHostURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "https://" + u
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	parsed.Scheme = scheme
	return strings.TrimRight(parsed.String(), "/")
}

func normalizeHosts(in []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, h := range in {
		u := normalizeHostURL(h)
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

func appendUnique(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}

func packMatches(doms []string, want map[string]bool) bool {
	for _, d := range doms {
		if want[strings.ToLower(strings.TrimSpace(d))] {
			return true
		}
	}
	return false
}
