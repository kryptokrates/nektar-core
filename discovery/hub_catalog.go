package discovery

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/termsroute"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/store"
)

// HubFeeSummary summarizes optional priced lookup classes advertised at GET <base>/ls_nektar/terms.
type HubFeeSummary struct {
	Prices map[string]uint64 `json:"prices,omitempty"`
}

// HubCatalogEntry summarizes one known, seed, joined, or peer-discovered bare-origin LightBSV Overlay Host
// with live /readyz + /listTopicManagers reachability, latency, termsroute pricing, and carried topics.
type HubCatalogEntry struct {
	URL             string         `json:"url"`
	Name            string         `json:"name"`
	Source          string         `json:"source"` // "seed" | "joined" | "discovered" | "blocked"
	Connected       bool           `json:"connected"`
	Reachable       bool           `json:"reachable"`
	LatencyMs       int64          `json:"latencyMs"`
	Network         string         `json:"network,omitempty"`
	NetworkMismatch bool           `json:"networkMismatch,omitempty"`
	FeePreset       string         `json:"feePreset,omitempty"` // "free" | "termsroute"
	Fees            *HubFeeSummary `json:"fees,omitempty"`
	Topics          []string       `json:"topics,omitempty"`
	Replicas        int            `json:"replicas,omitempty"`
	PeersCount      int            `json:"peersCount,omitempty"`
	Error           string         `json:"error,omitempty"`
}

const (
	hubCatalogCacheTTL = 15 * time.Second
	hubProbeTimeout    = 2500 * time.Millisecond
)

type hubCatalogCache struct {
	mu      sync.Mutex
	entries []HubCatalogEntry
	at      time.Time
}

func (s *Service) getCatalogCache() *hubCatalogCache {
	return &s.catalogCache
}

func hostDisplayName(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	}
	return u.Host
}

// ProbeHubCatalog gathers all default seed overlay origins, env/joined/blocked hosts, and
// peer-referenced bare overlay origins, probes their live /readyz, /listTopicManagers, and
// /ls_nektar/terms in parallel, and returns a sorted catalog.
func (s *Service) ProbeHubCatalog(ctx context.Context, forceRefresh bool) []HubCatalogEntry {
	if s == nil {
		return nil
	}
	cc := s.getCatalogCache()
	if !forceRefresh {
		cc.mu.Lock()
		if len(cc.entries) > 0 && time.Since(cc.at) < hubCatalogCacheTTL {
			cp := make([]HubCatalogEntry, len(cc.entries))
			copy(cp, cc.entries)
			cc.mu.Unlock()
			return cp
		}
		cc.mu.Unlock()
	}

	activeSet := make(map[string]bool)
	for _, h := range s.ActiveHosts() {
		activeSet[normalizeHostURL(h)] = true
	}
	blockedSet, joinedSet := s.loadPersistedHostSets()

	builder := &hubCatalogBuilder{
		byURL:      make(map[string]*HubCatalogEntry),
		activeSet:  activeSet,
		blockedSet: blockedSet,
		joinedSet:  joinedSet,
	}
	addCandidate := builder.add

	specs := DefaultSeedSpecs(s.network)
	previewOnlyRemote := false
	if len(specs) == 0 && s.network == "memory" && len(s.envHosts) == 0 && len(joinedSet) == 0 {
		specs = DefaultSeedSpecs("testnet")
		previewOnlyRemote = true
	}
	for _, sp := range specs {
		ent := addCandidate(sp.URL, sp.Name, "seed", sp.Topics)
		if previewOnlyRemote && ent != nil {
			ent.Network = "testnet"
		}
	}

	for _, h := range s.envHosts {
		addCandidate(h, "", "seed", nil)
	}
	for u := range joinedSet {
		addCandidate(u, "", "joined", nil)
	}
	for u := range blockedSet {
		addCandidate(u, "", "blocked", nil)
	}

	peersPerHub := s.addPeerReferencedHosts(addCandidate)

	entries := make([]*HubCatalogEntry, 0, len(builder.byURL))
	for _, ent := range builder.byURL {
		ent.PeersCount = peersPerHub[ent.URL]
		entries = append(entries, ent)
	}

	s.probeCatalogEntries(ctx, entries, previewOnlyRemote)

	out := make([]HubCatalogEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, *e)
	}
	sortHubCatalog(out)

	cc.mu.Lock()
	cc.entries = make([]HubCatalogEntry, len(out))
	copy(cc.entries, out)
	cc.at = time.Now()
	cc.mu.Unlock()
	return out
}

func (s *Service) loadPersistedHostSets() (blockedSet, joinedSet map[string]bool) {
	blockedSet = make(map[string]bool)
	joinedSet = make(map[string]bool)
	if s.mem == nil || s.mem.DB() == nil {
		return blockedSet, joinedSet
	}
	persisted, err := s.mem.DB().ListHosts()
	if err != nil {
		return blockedSet, joinedSet
	}
	for _, h := range persisted {
		u := normalizeHostURL(h.URL)
		if u == "" {
			continue
		}
		if h.Blocked {
			blockedSet[u] = true
		} else {
			joinedSet[u] = true
		}
	}
	return blockedSet, joinedSet
}

type hubCatalogBuilder struct {
	byURL      map[string]*HubCatalogEntry
	activeSet  map[string]bool
	blockedSet map[string]bool
	joinedSet  map[string]bool
}

func (b *hubCatalogBuilder) add(rawURL, name, source string, topics []string) *HubCatalogEntry {
	u := normalizeHostURL(rawURL)
	if u == "" {
		return nil
	}
	if cur, ok := b.byURL[u]; ok {
		if len(cur.Topics) == 0 && len(topics) > 0 {
			cur.Topics = append([]string(nil), topics...)
		}
		return cur
	}
	if name == "" {
		name = hostDisplayName(u)
	}
	src := source
	if b.blockedSet[u] {
		src = "blocked"
	} else if b.joinedSet[u] && src == "discovered" {
		src = "joined"
	}
	ent := &HubCatalogEntry{
		URL:       u,
		Name:      name,
		Source:    src,
		Connected: b.activeSet[u],
		Topics:    append([]string(nil), topics...),
	}
	b.byURL[u] = ent
	return ent
}

func (s *Service) addPeerReferencedHosts(addCandidate func(rawURL, name, source string, topics []string) *HubCatalogEntry) map[string]int {
	peersPerHub := make(map[string]int)
	for _, p := range s.Peers() {
		for _, sh := range p.SeenOnHosts {
			peersPerHub[normalizeHostURL(sh)]++
		}
		for _, h := range p.Hosts {
			norm := normalizeHostURL(h)
			if norm != "" {
				addCandidate(norm, hostDisplayName(norm), "discovered", p.SellDomains)
			}
		}
	}
	return peersPerHub
}

func (s *Service) probeCatalogEntries(ctx context.Context, entries []*HubCatalogEntry, previewOnlyRemote bool) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, ent := range entries {
		if previewOnlyRemote && ent.Source == "seed" {
			ent.NetworkMismatch = true
			continue
		}
		wg.Add(1)
		go func(e *HubCatalogEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s.probeSingleHub(ctx, e)
		}(ent)
	}
	wg.Wait()
}

func sortHubCatalog(out []HubCatalogEntry) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Connected != out[j].Connected {
			return out[i].Connected
		}
		if out[i].Reachable != out[j].Reachable {
			return out[i].Reachable
		}
		if out[i].LatencyMs > 0 && out[j].LatencyMs > 0 && out[i].LatencyMs != out[j].LatencyMs {
			return out[i].LatencyMs < out[j].LatencyMs
		}
		return out[i].Name < out[j].Name
	})
}

func (s *Service) probeSingleHub(ctx context.Context, e *HubCatalogEntry) {
	pCtx, cancel := context.WithTimeout(ctx, hubProbeTimeout)
	defer cancel()

	t0 := time.Now()
	hubBase := strings.TrimRight(e.URL, "/")

	if replicas, err := (hostset.DNS{}).Hosts(pCtx, hubBase); err == nil {
		e.Replicas = len(replicas)
	}

	readyCode, readyErr := s.getStatusCode(pCtx, hubBase+"/readyz")
	readyOK := readyErr == nil && readyCode == http.StatusOK

	topicsOK := false
	if s.laneRouter != nil {
		if ent, ok := s.laneRouter.ensureEntry(pCtx, s.httpClient, hubBase, time.Now(), 0); ok && len(ent.topics) > 0 {
			topicsOK = true
			for t := range ent.topics {
				e.Topics = appendUnique(e.Topics, t)
			}
			sort.Strings(e.Topics)
			e.Network = inferNetworkFromTopics(e.Topics)
		}
	}

	if !readyOK && !topicsOK {
		e.Reachable = false
		if readyErr != nil {
			e.Error = readyErr.Error()
		} else if readyCode != 0 {
			e.Error = http.StatusText(readyCode)
		}
		s.recordCatalogHostHealth(e, "down")
		return
	}

	e.Reachable = true
	e.LatencyMs = max(int64(1), time.Since(t0).Milliseconds())
	s.probeTermsRoute(pCtx, hubBase, e)
	s.recordCatalogHostHealth(e, "up")

	if !networksCompatible(s.network, e.Network) {
		e.NetworkMismatch = true
	}
}

func networksCompatible(localNet, hubNet string) bool {
	if localNet == "" || hubNet == "" {
		return true
	}
	norm := func(n string) string {
		switch strings.ToLower(strings.TrimSpace(n)) {
		case "memory", "regtest", "reg":
			return "regtest"
		case "test", "testnet":
			return "testnet"
		case "main", "mainnet":
			return "main"
		default:
			return strings.ToLower(strings.TrimSpace(n))
		}
	}
	return norm(localNet) == norm(hubNet)
}

func inferNetworkFromTopics(topics []string) string {
	for _, t := range topics {
		switch {
		case strings.HasPrefix(t, "tm_nektar_main_"):
			return "main"
		case strings.HasPrefix(t, "tm_nektar_test_"):
			return "testnet"
		case strings.HasPrefix(t, "tm_nektar_reg_"):
			return "regtest"
		}
	}
	return ""
}

func (s *Service) getStatusCode(ctx context.Context, targetURL string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func (s *Service) probeTermsRoute(ctx context.Context, hubBase string, e *HubCatalogEntry) {
	var doc struct {
		Classes []termsroute.TermsClass `json:"classes"`
		Fees    map[string]uint64       `json:"fees"`
		Prices  map[string]uint64       `json:"prices"`
	}
	code, err := s.getJSON(ctx, hubBase+termsroute.TermsPath(bstack.LookupService), &doc)
	if err != nil || code != http.StatusOK {
		e.FeePreset = "free"
		return
	}
	prices := make(map[string]uint64)
	for _, cl := range doc.Classes {
		if cl.Satoshis > 0 {
			prices[cl.Class] = cl.Satoshis
		}
	}
	for k, v := range doc.Fees {
		if v > 0 {
			prices[k] = v
		}
	}
	for k, v := range doc.Prices {
		if v > 0 {
			prices[k] = v
		}
	}
	if len(prices) == 0 {
		e.FeePreset = "free"
		return
	}
	e.FeePreset = "termsroute"
	e.Fees = &HubFeeSummary{Prices: prices}
}

func (s *Service) recordCatalogHostHealth(e *HubCatalogEntry, state string) {
	if s.mem == nil || s.mem.DB() == nil || !e.Connected {
		return
	}
	if hErr := s.mem.DB().UpdateHostHealth(e.URL, state, time.Now().Unix()); hErr != nil {
		log.Printf("discovery: update catalog host health %s %s: %v", state, e.URL, hErr)
	}
}

// ConnectAllReachable probes all known overlay hosts in parallel and connects to every reachable
// host matching this node's BSV network.
func (s *Service) ConnectAllReachable(ctx context.Context) (connected []string, skipped []string, catalog []HubCatalogEntry) {
	if s == nil {
		return nil, nil, nil
	}
	probed := s.ProbeHubCatalog(ctx, true)
	for i := range probed {
		e := &probed[i]
		if !e.Reachable || e.NetworkMismatch {
			skipped = append(skipped, e.URL)
			continue
		}
		if s.mem != nil && s.mem.DB() != nil {
			if uErr := s.mem.DB().UpsertHost(store.HostRecord{
				URL:      e.URL,
				State:    "up",
				Source:   "joined",
				Blocked:  false,
				LastSeen: time.Now().Unix(),
			}); uErr != nil {
				log.Printf("discovery: upsert connected hub %s: %v", e.URL, uErr)
			}
		}
		e.Connected = true
		if e.Source == "blocked" {
			e.Source = "joined"
		}
		connected = append(connected, e.URL)
	}
	s.invalidateActiveHostsCache()
	cc := s.getCatalogCache()
	cc.mu.Lock()
	cc.entries = make([]HubCatalogEntry, len(probed))
	copy(cc.entries, probed)
	cc.at = time.Now()
	cc.mu.Unlock()
	return connected, skipped, probed
}
