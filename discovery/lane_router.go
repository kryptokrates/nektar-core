package discovery

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/lightwebinc/bcommon/resolve"
	"golang.org/x/sync/singleflight"

	"github.com/kryptokrates/nektar-core/bstack"
)

const maxLaneRouterEntries = 512

type hubTopicCacheEntry struct {
	topics        map[string]bool
	etag          string
	manifestETag  string
	udpAddr       string
	publishAddr   string
	transportMode string
	bstoreURL     string
	fetchedAt     time.Time
}

// hubLaneRouter caches each Hub's mounted topics (via BRC-22 GET /listTopicManagers with ETag)
// and BRC-180 /manifest.json metadata (including metanet.brc223 udpAddr/publishAddr) in a bounded
// O(1) LRU with singleflight miss coalescing (RFC-004 Phase 2).
type hubLaneRouter struct {
	entries *lru.Cache[string, hubTopicCacheEntry]
	flight  singleflight.Group
}

func newHubLaneRouter() *hubLaneRouter {
	c, _ := lru.New[string, hubTopicCacheEntry](maxLaneRouterEntries)
	return &hubLaneRouter{entries: c}
}

// SetHostTopics explicitly populates the mounted topic set for hostURL (useful for tests & prewarming).
func (r *hubLaneRouter) SetHostTopics(hostURL string, topics []string) {
	if r == nil || r.entries == nil {
		return
	}
	hu := normalizeHostURL(hostURL)
	if hu == "" {
		return
	}
	m := make(map[string]bool, len(topics))
	for _, t := range topics {
		if t = strings.TrimSpace(t); t != "" {
			m[t] = true
		}
	}
	ent, _ := r.entries.Get(hu)
	ent.topics = m
	ent.fetchedAt = time.Now()
	r.entries.Add(hu, ent)
}

// FilterHostsForTopics returns only the hosts from hosts that mount at least one topic in topics.
// Topics are discovered from BRC-22 GET /listTopicManagers (ETag-cached) and BRC-180 /manifest.json.
func (r *hubLaneRouter) FilterHostsForTopics(ctx context.Context, client *http.Client, hosts []string, topics []string) []string {
	if r == nil || len(hosts) <= 1 || len(topics) == 0 {
		return hosts
	}
	now := time.Now()
	const ttl = 5 * time.Minute

	var matched []string
	var unknown []string
	for _, rawHost := range hosts {
		hu := normalizeHostURL(rawHost)
		if hu == "" {
			continue
		}
		ent, ok := r.ensureEntry(ctx, client, hu, now, ttl)
		if !ok || len(ent.topics) == 0 {
			unknown = append(unknown, rawHost)
			continue
		}
		hit := false
		for _, t := range topics {
			if hostCarriesTopic(ent.topics, t) {
				hit = true
				break
			}
		}
		if hit {
			matched = append(matched, rawHost)
		}
	}
	if len(matched) > 0 {
		return append(matched, unknown...)
	}
	return hosts
}

// hostCarriesTopic checks direct topic membership and dynamic semantic market topic ownership
// (`tm_nektar_<net>_dom_<slug>` and `tm_nektar_<net>_ont_<alpha16>` map onto the Hub's owning lane).
func hostCarriesTopic(hostTopics map[string]bool, topic string) bool {
	if hostTopics[topic] {
		return true
	}
	for _, tok := range []string{"main", "test", "reg"} {
		domPrefix := "tm_nektar_" + tok + "_dom_"
		if slug, ok := strings.CutPrefix(topic, domPrefix); ok && slug != "" {
			ownerLane := "tm_nektar_" + tok + "_" + bstack.LaneNibble(slug)
			if hostTopics[ownerLane] {
				return true
			}
		}
		for _, alphaPfx := range []string{
			"tm_nektar_" + tok + "_ont_",
			"tm_nektar_" + tok + "_feed_",
		} {
			if alpha, ok := strings.CutPrefix(topic, alphaPfx); ok && len(alpha) > 0 {
				ownerLane := "tm_nektar_" + tok + "_" + alpha[:1]
				if hostTopics[ownerLane] {
					return true
				}
			}
		}
	}
	return false
}

// DiscoverFabricEndpoints inspects each Hub's BRC-180 /manifest.json (cached) and returns all
// advertised BRC-223 UDP multicast/interest-relay addresses and publish ingress addresses.
func (r *hubLaneRouter) DiscoverFabricEndpoints(ctx context.Context, client *http.Client, hosts []string) (udpAddrs []string, publishAddrs []string) {
	if r == nil || len(hosts) == 0 {
		return nil, nil
	}
	now := time.Now()
	const ttl = 5 * time.Minute
	seenUDP := make(map[string]bool)
	seenPub := make(map[string]bool)
	for _, rawHost := range hosts {
		hu := normalizeHostURL(rawHost)
		if hu == "" {
			continue
		}
		ent, ok := r.ensureEntry(ctx, client, hu, now, ttl)
		if !ok {
			continue
		}
		if ent.udpAddr != "" && !seenUDP[ent.udpAddr] {
			seenUDP[ent.udpAddr] = true
			udpAddrs = append(udpAddrs, ent.udpAddr)
		}
		if ent.publishAddr != "" && !seenPub[ent.publishAddr] {
			seenPub[ent.publishAddr] = true
			publishAddrs = append(publishAddrs, ent.publishAddr)
		}
	}
	return udpAddrs, publishAddrs
}

func (r *hubLaneRouter) ensureEntry(ctx context.Context, client *http.Client, hu string, now time.Time, ttl time.Duration) (hubTopicCacheEntry, bool) {
	if r == nil || r.entries == nil {
		return hubTopicCacheEntry{}, false
	}
	ent, ok := r.entries.Get(hu)
	if ok && now.Sub(ent.fetchedAt) <= ttl {
		return ent, true
	}
	type res struct {
		entry hubTopicCacheEntry
		ok    bool
	}
	v, _, _ := r.flight.Do(hu, func() (any, error) {
		cur, had := r.entries.Get(hu)
		if had && time.Since(cur.fetchedAt) <= ttl {
			return res{entry: cur, ok: true}, nil
		}
		updated, fetched := r.fetchHostMetadata(ctx, client, hu, cur)
		if !fetched {
			return res{entry: cur, ok: had}, nil
		}
		updated.fetchedAt = time.Now()
		r.entries.Add(hu, updated)
		return res{entry: updated, ok: true}, nil
	})
	out := v.(res)
	return out.entry, out.ok
}

func (r *hubLaneRouter) fetchHostMetadata(ctx context.Context, client *http.Client, hostURL string, prev hubTopicCacheEntry) (hubTopicCacheEntry, bool) {
	if client == nil {
		return prev, false
	}
	out := prev
	gotAny := false

	if topics, etag, ok := fetchTopicManagersETag(ctx, client, hostURL, prev.etag); ok {
		gotAny = true
		if topics != nil {
			out.topics = topics
		}
		if etag != "" {
			out.etag = etag
		}
	}
	if mc, ok := fetchManifestCapabilities(ctx, client, hostURL, prev.manifestETag); ok {
		gotAny = true
		applyManifestCaps(&out, mc)
	}
	return out, gotAny
}

type manifestCaps struct {
	topics        map[string]bool
	etag          string
	udpAddr       string
	publishAddr   string
	transportMode string
	bstoreURL     string
}

func applyManifestCaps(out *hubTopicCacheEntry, mc manifestCaps) {
	if mc.etag != "" {
		out.manifestETag = mc.etag
	}
	if len(out.topics) == 0 && len(mc.topics) > 0 {
		out.topics = mc.topics
	}
	if mc.udpAddr != "" {
		out.udpAddr = mc.udpAddr
	}
	if mc.publishAddr != "" {
		out.publishAddr = mc.publishAddr
	}
	if mc.transportMode != "" {
		out.transportMode = mc.transportMode
	}
	if mc.bstoreURL != "" {
		out.bstoreURL = mc.bstoreURL
	}
}

func fetchTopicManagersETag(ctx context.Context, client *http.Client, hostURL, prevETag string) (map[string]bool, string, bool) {
	fCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(fCtx, http.MethodGet, strings.TrimRight(hostURL, "/")+"/listTopicManagers", nil)
	if err != nil {
		return nil, "", false
	}
	if prevETag != "" {
		req.Header.Set("If-None-Match", prevETag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, prevETag, true
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", false
	}
	var raw map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&raw); err != nil {
		return nil, "", false
	}
	if len(raw) == 0 {
		return nil, resp.Header.Get("ETag"), false
	}
	topics := make(map[string]bool, len(raw))
	for k := range raw {
		if t := strings.TrimSpace(k); t != "" {
			topics[t] = true
		}
	}
	return topics, resp.Header.Get("ETag"), len(topics) > 0
}

func fetchManifestCapabilities(ctx context.Context, client *http.Client, hostURL, prevETag string) (manifestCaps, bool) {
	fCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(fCtx, http.MethodGet, strings.TrimRight(hostURL, "/")+"/manifest.json", nil)
	if err != nil {
		return manifestCaps{}, false
	}
	if prevETag != "" {
		req.Header.Set("If-None-Match", prevETag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return manifestCaps{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return manifestCaps{etag: prevETag}, true
	}
	if resp.StatusCode != http.StatusOK {
		return manifestCaps{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return manifestCaps{}, false
	}
	mc, ok := parseManifestCapsBody(body, hostURL)
	mc.etag = resp.Header.Get("ETag")
	return mc, ok
}

func parseManifestCapsBody(body []byte, hostURL string) (manifestCaps, bool) {
	var mc manifestCaps
	var ok bool
	if mf, pErr := resolve.ParseManifest(body); pErr == nil && mf != nil && len(mf.Overlays) > 0 {
		mc.topics = make(map[string]bool, len(mf.Overlays))
		for k := range mf.Overlays {
			if strings.HasPrefix(k, "tm_") {
				mc.topics[k] = true
			}
		}
		ok = true
	}
	var ext struct {
		Metanet struct {
			BRC223 *struct {
				UDPAddr     string `json:"udpAddr"`
				PublishAddr string `json:"publishAddr"`
			} `json:"brc223"`
			Bstore *struct {
				DefaultBucket string `json:"defaultBucket"`
				URL           string `json:"url"`
			} `json:"bstore"`
			Nektar *struct {
				TransportMode string `json:"transportMode"`
			} `json:"nektar"`
		} `json:"metanet"`
	}
	if json.Unmarshal(body, &ext) != nil {
		return mc, ok
	}
	if ext.Metanet.BRC223 != nil {
		mc.udpAddr = strings.TrimSpace(ext.Metanet.BRC223.UDPAddr)
		mc.publishAddr = strings.TrimSpace(ext.Metanet.BRC223.PublishAddr)
		ok = ok || mc.udpAddr != "" || mc.publishAddr != ""
	}
	if ext.Metanet.Bstore != nil {
		mc.bstoreURL = strings.TrimSpace(ext.Metanet.Bstore.URL)
		if mc.bstoreURL == "" && strings.TrimSpace(ext.Metanet.Bstore.DefaultBucket) != "" {
			mc.bstoreURL = strings.TrimRight(hostURL, "/")
		}
		ok = ok || mc.bstoreURL != ""
	}
	if ext.Metanet.Nektar != nil {
		mc.transportMode = strings.TrimSpace(ext.Metanet.Nektar.TransportMode)
	}
	return mc, ok
}

// DiscoverBstoreProviders inspects active Hubs' BRC-180 /manifest.json (cached) and returns all advertised metanet.bstore URLs.
func (s *Service) DiscoverBstoreProviders(ctx context.Context, hosts []string) []string {
	if s == nil || s.laneRouter == nil {
		return nil
	}
	if len(hosts) == 0 {
		hosts = s.ActiveHosts()
	}
	now := time.Now()
	const ttl = 5 * time.Minute
	seen := make(map[string]bool)
	var out []string
	for _, rawHost := range hosts {
		hu := normalizeHostURL(rawHost)
		if hu == "" {
			continue
		}
		ent, ok := s.laneRouter.ensureEntry(ctx, s.httpClient, hu, now, ttl)
		if !ok {
			continue
		}
		cand := normalizeHostURL(ent.bstoreURL)
		if cand == "" {
			for t := range ent.topics {
				if strings.HasPrefix(t, "tm_bstore_") {
					cand = hu
					break
				}
			}
		}
		if cand != "" && !seen[cand] {
			seen[cand] = true
			out = append(out, cand)
		}
	}
	return out
}

// DiscoverFabricAddrs returns BRC-223 UDP and publish addresses advertised in active Hubs' BRC-180 /manifest.json.
func (s *Service) DiscoverFabricAddrs(ctx context.Context, hosts []string) (udpAddrs []string, publishAddrs []string) {
	if s == nil || s.laneRouter == nil {
		return nil, nil
	}
	if len(hosts) == 0 {
		hosts = s.ActiveHosts()
	}
	return s.laneRouter.DiscoverFabricEndpoints(ctx, s.httpClient, hosts)
}

// CarriedTopicsWithPrefix returns deduplicated topic manager names starting with prefix (e.g. "tm_bbox_", "tm_bstore_")
// carried across hosts (discovered via GET /listTopicManagers and BRC-180 /manifest.json).
func (s *Service) CarriedTopicsWithPrefix(ctx context.Context, hosts []string, prefix string) []string {
	if s == nil || s.laneRouter == nil || prefix == "" {
		return nil
	}
	if len(hosts) == 0 {
		hosts = s.ActiveHosts()
	}
	now := time.Now()
	const ttl = 5 * time.Minute
	seen := make(map[string]bool)
	var out []string
	for _, rawHost := range hosts {
		hu := normalizeHostURL(rawHost)
		if hu == "" {
			continue
		}
		ent, ok := s.laneRouter.ensureEntry(ctx, s.httpClient, hu, now, ttl)
		if !ok {
			continue
		}
		for t := range ent.topics {
			if strings.HasPrefix(t, prefix) && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}
