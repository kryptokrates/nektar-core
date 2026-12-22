package discovery

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	relayPolicyCacheSize = 256
	relayPolicyCacheTTL  = 30 * time.Second
	maxRelayBFSNodes     = 12
)

// HubRelayDescriptor mirrors an Overlay Hub's `GET /.well-known/nektar/relay` policy document.
type HubRelayDescriptor struct {
	HubPubKey       string   `json:"hubPubKey"`
	HubPKHHex       string   `json:"hubPkhHex"`
	MinRelayFeeSats uint64   `json:"minRelayFeeSats"`
	Fastlane        bool     `json:"fastlane,omitempty"`
	Peers           []string `json:"peers,omitempty"`
}

// HubRelayHopQuote describes one paid Overlay Hub hop discovered along the relay graph.
type HubRelayHopQuote struct {
	URL             string
	HubPubKey       string
	HubPKH          []byte
	MinRelayFeeSats uint64
}

type cachedRelayDesc struct {
	desc      HubRelayDescriptor
	expiresAt time.Time
}

func newRelayPolicyCache() *lru.Cache[string, cachedRelayDesc] {
	c, _ := lru.New[string, cachedRelayDesc](relayPolicyCacheSize)
	return c
}

// FetchHubRelayDescriptor retrieves (and caches for 30s) a Hub's `GET /.well-known/nektar/relay` policy.
// Legacy or free Hubs that return 404 are cached as 0-sat free relays.
func (s *Service) FetchHubRelayDescriptor(ctx context.Context, hubURL string) (HubRelayDescriptor, error) {
	u := normalizeHostURL(hubURL)
	if u == "" {
		return HubRelayDescriptor{}, nil
	}
	if s.relayCache != nil {
		if hit, ok := s.relayCache.Get(u); ok && time.Now().Before(hit.expiresAt) {
			return hit.desc, nil
		}
	}
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var desc HubRelayDescriptor
	code, err := s.getJSON(pCtx, u+"/.well-known/nektar/relay", &desc)
	if err != nil {
		return HubRelayDescriptor{}, err
	}
	if code != http.StatusOK {
		desc = HubRelayDescriptor{}
	}
	if s.relayCache != nil {
		s.relayCache.Add(u, cachedRelayDesc{
			desc:      desc,
			expiresAt: time.Now().Add(relayPolicyCacheTTL),
		})
	}
	return desc, nil
}

// ProbeHubRelayRoute performs a bounded BFS (up to maxHops, max 12 nodes) starting from seedHosts
// over `GET /.well-known/nektar/relay` and returns every paid Hub hop (`MinRelayFeeSats > 0`)
// deduplicated by 20-byte HubPKH. On free Hub clusters, it returns nil.
func (s *Service) ProbeHubRelayRoute(ctx context.Context, seedHosts []string, maxHops int) []HubRelayHopQuote {
	if s == nil {
		return nil
	}
	if maxHops <= 0 {
		maxHops = 4
	}
	type bfsNode struct {
		url   string
		depth int
	}
	var queue []bfsNode
	visitedURL := make(map[string]bool, maxRelayBFSNodes)
	for _, raw := range normalizeHosts(seedHosts) {
		if raw != "" && !visitedURL[raw] {
			visitedURL[raw] = true
			queue = append(queue, bfsNode{url: raw, depth: 0})
		}
	}

	seenPKH := make(map[string]bool)
	var paid []HubRelayHopQuote
	for len(queue) > 0 && len(visitedURL) <= maxRelayBFSNodes {
		cur := queue[0]
		queue = queue[1:]
		desc, err := s.FetchHubRelayDescriptor(ctx, cur.url)
		if err != nil {
			continue
		}
		pkhHex := strings.ToLower(strings.TrimSpace(desc.HubPKHHex))
		if desc.MinRelayFeeSats > 0 && len(pkhHex) == 40 && !seenPKH[pkhHex] {
			if pkhBytes, dErr := hex.DecodeString(pkhHex); dErr == nil && len(pkhBytes) == 20 {
				seenPKH[pkhHex] = true
				paid = append(paid, HubRelayHopQuote{
					URL:             cur.url,
					HubPubKey:       strings.ToLower(strings.TrimSpace(desc.HubPubKey)),
					HubPKH:          pkhBytes,
					MinRelayFeeSats: desc.MinRelayFeeSats,
				})
			}
		}
		if cur.depth+1 < maxHops {
			for _, peerURL := range normalizeHosts(desc.Peers) {
				if peerURL != "" && !visitedURL[peerURL] && len(visitedURL) < maxRelayBFSNodes {
					visitedURL[peerURL] = true
					queue = append(queue, bfsNode{url: peerURL, depth: cur.depth + 1})
				}
			}
		}
	}
	return paid
}

// ApproveRelayFee checks operator HubFeePolicy before locking sender satoshis into NektarRelayBounty.
func (s *Service) ApproveRelayFee(action string, sats uint64) error {
	if s == nil || sats == 0 {
		return nil
	}
	s.mu.RLock()
	approver := s.feeApprover
	s.mu.RUnlock()
	if approver == nil {
		return errors.New("discovery: paid relay fee blocked (no HubFeePolicy configured)")
	}
	return approver(action, sats)
}

// RecordRelayFee records funded NektarRelayBounty satoshis against operator HubFeePolicy.
func (s *Service) RecordRelayFee(sats uint64) {
	if s == nil || sats == 0 {
		return
	}
	s.mu.RLock()
	recorder := s.feeRecorder
	s.mu.RUnlock()
	if recorder != nil {
		recorder(sats)
	}
}
