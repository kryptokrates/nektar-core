package chain

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/lightwebinc/bcommon/headers"
)

// Canonical multi-vendor BSV Broadcaster / ARC public endpoints for Mainnet & Testnet failover.
const (
	DefaultBroadcasterMainnet     = "https://arcade-v2-us-1.bsvblockchain.tech"
	DefaultBroadcasterMainnetEU   = "https://arcade-eu-1.bsvblockchain.tech"
	DefaultBroadcasterGorillaPool = "https://arc.gorillapool.io"
	DefaultBroadcasterTAAL        = "https://arc.taal.com"
	DefaultBroadcasterTestnet     = "https://arcade-testnet-us-1.bsvblockchain.tech"
	DefaultBroadcasterTestnetEU   = "https://arcade-testnet-eu-1.bsvblockchain.tech"
)

// DefaultSettleSpec returns the default BSV Broadcaster settlement spec for network.
// Mainnet defaults to 3 live independent multi-vendor ARC settlers (BSVA US + BSVA EU + GorillaPool ARC)
// for zero-single-vendor outage failover and dynamic fee-quote consensus.
// (TAAL public arc.taal.com was retired with HTTP 410 Gone.)
func DefaultSettleSpec(network string) string {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "main", "mainnet":
		return "broadcaster:" + DefaultBroadcasterMainnet +
			",broadcaster:" + DefaultBroadcasterMainnetEU +
			",arc:" + DefaultBroadcasterGorillaPool
	case "testnet", "test":
		return "broadcaster:" + DefaultBroadcasterTestnet
	default:
		return ""
	}
}

// NormalizeSettleSpec expands single or comma-separated broadcaster:/arcade: shorthands to the
// multi-vendor ARC failover set on Mainnet and BSVA Testnet Broadcaster on Testnet.
func NormalizeSettleSpec(spec string) string {
	parts := splitSpecs(spec)
	if len(parts) == 0 {
		return ""
	}
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		switch {
		case s == "arcade:main", s == "broadcaster:main", s == "broadcaster:mainnet":
			out = append(out,
				"broadcaster:"+DefaultBroadcasterMainnet,
				"broadcaster:"+DefaultBroadcasterMainnetEU,
				"arc:"+DefaultBroadcasterGorillaPool,
			)
		case s == "arcade:test", s == "arcade:testnet", s == "broadcaster:test", s == "broadcaster:testnet":
			out = append(out, "broadcaster:"+DefaultBroadcasterTestnet)
		case strings.HasPrefix(s, "arcade:"):
			out = append(out, "broadcaster:"+strings.TrimPrefix(s, "arcade:"))
		default:
			out = append(out, s)
		}
	}
	return strings.Join(out, ",")
}

// DefaultSettleDepth returns the default confirmation depth for a network.
func DefaultSettleDepth(network string) int {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "main", "mainnet":
		return DefaultMainnetSettleDepth
	case "testnet", "test":
		return DefaultTestnetSettleDepth
	case "regtest":
		return DefaultRegtestSettleDepth
	default:
		return DefaultMemorySettleDepth
	}
}

// DefaultTestnetHeaderAnchor is Nektar's live public Testnet Hub Sovereign Header Store
// serving PoW-verifiable 80-byte headers over /v1/tip and /v1/root/{height} (~80ms, zero rate limit).
const DefaultTestnetHeaderAnchor = "https://testnet.nektar.run"

// DefaultHeaderSources returns the default comma-separated PoW header witnesses for network.
// Mainnet pairs 3 distinct-origin public PoW header services (BSV Association EU + US Arcade
// Chaintracks v2 + WhatsOnChain) for automatic 2-of-3 quorum with early slow-straggler
// cancellation; testnet pairs 3 distinct-origin witnesses (Arcade Testnet + Nektar Testnet
// Hub Sovereign Header Store + WhatsOnChain tie-breaker) so multi-agent hosts never hit WoC 429s.
func DefaultHeaderSources(network string) string {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "main", "mainnet":
		return "arcade:" + DefaultBroadcasterMainnetEU + ",arcade:" + DefaultBroadcasterMainnet + ",woc:main"
	case "testnet", "test":
		return "arcade:" + DefaultBroadcasterTestnet + ",anchor:" + DefaultTestnetHeaderAnchor + ",woc:test"
	case "regtest":
		return "native:http://127.0.0.1:8080"
	default:
		return ""
	}
}

// DefaultHubHeaderSources returns upstream-only PoW header witnesses for standalone Nektar Hubs
// so a Hub hosting its own HeaderStoreHandler never queries itself as an anchor witness.
func DefaultHubHeaderSources(network string) string {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "main", "mainnet":
		return "arcade:" + DefaultBroadcasterMainnetEU + ",arcade:" + DefaultBroadcasterMainnet + ",woc:main"
	case "testnet", "test":
		return "arcade:" + DefaultBroadcasterTestnetEU + ",arcade:" + DefaultBroadcasterTestnet + ",woc:test"
	case "regtest":
		return "native:http://127.0.0.1:8080"
	default:
		return ""
	}
}

// NormalizeSpecOrigin extracts the canonical "scheme://host[:port]" origin from a header, chain, or settle spec.
func NormalizeSpecOrigin(spec string) (string, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", errors.New("empty spec")
	}
	// Strip optional nodeapi method qualifier (tx=, proof=, spend=, known=).
	if m, rest, ok := strings.Cut(s, "="); ok && !strings.Contains(m, ":") {
		s = strings.TrimSpace(rest)
	}
	var rawURL string
	switch {
	case strings.HasPrefix(s, "woc:"):
		net := strings.TrimPrefix(s, "woc:")
		if net != "main" && net != "test" {
			return "", fmt.Errorf("invalid woc network %q", s)
		}
		rawURL = "https://api.whatsonchain.com"
	case s == "arcade:main", s == "broadcaster:main", s == "broadcaster:mainnet":
		rawURL = DefaultBroadcasterMainnet
	case s == "arcade:test", s == "arcade:testnet", s == "broadcaster:test", s == "broadcaster:testnet":
		rawURL = DefaultBroadcasterTestnet
	case strings.HasPrefix(s, "broadcaster:"):
		rawURL = strings.TrimPrefix(s, "broadcaster:")
	case strings.HasPrefix(s, "arcade:"):
		rawURL = strings.TrimPrefix(s, "arcade:")
	case strings.HasPrefix(s, "arc:"):
		rawURL = strings.TrimPrefix(s, "arc:")
	case strings.HasPrefix(s, "chaintracks:"):
		rawURL = strings.TrimPrefix(s, "chaintracks:")
	case strings.HasPrefix(s, "bhs:"):
		rawURL = strings.TrimPrefix(s, "bhs:")
	case strings.HasPrefix(s, "asset:"):
		rawURL = strings.TrimPrefix(s, "asset:")
	case strings.HasPrefix(s, "rpc:"):
		rawURL = strings.TrimPrefix(s, "rpc:")
	case strings.HasPrefix(s, "native:"):
		rawURL = strings.TrimPrefix(s, "native:")
	case strings.HasPrefix(s, "anchor:"):
		rawURL = strings.TrimPrefix(s, "anchor:")
	case strings.HasPrefix(s, "lane:"):
		rawURL = strings.TrimPrefix(s, "lane:")
	case strings.HasPrefix(s, "tcp:"):
		addr := strings.TrimPrefix(s, "tcp:")
		if addr == "" {
			return "", fmt.Errorf("invalid tcp spec %q", s)
		}
		return "tcp://" + strings.ToLower(addr), nil
	default:
		rawURL = s
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid origin URL in %q", spec)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port), nil
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]", nil
	}
	return scheme + "://" + host, nil
}

// ParseHeaderClient parses one header source spec, fixes bcommon/headers network & regtest native:
// handling, and sets the network's proof-of-work difficulty floor.
func ParseHeaderClient(network, singleSpec string, httpClient *http.Client) (*headers.Client, string, error) {
	netNorm := normalizeNetworkName(network)
	spec := strings.TrimSpace(singleSpec)
	if spec == "" {
		return nil, "", fmt.Errorf("chain: empty header source spec")
	}

	// Expand shorthand broadcaster:/arcade: main/test and strip explicit native: prefix (regtest only).
	isExplicitNative := false
	switch {
	case spec == "arcade:main", spec == "broadcaster:main", spec == "broadcaster:mainnet":
		spec = "arcade:" + DefaultBroadcasterMainnet
	case spec == "arcade:test", spec == "arcade:testnet", spec == "broadcaster:test", spec == "broadcaster:testnet":
		spec = "arcade:" + DefaultBroadcasterTestnet
	case strings.HasPrefix(spec, "broadcaster:"):
		spec = "arcade:" + strings.TrimPrefix(spec, "broadcaster:")
	case strings.HasPrefix(spec, "native:"):
		isExplicitNative = true
		spec = strings.TrimPrefix(spec, "native:")
	}

	hc, err := headers.NewSource(spec)
	if err != nil {
		return nil, "", fmt.Errorf("chain: header source %q: %w", singleSpec, err)
	}
	if err := configureHeaderClientNetwork(hc, netNorm, singleSpec, isExplicitNative); err != nil {
		return nil, "", err
	}
	if httpClient != nil {
		hc.HTTP = httpClient
	}
	origin, err := NormalizeSpecOrigin(singleSpec)
	if err != nil {
		return nil, "", err
	}
	return hc, origin, nil
}

func configureHeaderClientNetwork(hc *headers.Client, netNorm, singleSpec string, isExplicitNative bool) error {
	if hc.Kind == headers.Native || isExplicitNative {
		if netNorm == "main" || netNorm == "testnet" {
			return fmt.Errorf("%w: zero-PoW Native header source %q is forbidden on live network %q", ErrCircularHeaderAnchor, singleSpec, netNorm)
		}
		hc.Kind = headers.Native
		hc.Network = headers.Regtest
		hc.MinDifficulty = 0
		return nil
	}
	// Enforce network consistency for woc: specs and propagate target network onto chaintracks/bhs/arcade.
	if hc.Kind == headers.WhatsOnChain {
		if (netNorm == "main" && hc.Network != headers.Mainnet) || (netNorm == "testnet" && hc.Network != headers.Testnet) {
			return fmt.Errorf("chain: header source %q does not match network %q", singleSpec, netNorm)
		}
	}
	switch netNorm {
	case "main":
		hc.Network = headers.Mainnet
		hc.MinDifficulty = headers.MainnetMinDifficulty
	case "testnet":
		hc.Network = headers.Testnet
		hc.MinDifficulty = TestnetMinDifficulty
	default:
		hc.Network = headers.Regtest
		hc.MinDifficulty = 0
	}
	return nil
}

// ValidateHeaderIndependence enforces non-circular, multi-witness PoW header independence on live networks.
// It rejects single-source configs, Native zero-PoW sources, duplicate witness origins, and any config
// where a proof or settler origin can self-attest its own BUMPs without a disjoint header witness.
func ValidateHeaderIndependence(network, headerSpec, chainSpec, settleSpec string) error {
	netNorm := normalizeNetworkName(network)
	if netNorm == "memory" {
		return nil
	}
	parts := splitSpecs(headerSpec)
	if len(parts) == 0 {
		return fmt.Errorf("%w: no header sources configured for %s", ErrCircularHeaderAnchor, netNorm)
	}
	if netNorm == "regtest" {
		return validateRegtestHeaderSpecs(netNorm, parts)
	}

	// Live network (main / testnet): require distinct-origin PoW sources, zero Native sources.
	headerOrigins, hasLoopbackLane, err := collectLiveHeaderOrigins(netNorm, headerSpec, parts)
	if err != nil {
		return err
	}
	if netNorm != "main" && netNorm != "testnet" {
		return nil
	}
	if len(headerOrigins) < 2 {
		// 1BSV Paper 008 §4: a single co-located loopback BRC-135 overlay-bridge header lane
		// (`lane:http://127.0.0.1:9178`) is sovereign once locally verified against the network PoW floor.
		// Remote single-origin anchors/lanes MUST still fail closed with >=2 distinct witnesses.
		if len(headerOrigins) != 1 || !hasLoopbackLane {
			return fmt.Errorf("%w: live network %q requires >=2 independent distinct-origin PoW header witnesses (got %d from %q)",
				ErrCircularHeaderAnchor, netNorm, len(headerOrigins), headerSpec)
		}
	}
	// Verify every proof/settler origin has at least one strictly disjoint header witness on live networks.
	if err := checkDisjointWitnesses(headerOrigins, headerSpec, "chainSpec", chainSpec); err != nil {
		return err
	}
	return checkDisjointWitnesses(headerOrigins, headerSpec, "settleSpec", settleSpec)
}

func isLoopbackOrigin(origin string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateRegtestHeaderSpecs(netNorm string, parts []string) error {
	for _, p := range parts {
		if strings.HasPrefix(p, "anchor:") || strings.HasPrefix(p, "lane:") {
			if _, err := NormalizeSpecOrigin(p); err != nil {
				return fmt.Errorf("chain: header source %q: %w", p, err)
			}
			continue
		}
		if _, _, err := ParseHeaderClient(netNorm, p, nil); err != nil {
			return err
		}
	}
	return nil
}

func collectLiveHeaderOrigins(netNorm, headerSpec string, parts []string) (map[string]bool, bool, error) {
	headerOrigins := make(map[string]bool, len(parts))
	hasLoopbackLane := false
	for _, p := range parts {
		origin, isLoopLane, err := resolveLiveHeaderOrigin(netNorm, p)
		if err != nil {
			return nil, false, err
		}
		if headerOrigins[origin] {
			return nil, false, fmt.Errorf("%w: duplicate header witness origin %q in %q", ErrCircularHeaderAnchor, origin, headerSpec)
		}
		headerOrigins[origin] = true
		if isLoopLane {
			hasLoopbackLane = true
		}
	}
	return headerOrigins, hasLoopbackLane, nil
}

func resolveLiveHeaderOrigin(netNorm, spec string) (string, bool, error) {
	if strings.HasPrefix(spec, "lane:") {
		origin, err := NormalizeSpecOrigin(spec)
		if err != nil {
			return "", false, fmt.Errorf("chain: header source %q: %w", spec, err)
		}
		return origin, isLoopbackOrigin(origin), nil
	}
	if strings.HasPrefix(spec, "anchor:") {
		origin, err := NormalizeSpecOrigin(spec)
		if err != nil {
			return "", false, fmt.Errorf("chain: header source %q: %w", spec, err)
		}
		return origin, false, nil
	}
	hc, origin, err := ParseHeaderClient(netNorm, spec, nil)
	if err != nil {
		return "", false, err
	}
	if hc.Kind == headers.Native {
		return "", false, fmt.Errorf("%w: Native header source %q forbidden on %s", ErrCircularHeaderAnchor, spec, netNorm)
	}
	return origin, false, nil
}

func checkDisjointWitnesses(headerOrigins map[string]bool, headerSpec, label, spec string) error {
	for _, item := range splitSpecs(spec) {
		orig, err := NormalizeSpecOrigin(item)
		if err != nil {
			continue
		}
		if !hasDisjointOrigin(headerOrigins, orig) {
			return fmt.Errorf("%w: %s origin %q has zero disjoint header witnesses in %q",
				ErrCircularHeaderAnchor, label, orig, headerSpec)
		}
	}
	return nil
}

func hasDisjointOrigin(headerOrigins map[string]bool, orig string) bool {
	for hOrig := range headerOrigins {
		if hOrig != orig {
			return true
		}
	}
	return false
}

func normalizeNetworkName(network string) string {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "main", "mainnet":
		return "main"
	case "test", "testnet":
		return "testnet"
	case "regtest":
		return "regtest"
	default:
		return "memory"
	}
}

func splitSpecs(spec string) []string {
	var out []string
	for part := range strings.SplitSeq(spec, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
