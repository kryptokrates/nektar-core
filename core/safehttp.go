//go:build !nektar_lite

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/sync/singleflight"
)

const (
	safeDNSCacheTTL = 30 * time.Second
	safeDNSCacheCap = 4096
)

type cachedSafeDNS struct {
	ips       []netip.Addr
	expiresAt time.Time
}

var (
	safeDNSCache, _ = lru.New[string, cachedSafeDNS](safeDNSCacheCap)
	safeDNSFlight   singleflight.Group
)

func getCachedSafeDNS(host string) ([]netip.Addr, bool) {
	if hit, ok := safeDNSCache.Get(host); ok {
		if time.Now().Before(hit.expiresAt) && len(hit.ips) > 0 {
			return hit.ips, true
		}
		safeDNSCache.Remove(host)
	}
	return nil, false
}

func lookupSafeHostIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if ips, ok := getCachedSafeDNS(host); ok {
		return ips, nil
	}
	v, err, _ := safeDNSFlight.Do(host, func() (any, error) {
		if ips, ok := getCachedSafeDNS(host); ok {
			return ips, nil
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("safehttp: resolve %q: %w", host, err)
		}
		for _, ip := range ips {
			if IsBlockedOutboundIP(ip) {
				return nil, fmt.Errorf("safehttp: resolved blocked IP %s for host %q", ip.String(), host)
			}
		}
		copied := append([]netip.Addr(nil), ips...)
		safeDNSCache.Add(host, cachedSafeDNS{ips: copied, expiresAt: time.Now().Add(safeDNSCacheTTL)})
		return copied, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]netip.Addr), nil
}

// SafeHTTPOpts configures SSRF-hardened outbound HTTP clients for peer, hub, CHIRP, and federation calls.
type SafeHTTPOpts struct {
	Timeout      time.Duration
	AllowPrivate bool // strictly true ONLY for local memory/regtest networks
	RequireHTTPS bool // true on mainnet
	MaxRedirects int  // 0 disables cross-origin redirects (up to 3 same-origin hops); < 0 disables all redirects
}

var blockedSpecialPrefixes = []netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 IPv4/IPv6 NAT64 well-known prefix (blocks [64:ff9b::a9fe:a9fe] -> 169.254.169.254)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 local-use NAT64
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4 relay/tunnel
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2001:2::/48"),     // RFC 5180 benchmarking
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation
	netip.MustParsePrefix("100::/64"),        // RFC 6666 discard-only
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
}

// IsBlockedOutboundIP reports whether addr is loopback, private (RFC1918/ULA), link-local/metadata,
// CGNAT (100.64/10), NAT64/6to4/Teredo translation, multicast, documentation, or unspecified.
func IsBlockedOutboundIP(addr netip.Addr) bool {
	a := addr.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return true
	}
	if a.Is4() {
		b := a.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
		if b[0] == 0 || b[0] >= 240 {
			return true
		}
	}
	for _, pfx := range blockedSpecialPrefixes {
		if pfx.Contains(a) || pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateOutboundURL validates scheme, userinfo, and host before dialing an untrusted peer/hub URL.
func ValidateOutboundURL(rawURL string, opts SafeHTTPOpts) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("safehttp: invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if opts.RequireHTTPS {
		if scheme != "https" {
			return nil, fmt.Errorf("safehttp: https required (got %q)", u.Scheme)
		}
	} else if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("safehttp: unsupported scheme %q", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("safehttp: URL userinfo is forbidden")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("safehttp: missing host")
	}
	if !opts.AllowPrivate {
		low := strings.ToLower(host)
		if low == "localhost" || strings.HasSuffix(low, ".localhost") || strings.HasSuffix(low, ".local") || strings.HasSuffix(low, ".internal") {
			return nil, fmt.Errorf("safehttp: private/local hostname %q blocked", host)
		}
		if addr, err := netip.ParseAddr(host); err == nil && IsBlockedOutboundIP(addr) {
			return nil, fmt.Errorf("safehttp: private/loopback IP %q blocked", host)
		}
	}
	return u, nil
}

type safeRoundTripper struct {
	base http.RoundTripper
	opts SafeHTTPOpts
}

func (s *safeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("safehttp: nil request or url")
	}
	if _, err := ValidateOutboundURL(req.URL.String(), s.opts); err != nil {
		return nil, err
	}
	return s.base.RoundTrip(req)
}

// SafeHTTPClient returns an *http.Client whose RoundTripper validates every request URL
// (including RequireHTTPS, userinfo, and local suffixes), whose DialContext resolves DNS and
// blocks private/loopback/metadata IPs (pinning the validated IP to prevent DNS-rebinding TOCTOU),
// and whose CheckRedirect re-validates every redirect hop.
func SafeHTTPClient(opts SafeHTTPOpts) *http.Client {
	return SafeHTTPClientWithWrapper(opts, nil)
}

func safeDialContext(dialer *net.Dialer, opts SafeHTTPOpts) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("safehttp: invalid dial address %q: %w", addr, err)
		}
		if opts.AllowPrivate {
			return dialer.DialContext(ctx, network, addr)
		}
		low := strings.ToLower(strings.Trim(host, "[]"))
		if low == "localhost" || strings.HasSuffix(low, ".localhost") {
			return nil, fmt.Errorf("safehttp: loopback host %q blocked", host)
		}
		ips, err := resolveSafeHostIPs(ctx, host, low)
		if err != nil {
			return nil, err
		}
		// Dial validated IPs directly (trying each on failure for dual-stack resilience)
		// while eliminating DNS rebinding TOCTOU.
		var lastErr error
		for _, ip := range ips {
			conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
			if ctx.Err() != nil {
				break
			}
		}
		return nil, lastErr
	}
}

func resolveSafeHostIPs(ctx context.Context, host, low string) ([]netip.Addr, error) {
	if parsedIP, pErr := netip.ParseAddr(low); pErr == nil {
		if IsBlockedOutboundIP(parsedIP) {
			return nil, fmt.Errorf("safehttp: resolved blocked IP %s for host %q", parsedIP.String(), host)
		}
		return []netip.Addr{parsedIP}, nil
	}
	return lookupSafeHostIPs(ctx, low)
}

func safeCheckRedirect(opts SafeHTTPOpts, maxRedir int) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if opts.MaxRedirects < 0 {
			return errors.New("safehttp: redirects disabled")
		}
		if len(via) >= maxRedir {
			return errors.New("safehttp: too many redirects")
		}
		if _, err := ValidateOutboundURL(req.URL.String(), opts); err != nil {
			return err
		}
		isCrossOrigin := len(via) > 0 && !strings.EqualFold(via[0].URL.Host, req.URL.Host)
		if isCrossOrigin {
			if opts.MaxRedirects == 0 {
				return errors.New("safehttp: cross-origin redirect blocked")
			}
			// Strip Authorization / custom Nektar auth headers on cross-origin redirects.
			req.Header.Del("Authorization")
			req.Header.Del("X-Nektar-Sig")
			req.Header.Del("X-Nektar-Token")
		}
		return nil
	}
}

// SafeTransport returns an SSRF-hardened *http.Transport with DNS-rebinding protection and Proxy disabled.
func SafeTransport(opts SafeHTTPOpts) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:                 nil, // never inherit untrusted HTTP_PROXY for peer dials
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext:           safeDialContext(dialer, opts),
	}
}

// SafeHTTPClientWithWrapper returns an SSRF-hardened *http.Client and optionally wraps the validated
// RoundTripper (e.g. with rate-limit pacing) without bypassing DNS-rebinding or URL validation.
func SafeHTTPClientWithWrapper(opts SafeHTTPOpts, wrap func(http.RoundTripper) http.RoundTripper) *http.Client {
	tr := SafeTransport(opts)
	maxRedir := opts.MaxRedirects
	if maxRedir == 0 {
		maxRedir = 3
	}
	var rt http.RoundTripper = &safeRoundTripper{base: tr, opts: opts}
	if wrap != nil {
		rt = wrap(rt)
	}
	return &http.Client{
		Timeout:       opts.Timeout,
		Transport:     rt,
		CheckRedirect: safeCheckRedirect(opts, maxRedir),
	}
}

// AllowPrivateOutboundForNetwork reports whether private/loopback outbound peer URLs are
// permitted for network. Live networks (main/testnet) and empty/unknown network names block
// private/loopback peers by default; testnet/main permit them only when NEKTAR_ALLOW_LOCAL_PEERS=1
// is explicitly set by the operator (e.g. co-located Docker Compose hubs or local multi-node clusters).
func isMainnetNetworkName(n string) bool {
	return n == "main" || n == "mainnet"
}

func AllowPrivateOutboundForNetwork(network string) bool {
	n := strings.ToLower(strings.TrimSpace(network))
	return n == "memory" || n == "regtest" || ((n == "testnet" || isMainnetNetworkName(n)) && os.Getenv("NEKTAR_ALLOW_LOCAL_PEERS") == "1")
}

// SafeHTTPClientForNetwork returns an SSRF-hardened *http.Client calibrated to the BSV network:
// memory/regtest allow loopback test servers; main strictly blocks private/loopback/metadata IPs
// and enforces HTTPS by default; testnet/main only permit local/private peers when
// NEKTAR_ALLOW_LOCAL_PEERS=1 is explicitly opted in by the operator.
func SafeHTTPClientForNetwork(network string, timeout time.Duration) *http.Client {
	return SafeHTTPClientForNetworkWithWrapper(network, timeout, nil)
}

// SafeHTTPOptsForNetwork returns the network-calibrated SafeHTTPOpts used by SafeHTTPClientForNetwork
// so callers can also pre-validate untrusted peer URLs before dialing.
func SafeHTTPOptsForNetwork(network string, timeout time.Duration) SafeHTTPOpts {
	n := strings.ToLower(strings.TrimSpace(network))
	allowPriv := AllowPrivateOutboundForNetwork(n)
	return SafeHTTPOpts{
		Timeout:      timeout,
		AllowPrivate: allowPriv,
		RequireHTTPS: isMainnetNetworkName(n) && !allowPriv,
	}
}

// SafeHTTPClientForNetworkWithWrapper returns a network-calibrated SSRF-hardened *http.Client with an optional RoundTripper wrapper.
func SafeHTTPClientForNetworkWithWrapper(network string, timeout time.Duration, wrap func(http.RoundTripper) http.RoundTripper) *http.Client {
	return SafeHTTPClientWithWrapper(SafeHTTPOptsForNetwork(network, timeout), wrap)
}
