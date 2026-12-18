//go:build !nektar_lite

package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
)

var (
	bootSaltOnce sync.Once
	bootHMACSalt [32]byte
)

// ProcessHMACSalt returns a per-process CSPRNG 32-byte salt used to hash client IP prefixes
// in in-memory rate-limit maps so raw client IPv4/IPv6 addresses are never retained in RAM.
func ProcessHMACSalt() [32]byte {
	bootSaltOnce.Do(func() {
		_, _ = rand.Read(bootHMACSalt[:])
	})
	return bootHMACSalt
}

var proxyForwardingHeaders = []string{
	"X-Forwarded-For",
	"Forwarded",
	"X-Real-IP",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"Cf-Connecting-Ip",
	"True-Client-Ip",
}

// HasProxyForwardingHeaders reports whether r carries any reverse-proxy forwarding header.
func HasProxyForwardingHeaders(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, hdr := range proxyForwardingHeaders {
		if strings.TrimSpace(r.Header.Get(hdr)) != "" {
			return true
		}
	}
	return false
}

// IsLoopbackHostString reports whether hostPort ("127.0.0.1:18420", "[::1]:80", "localhost") targets loopback.
func IsLoopbackHostString(hostPort string) bool {
	h := strings.TrimSpace(hostPort)
	if h == "" {
		return false
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// IsLoopbackEndpointURL verifies that rawURL uses http/https and targets a strict loopback host
// before local CLI / MCP bridges transmit bearer tokens read from daemon.json.
func IsLoopbackEndpointURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if u.User != nil {
		return false
	}
	return IsLoopbackHostString(u.Host)
}

// IsStrictDirectLoopback reports whether r arrived directly over a local loopback socket WITHOUT
// passing through a reverse proxy (Caddy/Nginx/Cloudflare) or browser cross-site navigation.
func IsStrictDirectLoopback(r *http.Request) bool {
	if r == nil {
		return false
	}
	if !IsLoopbackHostString(r.RemoteAddr) {
		return false
	}
	if HasProxyForwardingHeaders(r) {
		return false
	}
	for _, hdr := range []string{"Origin", "Referer", "Sec-Fetch-Site"} {
		if strings.TrimSpace(r.Header.Get(hdr)) != "" {
			return false
		}
	}
	if h := strings.TrimSpace(r.Host); h != "" && !IsLoopbackHostString(h) && !strings.EqualFold(h, "example.com") {
		return false
	}
	return true
}

// ParseTrustedProxies parses comma-separated CIDRs or single IPs (e.g. "127.0.0.0/8,::1/128,172.18.0.0/16").
func ParseTrustedProxies(spec string) []netip.Prefix {
	var out []netip.Prefix
	for part := range strings.SplitSeq(spec, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pfx.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(p); err == nil {
			bits := 128
			a := addr.Unmap()
			if a.Is4() {
				bits = 32
			}
			if pfx, pErr := a.Prefix(bits); pErr == nil {
				out = append(out, pfx)
			}
		}
	}
	return out
}

// TrustedProxiesFromEnv resolves trusted proxy CIDRs from NEKTAR_TRUSTED_PROXIES (or loopback-only when NEKTAR_TRUST_PROXY=1).
func TrustedProxiesFromEnv() []netip.Prefix {
	if raw := strings.TrimSpace(os.Getenv("NEKTAR_TRUSTED_PROXIES")); raw != "" {
		return ParseTrustedProxies(raw)
	}
	if strings.TrimSpace(os.Getenv("NEKTAR_TRUST_PROXY")) == "1" {
		return ParseTrustedProxies("127.0.0.0/8,::1/128")
	}
	return nil
}

func isTrustedProxyAddr(addr netip.Addr, trusted []netip.Prefix) bool {
	if !addr.IsValid() || len(trusted) == 0 {
		return false
	}
	a := addr.Unmap()
	for _, pfx := range trusted {
		if pfx.Contains(a) || pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func parseRemoteAddrIP(remoteAddr string) (netip.Addr, bool) {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// ExtractTrustedClientAddr extracts the real client IP using right-to-left X-Forwarded-For walking
// ONLY when r.RemoteAddr belongs to trustedProxies (defeating leftmost X-Forwarded-For spoofing).
func ExtractTrustedClientAddr(r *http.Request, trustedProxies []netip.Prefix) (netip.Addr, bool) {
	if r == nil {
		return netip.Addr{}, false
	}
	remoteIP, ok := parseRemoteAddrIP(r.RemoteAddr)
	if !ok {
		return netip.Addr{}, false
	}
	if !isTrustedProxyAddr(remoteIP, trustedProxies) {
		return remoteIP, true
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		var lastValid netip.Addr
		for _, part := range slices.Backward(parts) {
			cand, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(part), "[]"))
			if err != nil {
				continue
			}
			u := cand.Unmap()
			lastValid = u
			if !isTrustedProxyAddr(u, trustedProxies) {
				return u, true
			}
		}
		if lastValid.IsValid() {
			return lastValid, true
		}
	}
	if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
		if cand, err := netip.ParseAddr(strings.Trim(xrip, "[]")); err == nil {
			return cand.Unmap(), true
		}
	}
	return remoteIP, true
}

func hmacPrefixTag(salt [32]byte, domain, canonical string) string {
	mac := hmac.New(sha256.New, salt[:])
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(canonical))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// ClientRateKey computes a GDPR-safe keyed HMAC bucket identifier (IPv4 /32, IPv6 /64) for burst rate limiting.
func ClientRateKey(r *http.Request, trustedProxies []netip.Prefix, salt [32]byte) string {
	addr, ok := ExtractTrustedClientAddr(r, trustedProxies)
	if !ok {
		return hmacPrefixTag(salt, "rate", "unknown")
	}
	bits := 64
	if addr.Is4() {
		bits = 32
	}
	pfx, err := addr.Prefix(bits)
	if err != nil {
		return hmacPrefixTag(salt, "rate", addr.String())
	}
	return hmacPrefixTag(salt, "rate", pfx.Masked().String())
}

// ClientSubnetSybilKey computes a GDPR-safe keyed HMAC subnet identifier (IPv4 /24, IPv6 /48)
// for anti-Sybil faucet, postage sponsorship, and free-tier upload staging caps.
func ClientSubnetSybilKey(r *http.Request, trustedProxies []netip.Prefix, salt [32]byte) string {
	addr, ok := ExtractTrustedClientAddr(r, trustedProxies)
	if !ok {
		return hmacPrefixTag(salt, "sybil", "unknown")
	}
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	pfx, err := addr.Prefix(bits)
	if err != nil {
		return hmacPrefixTag(salt, "sybil", addr.String())
	}
	return hmacPrefixTag(salt, "sybil", pfx.Masked().String())
}
