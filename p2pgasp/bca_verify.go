package p2pgasp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/lightwebinc/bcommon/bca"
)

// VerifyBCAPeerEndpoint verifies that a peer's IPv6 address (or `[ipv6]:port` endpoint) is
// cryptographically bound to `peerPubHex` under a Bitcoin-Certified Address (`arXiv:2311.15842`,
// `github.com/lightwebinc/bcommon/bca`), eliminating central rendezvous trust for IPv6 mesh peers.
func VerifyBCAPeerEndpoint(
	ctx context.Context,
	endpointOrIP string,
	peerPubHex string,
	cert *bca.Cert,
	params bca.Params,
) (netip.Addr, error) {
	if cert == nil {
		return netip.Addr{}, errors.New("p2pgasp bca: nil certificate")
	}
	pub, _, err := core.ParseStrictCompressedPubKey(strings.TrimSpace(peerPubHex))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("p2pgasp bca: invalid peer pubkey: %w", err)
	}
	addr, err := parsePeerIPv6(endpointOrIP)
	if err != nil {
		return netip.Addr{}, err
	}
	if err := bca.Verify(ctx, addr, pub, cert, params); err != nil {
		return netip.Addr{}, err
	}
	return addr, nil
}

// GenerateBCAPeerAddr computes the deterministic IPv6 address for `cert` via `bcommon/bca.Generate`.
func GenerateBCAPeerAddr(cert *bca.Cert) (netip.Addr, error) {
	return bca.Generate(cert)
}

func parsePeerIPv6(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr(), nil
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	addr, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("p2pgasp bca: parse IPv6 %q: %w", raw, err)
	}
	if !addr.Is6() || addr.Is4In6() {
		return netip.Addr{}, fmt.Errorf("p2pgasp bca: %v is not a native IPv6 address", addr)
	}
	return addr.WithZone(""), nil
}
