package p2pgasp

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/huin/goupnp/dcps/internetgateway2"
	natpmp "github.com/jackpal/go-nat-pmp"
)

const (
	portMapLeaseSeconds = 1800
	portMapRenewPeriod  = 15 * time.Minute
	portMapProbeTimeout = 2500 * time.Millisecond
)

// PortMapper manages automatic UPnP IGD and NAT-PMP UDP port mappings on home routers
// so Nektar devices accept direct WAN QUIC connections without manual router configuration.
type PortMapper struct {
	localPort int

	mu       sync.RWMutex
	extIP    net.IP
	extPort  int
	protocol string // "upnp" | "nat-pmp" | ""
	release  func(context.Context)

	renewCh chan struct{}
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// StartPortMapper launches asynchronous UPnP IGD / NAT-PMP port mapping for localUDPPort.
// Mapping is strictly best-effort and never blocks startup on networks without router support.
func StartPortMapper(parent context.Context, localUDPPort int) *PortMapper {
	ctx, cancel := context.WithCancel(parent)
	pm := &PortMapper{
		localPort: localUDPPort,
		renewCh:   make(chan struct{}, 1),
		cancel:    cancel,
	}
	if localUDPPort <= 0 || localUDPPort > 65535 {
		return pm
	}
	pm.wg.Go(func() {
		pm.run(ctx)
	})
	return pm
}

// ExternalAddr returns the currently mapped public IP, port, and protocol ("upnp" or "nat-pmp"), if any.
func (pm *PortMapper) ExternalAddr() (net.IP, int, string) {
	if pm == nil {
		return nil, 0, ""
	}
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	if pm.extIP == nil || pm.extPort == 0 {
		return nil, 0, ""
	}
	ipCopy := make(net.IP, len(pm.extIP))
	copy(ipCopy, pm.extIP)
	return ipCopy, pm.extPort, pm.protocol
}

// Close cancels periodic renewal and best-effort deletes the router port mapping.
func (pm *PortMapper) Close() {
	if pm == nil {
		return
	}
	if pm.cancel != nil {
		pm.cancel()
	}
	pm.wg.Wait()
	pm.mu.Lock()
	rel := pm.release
	pm.release = nil
	pm.mu.Unlock()
	if rel != nil {
		relCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		rel(relCtx)
		cancel()
	}
}

// ForceRenew triggers an immediate best-effort UPnP/NAT-PMP renewal (e.g. after Wi-Fi roam or sleep/wake).
func (pm *PortMapper) ForceRenew() {
	if pm == nil || pm.renewCh == nil {
		return
	}
	select {
	case pm.renewCh <- struct{}{}:
	default:
	}
}

func (pm *PortMapper) run(ctx context.Context) {
	pm.tryMapOnce(ctx)
	ticker := time.NewTicker(portMapRenewPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-pm.renewCh:
			pm.tryMapOnce(ctx)
		case <-ticker.C:
			pm.tryMapOnce(ctx)
		}
	}
}

func (pm *PortMapper) tryMapOnce(ctx context.Context) {
	probeCtx, cancel := context.WithTimeout(ctx, portMapProbeTimeout)
	defer cancel()

	if ip, port, rel, err := mapUPnP(probeCtx, pm.localPort); err == nil && ip != nil {
		pm.setMapping(ip, port, "upnp", rel)
		return
	}
	if ip, port, rel, err := mapNATPMP(pm.localPort); err == nil && ip != nil {
		pm.setMapping(ip, port, "nat-pmp", rel)
	}
}

func (pm *PortMapper) setMapping(ip net.IP, port int, proto string, rel func(context.Context)) {
	pm.mu.Lock()
	pm.extIP = ip
	pm.extPort = port
	pm.protocol = proto
	pm.release = rel
	pm.mu.Unlock()
}

func preferredOutboundIPv4() net.IP {
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	c, err := d.DialContext(context.Background(), "udp4", "1.1.1.1:53")
	if err != nil {
		return nil
	}
	defer func() { _ = c.Close() }()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua != nil {
		return ua.IP.To4()
	}
	return nil
}

type upnpGatewayClient interface {
	AddPortMappingCtx(ctx context.Context, remoteHost string, externalPort uint16, protocol string, internalPort uint16, internalClient string, enabled bool, desc string, leaseDuration uint32) error
	DeletePortMappingCtx(ctx context.Context, remoteHost string, externalPort uint16, protocol string) error
	GetExternalIPAddressCtx(ctx context.Context) (string, error)
}

func mapUPnP(ctx context.Context, localPort int) (net.IP, int, func(context.Context), error) {
	localIP := preferredOutboundIPv4()
	if localIP == nil {
		return nil, 0, nil, errors.New("no outbound ipv4 address")
	}
	gw, err := findUPnPGateway(ctx)
	if err != nil || gw == nil {
		return nil, 0, nil, errors.New("no upnp igd gateway found")
	}
	p := uint16(localPort) //nolint:gosec // bounded 1..65535 by caller
	if err := gw.AddPortMappingCtx(ctx, "", p, "UDP", p, localIP.String(), true, "nektar-p2p-gasp", portMapLeaseSeconds); err != nil {
		return nil, 0, nil, err
	}
	extStr, err := gw.GetExternalIPAddressCtx(ctx)
	if err != nil {
		return nil, 0, nil, err
	}
	extIP := net.ParseIP(extStr)
	if extIP == nil || extIP.IsPrivate() || extIP.IsLoopback() || extIP.IsUnspecified() {
		return nil, 0, nil, errors.New("upnp returned non-public external ip")
	}
	rel := func(rctx context.Context) {
		_ = gw.DeletePortMappingCtx(rctx, "", p, "UDP")
	}
	return extIP, localPort, rel, nil
}

func findUPnPGateway(ctx context.Context) (upnpGatewayClient, error) {
	if clients, _, err := internetgateway2.NewWANIPConnection2ClientsCtx(ctx); err == nil && len(clients) > 0 {
		return clients[0], nil
	}
	if clients, _, err := internetgateway2.NewWANIPConnection1ClientsCtx(ctx); err == nil && len(clients) > 0 {
		return clients[0], nil
	}
	if clients, _, err := internetgateway2.NewWANPPPConnection1ClientsCtx(ctx); err == nil && len(clients) > 0 {
		return clients[0], nil
	}
	return nil, errors.New("no upnp gateway")
}

func mapNATPMP(localPort int) (net.IP, int, func(context.Context), error) {
	localIP := preferredOutboundIPv4()
	if localIP == nil || len(localIP) != 4 {
		return nil, 0, nil, errors.New("no local ipv4")
	}
	// Probe standard router gateway (.1 on local /24).
	gw := net.IPv4(localIP[0], localIP[1], localIP[2], 1)
	cli := natpmp.NewClientWithTimeout(gw, 1200*time.Millisecond)
	extRes, err := cli.GetExternalAddress()
	if err != nil {
		return nil, 0, nil, err
	}
	extIP := net.IPv4(extRes.ExternalIPAddress[0], extRes.ExternalIPAddress[1], extRes.ExternalIPAddress[2], extRes.ExternalIPAddress[3])
	if extIP.IsPrivate() || extIP.IsLoopback() || extIP.IsUnspecified() {
		return nil, 0, nil, errors.New("nat-pmp returned non-public ip")
	}
	res, err := cli.AddPortMapping("udp", localPort, localPort, portMapLeaseSeconds)
	if err != nil {
		return nil, 0, nil, err
	}
	mappedPort := int(res.MappedExternalPort)
	rel := func(context.Context) {
		_, _ = cli.AddPortMapping("udp", localPort, 0, 0)
	}
	return extIP, mappedPort, rel, nil
}
