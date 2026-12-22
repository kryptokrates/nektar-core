package p2pgasp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
)

const (
	// DefaultLANMulticastAddr is the local-subnet multicast group & port used for zero-Hub discovery.
	DefaultLANMulticastAddr = "239.255.184.20:18429"
	lanBeaconDomain         = "nektar-sync-lan-v1"
	lanBeaconInterval       = 3 * time.Second
	maxLANBeaconBytes       = 1024
)

// LANPeer describes a paired sibling device discovered directly on the local network (0 Hub, 0 internet).
type LANPeer struct {
	DeviceID string
	Label    string
	PubHex   string
	Addr     string // host:quicPort
	Epoch    uint64
}

type lanWireBeacon struct {
	V         int    `json:"v"`
	TagPrefix string `json:"t"` // groupTag[:16]
	SealedB64 string `json:"s"` // NKSY AES-256-GCM encrypted lanBeaconBody
}

type lanBeaconBody struct {
	DeviceID string `json:"d"`
	Label    string `json:"l,omitempty"`
	PubHex   string `json:"p"`
	QUICPort int    `json:"q"`
	Epoch    uint64 `json:"e"`
}

// LANDiscovery periodically announces this device on the LAN and listens for paired sibling beacons.
// Beacon bodies are AES-256-GCM encrypted under the SyncGroup epoch key so passive Wi-Fi listeners
// never learn device pubkeys, labels, or QUIC ports.
// Sends via per-interface directed IPv4 subnet broadcast (e.g. 192.168.1.255:18429) AND multicast
// so discovery works reliably across Windows multi-adapter Wi-Fi, macOS, and Linux routers.
type LANDiscovery struct {
	mu          sync.RWMutex
	mcastAddr   string
	port        int
	unicastDsts []string // optional direct UDP peers (for deterministic loopback unit tests)
	quicPort    int
	localPub    string
	getCfg      func() *bstack.SyncGroupConfig
	onPeer      func(LANPeer)

	listenConns []net.PacketConn
	sendConn    *net.UDPConn
	wakeCh      chan struct{}
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

// StartLANDiscovery binds LAN broadcast/multicast (or test unicast) UDP listeners and starts beaconing.
func StartLANDiscovery(
	parent context.Context,
	mcastAddr string,
	unicastDsts []string,
	quicPort int,
	localPub string,
	getCfg func() *bstack.SyncGroupConfig,
	onPeer func(LANPeer),
) (*LANDiscovery, error) {
	if strings.TrimSpace(mcastAddr) == "" {
		mcastAddr = DefaultLANMulticastAddr
	}
	ctx, cancel := context.WithCancel(parent)
	d := &LANDiscovery{
		mcastAddr:   mcastAddr,
		unicastDsts: append([]string(nil), unicastDsts...),
		quicPort:    quicPort,
		localPub:    strings.ToLower(strings.TrimSpace(localPub)),
		getCfg:      getCfg,
		onPeer:      onPeer,
		wakeCh:      make(chan struct{}, 2),
		cancel:      cancel,
	}

	if err := d.bindSockets(); err != nil {
		cancel()
		return nil, err
	}
	for _, pc := range d.listenConns {
		c := pc
		d.wg.Go(func() { d.listenLoop(ctx, c) })
	}
	d.wg.Go(func() { d.announceLoop(ctx) })
	return d, nil
}

// ListenAddr returns the primary bound UDP address of the LAN discovery listener.
func (d *LANDiscovery) ListenAddr() string {
	if d == nil || len(d.listenConns) == 0 {
		return ""
	}
	return d.listenConns[0].LocalAddr().String()
}

// Close stops beaconing and closes discovery sockets cleanly.
func (d *LANDiscovery) Close() {
	if d == nil {
		return
	}
	if d.cancel != nil {
		d.cancel()
	}
	for _, pc := range d.listenConns {
		_ = pc.Close()
	}
	if d.sendConn != nil {
		_ = d.sendConn.Close()
	}
	d.wg.Wait()
}

func (d *LANDiscovery) bindSockets() error {
	udpAddr, err := net.ResolveUDPAddr("udp4", d.mcastAddr)
	if err != nil {
		return fmt.Errorf("p2pgasp: resolve lan addr %s: %w", d.mcastAddr, err)
	}
	d.port = udpAddr.Port

	var lc net.ListenConfig
	bgCtx := context.Background()
	if udpAddr.IP.IsMulticast() {
		// 1. Bind direct UDP broadcast receiver on :port (handles directed subnet broadcasts 192.168.x.255 reliably on Windows/Linux!).
		if bc, bErr := lc.ListenPacket(bgCtx, "udp4", fmt.Sprintf(":%d", udpAddr.Port)); bErr == nil {
			d.listenConns = append(d.listenConns, bc)
		}
		// 2. Also join multicast group on the default interface as a secondary receiver.
		if mc, mErr := net.ListenMulticastUDP("udp4", nil, udpAddr); mErr == nil {
			_ = mc.SetReadBuffer(64 << 10)
			d.listenConns = append(d.listenConns, mc)
		}
		if len(d.listenConns) == 0 {
			fb, fErr := lc.ListenPacket(bgCtx, "udp4", ":0")
			if fErr != nil {
				return fErr
			}
			d.listenConns = append(d.listenConns, fb)
		}
	} else {
		pc, lErr := lc.ListenPacket(bgCtx, "udp4", d.mcastAddr)
		if lErr != nil {
			return lErr
		}
		d.listenConns = append(d.listenConns, pc)
	}
	sendIP := net.IPv4zero
	if !udpAddr.IP.IsMulticast() && udpAddr.IP.IsLoopback() {
		sendIP = net.IPv4(127, 0, 0, 1)
	}
	sc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: sendIP, Port: 0})
	if err != nil {
		for _, pc := range d.listenConns {
			_ = pc.Close()
		}
		return err
	}
	d.sendConn = sc
	return nil
}

// SetUnicastDestinations thread-safely updates direct UDP beacon destinations (used in loopback/roam tests).
func (d *LANDiscovery) SetUnicastDestinations(dsts []string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.unicastDsts = append([]string(nil), dsts...)
	d.mu.Unlock()
}

// ForceAnnounce triggers an immediate LAN beacon burst (e.g. after Wi-Fi roam or laptop wake).
func (d *LANDiscovery) ForceAnnounce() {
	if d == nil || d.wakeCh == nil {
		return
	}
	select {
	case d.wakeCh <- struct{}{}:
	default:
	}
}

func (d *LANDiscovery) announceLoop(ctx context.Context) {
	// Fast initial burst (0 ms, 300 ms, 1 s) so fresh restarts discover Wi-Fi siblings immediately.
	d.sendOnce()
	for _, delay := range []time.Duration{300 * time.Millisecond, 700 * time.Millisecond} {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			d.sendOnce()
		}
	}
	ticker := time.NewTicker(lanBeaconInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.wakeCh:
			d.sendOnce()
		case <-ticker.C:
			d.sendOnce()
		}
	}
}

func (d *LANDiscovery) sendOnce() {
	if d.getCfg == nil || d.sendConn == nil || d.quicPort <= 0 {
		return
	}
	cfg := d.getCfg()
	if cfg == nil || len(cfg.GroupTag) < 16 {
		return
	}
	bodyBytes, err := json.Marshal(lanBeaconBody{
		DeviceID: cfg.LocalDeviceID,
		Label:    cfg.LocalLabel,
		PubHex:   d.localPub,
		QUICPort: d.quicPort,
		Epoch:    cfg.Epoch,
	})
	if err != nil {
		return
	}
	sealed, err := cfg.SealSyncOpaque(lanBeaconDomain, "", bodyBytes)
	if err != nil {
		return
	}
	wire, err := json.Marshal(lanWireBeacon{
		V:         1,
		TagPrefix: cfg.GroupTag[:16],
		SealedB64: base64.StdEncoding.EncodeToString(sealed),
	})
	if err != nil || len(wire) > maxLANBeaconBytes {
		return
	}
	d.mu.RLock()
	unicast := append([]string(nil), d.unicastDsts...)
	d.mu.RUnlock()
	if len(unicast) > 0 {
		for _, dst := range unicast {
			if ua, rErr := net.ResolveUDPAddr("udp4", dst); rErr == nil {
				_, _ = d.sendConn.WriteToUDP(wire, ua)
			}
		}
		return
	}
	d.broadcastOnPrivateInterfaces(wire)
	if ua, rErr := net.ResolveUDPAddr("udp4", d.mcastAddr); rErr == nil {
		_, _ = d.sendConn.WriteToUDP(wire, ua)
	}
}

// broadcastOnPrivateInterfaces sends wire to each active private IPv4 interface's directed subnet
// broadcast (e.g. 192.168.1.255:18429) from a socket bound to that interface's IP, bypassing
// Windows multi-NIC default-route multicast quirks (WSL/Hyper-V/VPN adapters).
func (d *LANDiscovery) broadcastOnPrivateInterfaces(wire []byte) {
	if d.port <= 0 {
		return
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || !ip4.IsPrivate() || len(ipNet.Mask) != 4 {
				continue
			}
			bcast := net.IPv4(
				ip4[0]|^ipNet.Mask[0],
				ip4[1]|^ipNet.Mask[1],
				ip4[2]|^ipNet.Mask[2],
				ip4[3]|^ipNet.Mask[3],
			)
			sc, sErr := net.ListenUDP("udp4", &net.UDPAddr{IP: ip4, Port: 0})
			if sErr != nil {
				continue
			}
			_, _ = sc.WriteToUDP(wire, &net.UDPAddr{IP: bcast, Port: d.port})
			if ma, mErr := net.ResolveUDPAddr("udp4", d.mcastAddr); mErr == nil && ma.IP.IsMulticast() {
				_, _ = sc.WriteToUDP(wire, ma)
			}
			_ = sc.Close()
		}
	}
}

func (d *LANDiscovery) listenLoop(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, maxLANBeaconBytes+64)
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			return
		}
		d.handlePacket(buf[:n], raddr)
	}
}

func (d *LANDiscovery) handlePacket(raw []byte, raddr net.Addr) {
	if d.getCfg == nil || d.onPeer == nil || len(raw) == 0 || len(raw) > maxLANBeaconBytes {
		return
	}
	cfg := d.getCfg()
	if cfg == nil || len(cfg.GroupTag) < 16 {
		return
	}
	var wb lanWireBeacon
	if json.Unmarshal(raw, &wb) != nil || wb.V != 1 || wb.TagPrefix != cfg.GroupTag[:16] {
		return
	}
	sealed, err := base64.StdEncoding.DecodeString(wb.SealedB64)
	if err != nil {
		return
	}
	plain, err := cfg.OpenSyncOpaque(lanBeaconDomain, "", sealed)
	if err != nil {
		return
	}
	var body lanBeaconBody
	if json.Unmarshal(plain, &body) != nil || body.QUICPort <= 0 || body.QUICPort > 65535 {
		return
	}
	pub := strings.ToLower(strings.TrimSpace(body.PubHex))
	if pub == "" || (body.DeviceID != "" && body.DeviceID == cfg.LocalDeviceID) || (body.DeviceID == "" && pub == d.localPub) {
		return
	}
	if cfg.IsPeerRevoked(body.DeviceID, pub) {
		return
	}
	udpAddr, ok := raddr.(*net.UDPAddr)
	if !ok || udpAddr == nil || udpAddr.IP == nil {
		return
	}
	d.onPeer(LANPeer{
		DeviceID: body.DeviceID,
		Label:    body.Label,
		PubHex:   pub,
		Addr:     net.JoinHostPort(udpAddr.IP.String(), fmt.Sprintf("%d", body.QUICPort)),
		Epoch:    body.Epoch,
	})
}
