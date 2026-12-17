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
	// DefaultLANMulticastAddr is the local-subnet multicast group used for zero-Hub device discovery.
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
	V          int    `json:"v"`
	TagPrefix  string `json:"t"` // groupTag[:16]
	SealedB64  string `json:"s"` // NKSY AES-256-GCM encrypted lanBeaconBody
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
type LANDiscovery struct {
	mcastAddr   string
	unicastDsts []string // optional direct UDP peers (for deterministic loopback unit tests)
	quicPort    int
	localPub    string
	getCfg      func() *bstack.SyncGroupConfig
	onPeer      func(LANPeer)

	listenConn net.PacketConn
	sendConn   *net.UDPConn
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

// StartLANDiscovery binds a LAN multicast (or test unicast) UDP listener and starts beaconing.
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
		cancel:      cancel,
	}

	if err := d.bindSockets(); err != nil {
		cancel()
		return nil, err
	}
	d.wg.Go(func() { d.listenLoop(ctx) })
	d.wg.Go(func() { d.announceLoop(ctx) })
	return d, nil
}

// ListenAddr returns the bound UDP address of the LAN discovery listener.
func (d *LANDiscovery) ListenAddr() string {
	if d == nil || d.listenConn == nil {
		return ""
	}
	return d.listenConn.LocalAddr().String()
}

// Close stops beaconing and closes discovery sockets cleanly.
func (d *LANDiscovery) Close() {
	if d == nil {
		return
	}
	if d.cancel != nil {
		d.cancel()
	}
	if d.listenConn != nil {
		_ = d.listenConn.Close()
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
	if udpAddr.IP.IsMulticast() {
		conn, lErr := net.ListenMulticastUDP("udp4", nil, udpAddr)
		if lErr == nil {
			_ = conn.SetReadBuffer(64 << 10)
			d.listenConn = conn
		} else {
			// Fallback to listening on an ephemeral UDP socket if OS blocks multicast bind.
			fb, fErr := net.ListenPacket("udp4", ":0")
			if fErr != nil {
				return fErr
			}
			d.listenConn = fb
		}
	} else {
		pc, lErr := net.ListenPacket("udp4", d.mcastAddr)
		if lErr != nil {
			return lErr
		}
		d.listenConn = pc
	}
	sc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		_ = d.listenConn.Close()
		return err
	}
	d.sendConn = sc
	return nil
}

func (d *LANDiscovery) announceLoop(ctx context.Context) {
	d.sendOnce()
	ticker := time.NewTicker(lanBeaconInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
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
	if len(d.unicastDsts) > 0 {
		for _, dst := range d.unicastDsts {
			if ua, rErr := net.ResolveUDPAddr("udp4", dst); rErr == nil {
				_, _ = d.sendConn.WriteToUDP(wire, ua)
			}
		}
		return
	}
	if ua, rErr := net.ResolveUDPAddr("udp4", d.mcastAddr); rErr == nil {
		_, _ = d.sendConn.WriteToUDP(wire, ua)
	}
}

func (d *LANDiscovery) listenLoop(ctx context.Context) {
	buf := make([]byte, maxLANBeaconBytes+64)
	for {
		n, raddr, err := d.listenConn.ReadFrom(buf)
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
	if pub == "" || pub == d.localPub || body.DeviceID == cfg.LocalDeviceID {
		return
	}
	if cfg.IsDeviceRevoked(pub) {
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
