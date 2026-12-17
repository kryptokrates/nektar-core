package p2pgasp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/quic-go/quic-go"

	"github.com/kryptokrates/nektar-core/bstack"
)

const (
	rendezvousPollPeriod = 25 * time.Second
	dialCooldownPeriod   = 5 * time.Second
)

// SignalingCardEnvelope is one encrypted ICE signaling card fetched from a Hub rendezvous endpoint.
type SignalingCardEnvelope struct {
	WriterPub string
	Sealed    []byte
	CreatedAt int64
}

// HostAdapter decouples the pure P2P GASP transport/mesh from the application's storage & Hub clients.
type HostAdapter interface {
	GroupConfig() *bstack.SyncGroupConfig
	LocalPubHex() string
	Wallet() sdkwallet.Interface
	LocalDigest(ctx context.Context) (DigestState, error)
	ExportShardDelta(ctx context.Context, shard, sinceCommit string) (bstack.SyncDeltaEnvelope, bool, error)
	ExportPolicy(ctx context.Context) (bstack.SyncDeltaEnvelope, bool, error)
	ApplyIncomingEnvelope(ctx context.Context, senderPub, frameHash string, env bstack.SyncDeltaEnvelope) error
	OnPeerAuthenticated(peer AuthenticatedPeer, path string)
	// Optional Hub first-contact signaling (nil in pure zero-Hub mode).
	PublishSignalingCard(ctx context.Context, targetPub string, sealedCard []byte) error
	FetchSignalingCards(ctx context.Context) ([]SignalingCardEnvelope, error)
}

// MeshConfig configures the asynchronous Device-to-Device P2P GASP mesh.
type MeshConfig struct {
	ListenAddr      string   // UDP listen addr for direct QUIC (default ":0")
	LANMulticast    string   // LAN multicast addr (default DefaultLANMulticastAddr)
	LANUnicastDsts  []string // optional direct UDP peers for deterministic tests
	DisableLAN      bool     // disable LAN multicast beacons
	DisablePortMap  bool     // disable UPnP/NAT-PMP port mapping (e.g. in tests)
	AllowLoopback   bool     // allow loopback ICE candidates (for tests)
	STUNURLs        []string // explicit STUN/TURN URLs (in addition to Hub hosts:3478)
}

// MeshStatus snapshots live direct P2P GASP metrics for CLI, Console, and `/nektar sync`.
type MeshStatus struct {
	Enabled             bool         `json:"enabled"`
	QUICListenAddr      string       `json:"quicListenAddr,omitempty"`
	ExternalAddr        string       `json:"externalAddr,omitempty"`
	PortMapProtocol     string       `json:"portMapProtocol,omitempty"`
	ConnectedDirect     int          `json:"connectedDirect"`
	DirectBytesSent     uint64       `json:"directBytesSent"`
	DirectBytesRecv     uint64       `json:"directBytesRecv"`
	DirectEnvelopesSent uint64       `json:"directEnvelopesSent"`
	DirectEnvelopesRecv uint64       `json:"directEnvelopesRecv"`
	Peers               []PeerStatus `json:"peers,omitempty"`
}

// Mesh runs direct LAN QUIC, UPnP/NAT-PMP port mapping, Hub first-contact ICE hole punching,
// BRC-103 mutual authentication, and asynchronous BRC-88 GASP reconciliation across paired devices.
type Mesh struct {
	host      HostAdapter
	cfg       MeshConfig
	serverTLS *tls.Config
	clientTLS *tls.Config

	udpConn   net.PacketConn
	quicTr    *quic.Transport
	quicLn    *quic.Listener
	quicPort  int
	portMap   *PortMapper
	lanDisc   *LANDiscovery

	mu           sync.RWMutex
	sessions     map[string]*peerSession // lower(pubHex) -> active direct QUIC GASP session
	dialAttempt  map[string]time.Time
	iceWaiters   map[string]chan ICECard // sessionID -> answer card waiter
	iceHandled   map[string]time.Time    // offer sessionID -> handled time

	directBytesSent     atomic.Uint64
	directBytesRecv     atomic.Uint64
	directEnvelopesSent atomic.Uint64
	directEnvelopesRecv atomic.Uint64

	rdvWakeCh chan struct{}
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// StartMesh binds a direct QUIC UDP transport, starts LAN discovery + UPnP/NAT-PMP +
// background Hub first-contact rendezvous, and begins accepting BRC-103 authenticated peers.
func StartMesh(parent context.Context, host HostAdapter, cfg MeshConfig) (*Mesh, error) {
	if host == nil {
		return nil, errors.New("p2pgasp: nil HostAdapter")
	}
	sTLS, cTLS, err := newEphemeralQUICTLSConfigs()
	if err != nil {
		return nil, err
	}
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = ":0"
	}
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("p2pgasp: listen udp %s: %w", listenAddr, err)
	}
	tr := &quic.Transport{Conn: pc}
	ln, err := tr.Listen(sTLS, defaultQUICConfig())
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return nil, fmt.Errorf("p2pgasp: quic listen: %w", err)
	}
	port := 0
	if ua, ok := pc.LocalAddr().(*net.UDPAddr); ok && ua != nil {
		port = ua.Port
	}

	ctx, cancel := context.WithCancel(parent)
	m := &Mesh{
		host:        host,
		cfg:         cfg,
		serverTLS:   sTLS,
		clientTLS:   cTLS,
		udpConn:     pc,
		quicTr:      tr,
		quicLn:      ln,
		quicPort:    port,
		sessions:    make(map[string]*peerSession),
		dialAttempt: make(map[string]time.Time),
		iceWaiters:  make(map[string]chan ICECard),
		iceHandled:  make(map[string]time.Time),
		rdvWakeCh:   make(chan struct{}, 4),
		cancel:      cancel,
	}

	if !cfg.DisablePortMap && port > 0 {
		m.portMap = StartPortMapper(ctx, port)
	}
	if !cfg.DisableLAN && port > 0 {
		if ld, lErr := StartLANDiscovery(
			ctx, cfg.LANMulticast, cfg.LANUnicastDsts, port, host.LocalPubHex(), host.GroupConfig,
			func(p LANPeer) { m.onLANDiscovered(ctx, p) },
		); lErr == nil {
			m.lanDisc = ld
		}
	}

	m.wg.Go(func() { m.acceptLoop(ctx) })
	m.wg.Go(func() { m.rendezvousLoop(ctx) })
	return m, nil
}

// ListenAddr returns the local UDP/QUIC address bound by this Mesh.
func (m *Mesh) ListenAddr() string {
	if m == nil || m.udpConn == nil {
		return ""
	}
	return m.udpConn.LocalAddr().String()
}

// LANListenAddr returns the bound LAN discovery UDP address (if enabled).
func (m *Mesh) LANListenAddr() string {
	if m == nil || m.lanDisc == nil {
		return ""
	}
	return m.lanDisc.ListenAddr()
}

// Close shuts down all direct peer sessions, LAN beacons, router port mappings, and QUIC listeners.
func (m *Mesh) Close() {
	if m == nil {
		return
	}
	if m.cancel != nil {
		m.cancel()
	}
	if m.lanDisc != nil {
		m.lanDisc.Close()
	}
	if m.portMap != nil {
		m.portMap.Close()
	}
	m.mu.Lock()
	var active []*peerSession
	for _, s := range m.sessions {
		active = append(active, s)
	}
	clear(m.sessions)
	m.mu.Unlock()
	for _, s := range active {
		s.close()
	}
	if m.quicLn != nil {
		_ = m.quicLn.Close()
	}
	if m.quicTr != nil {
		_ = m.quicTr.Close()
	}
	if m.udpConn != nil {
		_ = m.udpConn.Close()
	}
	m.wg.Wait()
}

// TriggerRendezvous wakes the Hub first-contact signaling loop immediately (e.g. on SSE "rdv:" wakeup).
func (m *Mesh) TriggerRendezvous() {
	if m == nil {
		return
	}
	select {
	case m.rdvWakeCh <- struct{}{}:
	default:
	}
}

// NotifyLocalChange pushes an immediate GASP digest to every connected direct peer.
func (m *Mesh) NotifyLocalChange(ctx context.Context) {
	if m == nil {
		return
	}
	for _, ps := range m.snapshotSessions() {
		go func(s *peerSession) {
			dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = s.sendDigest(dCtx)
			cancel()
		}(ps)
	}
}

// BroadcastEnvelope seals env once and delivers it directly over QUIC GASP to all connected
// non-revoked peers. Returns delivered peer pubkeys and whether EVERY non-revoked remote
// peer in the group roster acknowledged delivery (meaning 0 Hub bytes are needed!).
func (m *Mesh) BroadcastEnvelope(ctx context.Context, env bstack.SyncDeltaEnvelope) (delivered []string, allActivePeersReached bool, err error) {
	if m == nil {
		return nil, false, nil
	}
	cfg := m.host.GroupConfig()
	if cfg == nil {
		return nil, false, nil
	}
	localPub := strings.ToLower(strings.TrimSpace(m.host.LocalPubHex()))
	ensureSyncedEnvelopeSender(&env, localPub)
	wire, err := cfg.SealSyncEnvelope(env)
	if err != nil {
		return nil, false, err
	}
	fh := bstack.ComputeSyncFrameHash(cfg.GroupTag, localPub, wire)

	sessions := m.snapshotSessions()
	if len(sessions) == 0 {
		return nil, false, nil
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, ps := range sessions {
		if cfg.IsDeviceRevoked(ps.peer.PubHex) {
			ps.close()
			continue
		}
		wg.Go(func() {
			if aErr := ps.sendEnvelopeAndWaitAck(ctx, fh, wire); aErr == nil {
				mu.Lock()
				delivered = append(delivered, ps.peer.PubHex)
				mu.Unlock()
			}
		})
	}
	wg.Wait()

	// Check whether every non-revoked remote paired peer in cfg.Devices received direct delivery!
	delivSet := make(map[string]bool, len(delivered))
	for _, p := range delivered {
		delivSet[strings.ToLower(p)] = true
	}
	remoteCount := 0
	allReached := true
	for _, d := range cfg.Devices {
		if d.RevokedAt > 0 || strings.EqualFold(d.PubHex, localPub) {
			continue
		}
		remoteCount++
		if !delivSet[strings.ToLower(d.PubHex)] {
			allReached = false
		}
	}
	return delivered, remoteCount > 0 && allReached, nil
}

// DisconnectRevoked immediately drops any live direct session whose peer pubkey is now revoked.
func (m *Mesh) DisconnectRevoked() {
	if m == nil {
		return
	}
	cfg := m.host.GroupConfig()
	if cfg == nil {
		return
	}
	for _, ps := range m.snapshotSessions() {
		if cfg.IsDeviceRevoked(ps.peer.PubHex) {
			ps.close()
		}
	}
}

// DialDirect opens a direct QUIC connection to addr, performs official BRC-103 mutual auth,
// and attaches a live GASP peer session.
func (m *Mesh) DialDirect(ctx context.Context, addr, path string) error {
	if m == nil || strings.TrimSpace(addr) == "" {
		return errors.New("p2pgasp: empty peer address")
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	dCtx, cancel := context.WithTimeout(ctx, directDialTimeout)
	defer cancel()
	qconn, err := m.quicTr.Dial(dCtx, udpAddr, m.clientTLS, defaultQUICConfig())
	if err != nil {
		return err
	}
	if path == "" {
		path = classifyAddrPath(udpAddr.IP)
	}
	return m.attachQUICConn(ctx, qconn, true, path, nil)
}

// Status returns live direct P2P GASP diagnostics across all paired devices.
func (m *Mesh) Status() MeshStatus {
	if m == nil {
		return MeshStatus{}
	}
	st := MeshStatus{
		Enabled:             true,
		QUICListenAddr:      m.ListenAddr(),
		DirectBytesSent:     m.directBytesSent.Load(),
		DirectBytesRecv:     m.directBytesRecv.Load(),
		DirectEnvelopesSent: m.directEnvelopesSent.Load(),
		DirectEnvelopesRecv: m.directEnvelopesRecv.Load(),
	}
	if m.portMap != nil {
		if ip, port, proto := m.portMap.ExternalAddr(); ip != nil && port > 0 {
			st.ExternalAddr = net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
			st.PortMapProtocol = proto
		}
	}

	liveByPub := make(map[string]PeerStatus)
	for _, ps := range m.snapshotSessions() {
		pSt := ps.status()
		liveByPub[strings.ToLower(pSt.PubHex)] = pSt
	}
	st.ConnectedDirect = len(liveByPub)

	localPub := strings.ToLower(strings.TrimSpace(m.host.LocalPubHex()))
	cfg := m.host.GroupConfig()
	seen := make(map[string]bool)
	if cfg != nil {
		for _, d := range cfg.Devices {
			pub := strings.ToLower(strings.TrimSpace(d.PubHex))
			if d.RevokedAt > 0 || pub == "" || pub == localPub {
				continue
			}
			seen[pub] = true
			if pSt, ok := liveByPub[pub]; ok {
				st.Peers = append(st.Peers, pSt)
			} else {
				st.Peers = append(st.Peers, PeerStatus{
					DeviceID:  d.DeviceID,
					Label:     d.Label,
					PubHex:    pub,
					Connected: false,
					Path:      "offline",
				})
			}
		}
	}
	for pub, pSt := range liveByPub {
		if !seen[pub] {
			st.Peers = append(st.Peers, pSt)
		}
	}
	return st
}

func (m *Mesh) snapshotSessions() []*peerSession {
	m.mu.RLock()
	out := make([]*peerSession, 0, len(m.sessions))
	for _, ps := range m.sessions {
		out = append(out, ps)
	}
	m.mu.RUnlock()
	return out
}

func (m *Mesh) hasSession(pubHex string) bool {
	m.mu.RLock()
	_, ok := m.sessions[strings.ToLower(strings.TrimSpace(pubHex))]
	m.mu.RUnlock()
	return ok
}

func (m *Mesh) removeSession(pubHex string, ps *peerSession) {
	key := strings.ToLower(strings.TrimSpace(pubHex))
	m.mu.Lock()
	if cur, ok := m.sessions[key]; ok && cur == ps {
		delete(m.sessions, key)
	}
	m.mu.Unlock()
}

func (m *Mesh) acceptLoop(ctx context.Context) {
	for {
		qconn, err := m.quicLn.Accept(ctx)
		if err != nil {
			return
		}
		go func(c *quic.Conn) {
			path := PathDirectWAN
			if ua, ok := c.RemoteAddr().(*net.UDPAddr); ok && ua != nil {
				path = classifyAddrPath(ua.IP)
			}
			_ = m.attachQUICConn(ctx, c, false, path, nil)
		}(qconn)
	}
}

func (m *Mesh) attachQUICConn(ctx context.Context, qconn *quic.Conn, isInitiator bool, path string, cleanup func()) error {
	cfg := m.host.GroupConfig()
	if cfg == nil || cfg.GroupTag == "" {
		_ = qconn.CloseWithError(1, "group not paired")
		if cleanup != nil {
			cleanup()
		}
		return errors.New("p2pgasp: sync group not configured")
	}
	localPub := strings.ToLower(strings.TrimSpace(m.host.LocalPubHex()))
	ap, err := AuthenticateQUICConn(ctx, qconn, BRC103HandshakeConfig{
		Wallet:      m.host.Wallet(),
		GroupTag:    cfg.GroupTag,
		DeviceID:    cfg.LocalDeviceID,
		Label:       cfg.LocalLabel,
		Epoch:       cfg.Epoch,
		IsInitiator: isInitiator,
		IsAllowed: func(peerPub string) error {
			cur := m.host.GroupConfig()
			if cur == nil {
				return errors.New("sync group unavailable")
			}
			if strings.EqualFold(peerPub, localPub) {
				return errors.New("self connection rejected")
			}
			if cur.IsDeviceRevoked(peerPub) {
				return errors.New("device revoked")
			}
			return nil
		},
	})
	if err != nil {
		_ = qconn.CloseWithError(2, "brc103 auth failed")
		if cleanup != nil {
			cleanup()
		}
		return err
	}

	sCtx, sCancel := context.WithTimeout(ctx, 8*time.Second)
	var gaspStream *quic.Stream
	if isInitiator {
		gaspStream, err = qconn.OpenStreamSync(sCtx)
	} else {
		gaspStream, err = qconn.AcceptStream(sCtx)
	}
	sCancel()
	if err != nil {
		_ = qconn.CloseWithError(3, "gasp stream failed")
		if cleanup != nil {
			cleanup()
		}
		return err
	}

	ps := newPeerSession(ctx, m, ap, path, qconn, gaspStream, cleanup)
	key := strings.ToLower(ap.PubHex)
	m.mu.Lock()
	old := m.sessions[key]
	m.sessions[key] = ps
	m.mu.Unlock()
	if old != nil && old != ps {
		old.close()
	}
	m.host.OnPeerAuthenticated(ap, path)
	return nil
}

func (m *Mesh) onLANDiscovered(ctx context.Context, p LANPeer) {
	localPub := strings.ToLower(strings.TrimSpace(m.host.LocalPubHex()))
	remotePub := strings.ToLower(strings.TrimSpace(p.PubHex))
	if remotePub == "" || remotePub == localPub || m.hasSession(remotePub) {
		return
	}
	// Deterministic tie-breaking: lexicographically smaller pubkey dials on LAN,
	// while the larger pubkey accepts incoming QUIC on its already-open listener!
	if localPub > remotePub {
		return
	}
	if !m.allowDialAttempt(remotePub) {
		return
	}
	go func() {
		_ = m.DialDirect(ctx, p.Addr, PathDirectLAN)
	}()
}

func (m *Mesh) allowDialAttempt(pubHex string) bool {
	key := strings.ToLower(strings.TrimSpace(pubHex))
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if last, ok := m.dialAttempt[key]; ok && now.Sub(last) < dialCooldownPeriod {
		return false
	}
	m.dialAttempt[key] = now
	return true
}

func (m *Mesh) rendezvousLoop(ctx context.Context) {
	ticker := time.NewTicker(rendezvousPollPeriod)
	defer ticker.Stop()
	// Give LAN discovery a 1-second head start before hitting Hub rendezvous.
	select {
	case <-ctx.Done():
		return
	case <-time.After(1 * time.Second):
	}
	m.runRendezvousPass(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.rdvWakeCh:
			m.runRendezvousPass(ctx)
		case <-ticker.C:
			m.runRendezvousPass(ctx)
		}
	}
}

func (m *Mesh) runRendezvousPass(ctx context.Context) {
	cfg := m.host.GroupConfig()
	if cfg == nil || len(cfg.HubURLs) == 0 {
		return
	}
	localPub := strings.ToLower(strings.TrimSpace(m.host.LocalPubHex()))
	if !m.hasDisconnectedPeers(cfg, localPub) {
		return
	}
	m.publishAnnounceCard(ctx, cfg, localPub)
	cards, err := m.host.FetchSignalingCards(ctx)
	if err != nil {
		return
	}
	for _, env := range cards {
		if strings.EqualFold(env.WriterPub, localPub) {
			continue
		}
		card, oErr := OpenICECard(cfg, env.WriterPub, env.Sealed)
		if oErr != nil {
			continue
		}
		m.handleSignalingCard(ctx, cfg, localPub, card)
	}
}

func (m *Mesh) hasDisconnectedPeers(cfg *bstack.SyncGroupConfig, localPub string) bool {
	if len(cfg.Devices) <= 1 {
		return true
	}
	for _, d := range cfg.Devices {
		if d.RevokedAt > 0 || strings.EqualFold(d.PubHex, localPub) {
			continue
		}
		if !m.hasSession(d.PubHex) {
			return true
		}
	}
	return false
}

func (m *Mesh) publishAnnounceCard(ctx context.Context, cfg *bstack.SyncGroupConfig, localPub string) {
	var addrs []string
	if m.portMap != nil {
		if ip, port, _ := m.portMap.ExternalAddr(); ip != nil && port > 0 {
			addrs = append(addrs, net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)))
		}
	}
	if ip := preferredOutboundIPv4(); ip != nil && m.quicPort > 0 {
		addrs = append(addrs, net.JoinHostPort(ip.String(), fmt.Sprintf("%d", m.quicPort)))
	}
	sealed, err := SealICECard(cfg, ICECard{
		FromPub:     localPub,
		DeviceID:    cfg.LocalDeviceID,
		Label:       cfg.LocalLabel,
		Role:        "announce",
		DirectAddrs: addrs,
		Epoch:       cfg.Epoch,
	})
	if err != nil {
		return
	}
	pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_ = m.host.PublishSignalingCard(pCtx, "", sealed)
	cancel()
}

func (m *Mesh) handleSignalingCard(ctx context.Context, cfg *bstack.SyncGroupConfig, localPub string, card ICECard) {
	if card.TargetPub != "" && !strings.EqualFold(card.TargetPub, localPub) {
		return
	}
	fromPub := strings.ToLower(strings.TrimSpace(card.FromPub))
	if fromPub == "" || fromPub == localPub || cfg.IsDeviceRevoked(fromPub) {
		return
	}
	switch card.Role {
	case "answer":
		m.mu.Lock()
		ch := m.iceWaiters[card.SessionID]
		m.mu.Unlock()
		if ch != nil {
			select {
			case ch <- card:
			default:
			}
		}
	case "offer":
		if m.hasSession(fromPub) || !m.claimOfferSession(card.SessionID) {
			return
		}
		go m.answerICEOffer(ctx, cfg, localPub, card)
	case "announce":
		if m.hasSession(fromPub) || !m.allowDialAttempt(fromPub) {
			return
		}
		go m.connectViaAnnounce(ctx, cfg, localPub, card)
	}
}

func (m *Mesh) claimOfferSession(sid string) bool {
	if sid == "" {
		return false
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, ts := range m.iceHandled {
		if now.Sub(ts) > 3*time.Minute {
			delete(m.iceHandled, k)
		}
	}
	if _, exists := m.iceHandled[sid]; exists {
		return false
	}
	m.iceHandled[sid] = now
	return true
}

func (m *Mesh) connectViaAnnounce(ctx context.Context, cfg *bstack.SyncGroupConfig, localPub string, card ICECard) {
	// Step 1: Try any directly advertised reachable addresses (LAN or UPnP/NAT-PMP mapped port) first!
	for _, addr := range card.DirectAddrs {
		if m.DialDirect(ctx, addr, "") == nil {
			return
		}
	}
	// Step 2: Deterministic tie-breaking for WAN ICE hole punching (smaller pubkey sends ICE offer).
	if localPub >= strings.ToLower(card.FromPub) {
		return
	}
	m.initiateICEOffer(ctx, cfg, localPub, card.FromPub)
}

func (m *Mesh) initiateICEOffer(ctx context.Context, cfg *bstack.SyncGroupConfig, localPub, targetPub string) {
	sid := randomSessionID()
	ansCh := make(chan ICECard, 1)
	m.mu.Lock()
	m.iceWaiters[sid] = ansCh
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.iceWaiters, sid)
		m.mu.Unlock()
	}()

	qconn, path, cleanup, err := EstablishICEQUIC(ctx, ICEEstablishConfig{
		IsOfferer:     true,
		SessionID:     sid,
		FromPub:       localPub,
		TargetPub:     targetPub,
		DeviceID:      cfg.LocalDeviceID,
		Label:         cfg.LocalLabel,
		Epoch:         cfg.Epoch,
		STUNURLs:      m.resolveSTUNURLs(cfg),
		AllowLoopback: m.cfg.AllowLoopback,
		ServerTLS:     m.serverTLS,
		ClientTLS:     m.clientTLS,
		RemoteCardCh:  ansCh,
		EmitLocalCard: func(c ICECard) error {
			sealed, sErr := SealICECard(cfg, c)
			if sErr != nil {
				return sErr
			}
			return m.host.PublishSignalingCard(ctx, targetPub, sealed)
		},
	})
	if err != nil {
		return
	}
	_ = m.attachQUICConn(ctx, qconn, true, path, cleanup)
}

func (m *Mesh) answerICEOffer(ctx context.Context, cfg *bstack.SyncGroupConfig, localPub string, offer ICECard) {
	remCh := make(chan ICECard, 1)
	remCh <- offer
	qconn, path, cleanup, err := EstablishICEQUIC(ctx, ICEEstablishConfig{
		IsOfferer:     false,
		SessionID:     offer.SessionID,
		FromPub:       localPub,
		TargetPub:     offer.FromPub,
		DeviceID:      cfg.LocalDeviceID,
		Label:         cfg.LocalLabel,
		Epoch:         cfg.Epoch,
		STUNURLs:      m.resolveSTUNURLs(cfg),
		AllowLoopback: m.cfg.AllowLoopback,
		ServerTLS:     m.serverTLS,
		ClientTLS:     m.clientTLS,
		RemoteCardCh:  remCh,
		EmitLocalCard: func(c ICECard) error {
			sealed, sErr := SealICECard(cfg, c)
			if sErr != nil {
				return sErr
			}
			return m.host.PublishSignalingCard(ctx, offer.FromPub, sealed)
		},
	})
	if err != nil {
		return
	}
	_ = m.attachQUICConn(ctx, qconn, false, path, cleanup)
}

func (m *Mesh) resolveSTUNURLs(cfg *bstack.SyncGroupConfig) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	for _, u := range m.cfg.STUNURLs {
		add(u)
	}
	if cfg != nil {
		for _, rawHub := range cfg.HubURLs {
			if parsed, err := url.Parse(rawHub); err == nil && parsed.Hostname() != "" {
				host := parsed.Hostname()
				if host != "127.0.0.1" && host != "localhost" && host != "::1" {
					add("stun:" + host + ":3478")
				}
			}
		}
	}
	return out
}

func classifyAddrPath(ip net.IP) string {
	if ip == nil {
		return PathDirectWAN
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return PathDirectLAN
	}
	return PathDirectWAN
}

func randomSessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
