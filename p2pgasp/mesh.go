package p2pgasp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/quic-go/quic-go"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
)

const (
	rendezvousPollPeriod = 25 * time.Second
	dialCooldownPeriod   = 5 * time.Second
	lanUpgradeCooldown   = 15 * time.Second
	defaultRoamInterval  = 5 * time.Second
	sleepJumpThreshold   = 10 * time.Second
	turnCacheSafetyLead  = 5 * time.Minute

	// Deterministic default UDP listen ports so OS firewalls (Windows Defender / macOS ALF)
	// approve the daemon once instead of prompting on every ephemeral port change.
	DefaultMainP2PPort = 18429
	DefaultTestP2PPort = 18439
)

// DefaultListenAddrForNetwork returns the deterministic UDP listen address for the given BSV network.
func DefaultListenAddrForNetwork(network string) string {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "test", "testnet":
		return fmt.Sprintf(":%d", DefaultTestP2PPort)
	case "main", "mainnet", "":
		return fmt.Sprintf(":%d", DefaultMainP2PPort)
	default:
		return ":0"
	}
}

var errPeerAuthFailed = errors.New("p2pgasp: peer auth failed")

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
	// HasCommit returns true if shard already contains commitHash in its local Git-DAG history
	// (preventing stale waking peers from triggering redundant reverse capsule exports).
	HasCommit(shard, commitHash string) bool
	ExportShardDelta(ctx context.Context, shard, sinceCommit string) ([]bstack.SyncDeltaEnvelope, bool, error)
	ExportPolicy(ctx context.Context) (bstack.SyncDeltaEnvelope, bool, error)
	ApplyIncomingEnvelope(ctx context.Context, senderPub, frameHash string, env bstack.SyncDeltaEnvelope) error
	OnPeerAuthenticated(peer AuthenticatedPeer, path string)
	// Optional Hub first-contact signaling (nil in pure zero-Hub mode).
	PublishSignalingCard(ctx context.Context, targetPub string, sealedCard []byte) error
	FetchSignalingCards(ctx context.Context) ([]SignalingCardEnvelope, error)
	// Optional Hub TURN relay credential lease (invoked ONLY if direct LAN + STUN ICE fail).
	FetchTURNCredentials(ctx context.Context) ([]TURNServerSpec, error)
}

// MeshConfig configures the asynchronous Device-to-Device P2P GASP mesh.
type MeshConfig struct {
	ListenAddr        string        // UDP listen addr for direct QUIC (default ":0")
	AllowFallbackPort bool          // if ListenAddr is busy, fall back cleanly to ephemeral ":0"
	LANMulticast      string        // LAN multicast addr (default DefaultLANMulticastAddr)
	LANUnicastDsts   []string      // optional direct UDP peers for deterministic tests
	DisableLAN       bool          // disable LAN multicast beacons
	DisablePortMap   bool          // disable UPnP/NAT-PMP port mapping (e.g. in tests)
	DisableRoamWatch bool          // disable background network-roam/sleep-wake monitor
	RoamCheckPeriod  time.Duration // interval for interface/clock-jump check (default 5s)
	AllowLoopback    bool          // allow loopback ICE candidates (for tests)
	STUNURLs         []string      // explicit STUN/TURN URLs (in addition to Hub hosts:3478)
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
	RoamEvents          uint64       `json:"roamEvents,omitempty"`
	TURNFallbacks       uint64       `json:"turnFallbacks,omitempty"`
	LastError           string       `json:"lastError,omitempty"`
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
	sessions     map[string]*peerSession // peerSessionKey(deviceID, pubHex) -> active direct QUIC GASP session
	dialAttempt  map[string]time.Time
	iceWaiters   map[string]chan ICECard // sessionID -> answer card waiter
	iceHandled   map[string]time.Time    // offer sessionID -> handled time
	lastAuthErr  string
	turnCacheMu  sync.Mutex
	turnCache    []TURNServerSpec

	directBytesSent     atomic.Uint64
	directBytesRecv     atomic.Uint64
	directEnvelopesSent atomic.Uint64
	directEnvelopesRecv atomic.Uint64
	roamEvents          atomic.Uint64
	turnFallbacks       atomic.Uint64

	rdvWakeCh chan struct{}
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func peerSessionKey(deviceID, pubHex string) string {
	if d := strings.ToLower(strings.TrimSpace(deviceID)); d != "" {
		return d
	}
	return strings.ToLower(strings.TrimSpace(pubHex))
}

func peerTieBreakKey(pubHex, deviceID string) string {
	return strings.ToLower(strings.TrimSpace(pubHex)) + "|" + strings.ToLower(strings.TrimSpace(deviceID))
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
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(parent, "udp", listenAddr)
	if err != nil && cfg.AllowFallbackPort && listenAddr != ":0" {
		pc, err = lc.ListenPacket(parent, "udp", ":0")
	}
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

	if core.IsOfflineEnv() {
		cfg.DisablePortMap = true
		cfg.DisableLAN = true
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
	if !cfg.DisableRoamWatch {
		m.wg.Go(func() { m.roamWatchLoop(ctx) })
	}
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
	for _, s := range active {
		if s.done != nil {
			<-s.done
		}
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

// BroadcastEnvelope seals a single envelope and delivers it directly over QUIC GASP to all connected
// non-revoked peers.
func (m *Mesh) BroadcastEnvelope(ctx context.Context, env bstack.SyncDeltaEnvelope) (delivered []string, allActivePeersReached bool, err error) {
	return m.BroadcastEnvelopes(ctx, []bstack.SyncDeltaEnvelope{env})
}

// BroadcastEnvelopes seals 1..N envelopes (a single control/small-delta frame or a multi-chunk
// shard transfer) and delivers them directly over QUIC GASP to all connected non-revoked peers.
// Single small envelopes travel on the fast control stream; multi-chunk or >256 KiB transfers
// stream sequentially over one dedicated QUIC uni-stream with zero head-of-line blocking and
// constant <1 MiB memory overhead.
func (m *Mesh) BroadcastEnvelopes(ctx context.Context, envs []bstack.SyncDeltaEnvelope) (delivered []string, allActivePeersReached bool, err error) {
	if m == nil || len(envs) == 0 {
		return nil, false, nil
	}
	cfg := m.host.GroupConfig()
	if cfg == nil {
		return nil, false, nil
	}
	localPub := strings.ToLower(strings.TrimSpace(m.host.LocalPubHex()))
	sealed := make([]sealedGASPChunk, 0, len(envs))
	for _, env := range envs {
		ensureSyncedEnvelopeSender(&env, localPub)
		wire, sErr := cfg.SealSyncEnvelope(env)
		if sErr != nil {
			return nil, false, sErr
		}
		fh := bstack.ComputeSyncFrameHash(cfg.GroupTag, localPub, wire)
		sealed = append(sealed, sealedGASPChunk{frameHash: fh, wire: wire})
	}

	sessions := m.snapshotSessions()
	if len(sessions) == 0 {
		return nil, false, nil
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	delivKeys := make(map[string]bool)
	for _, ps := range sessions {
		if cfg.IsPeerRevoked(ps.peer.DeviceID, ps.peer.PubHex) {
			ps.close()
			continue
		}
		wg.Go(func() {
			if aErr := ps.sendChunksAndWaitAck(ctx, sealed); aErr == nil {
				mu.Lock()
				delivered = append(delivered, ps.peer.PubHex)
				delivKeys[peerSessionKey(ps.peer.DeviceID, ps.peer.PubHex)] = true
				delivKeys[strings.ToLower(strings.TrimSpace(ps.peer.PubHex))] = true
				mu.Unlock()
			}
		})
	}
	wg.Wait()

	// Check whether every non-revoked remote paired peer in cfg.Devices received direct delivery!
	remoteCount := 0
	allReached := true
	for _, d := range cfg.Devices {
		if d.RevokedAt > 0 || isLocalDevice(d, cfg.LocalDeviceID, localPub) {
			continue
		}
		remoteCount++
		if !delivKeys[peerSessionKey(d.DeviceID, d.PubHex)] && !delivKeys[strings.ToLower(strings.TrimSpace(d.PubHex))] {
			allReached = false
		}
	}
	return delivered, remoteCount > 0 && allReached, nil
}

func isLocalDevice(d bstack.SyncDevice, localDeviceID, localPub string) bool {
	if localDeviceID != "" && d.DeviceID != "" {
		return strings.EqualFold(d.DeviceID, localDeviceID)
	}
	return strings.EqualFold(d.PubHex, localPub)
}

// DisconnectRevoked immediately drops any live direct session whose peer pubkey or deviceID is now revoked.
func (m *Mesh) DisconnectRevoked() {
	if m == nil {
		return
	}
	cfg := m.host.GroupConfig()
	if cfg == nil {
		return
	}
	for _, ps := range m.snapshotSessions() {
		if cfg.IsPeerRevoked(ps.peer.DeviceID, ps.peer.PubHex) {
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
		RoamEvents:          m.roamEvents.Load(),
		TURNFallbacks:       m.turnFallbacks.Load(),
	}
	m.mu.RLock()
	st.LastError = m.lastAuthErr
	m.mu.RUnlock()
	if m.portMap != nil {
		if ip, port, proto := m.portMap.ExternalAddr(); ip != nil && port > 0 {
			st.ExternalAddr = net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
			st.PortMapProtocol = proto
		}
	}

	liveByKey := make(map[string]PeerStatus)
	for _, ps := range m.snapshotSessions() {
		pSt := ps.status()
		liveByKey[peerSessionKey(pSt.DeviceID, pSt.PubHex)] = pSt
	}
	st.ConnectedDirect = len(liveByKey)

	localPub := strings.ToLower(strings.TrimSpace(m.host.LocalPubHex()))
	cfg := m.host.GroupConfig()
	seen := make(map[string]bool)
	if cfg != nil {
		for _, d := range cfg.Devices {
			pub := strings.ToLower(strings.TrimSpace(d.PubHex))
			if d.RevokedAt > 0 || pub == "" || isLocalDevice(d, cfg.LocalDeviceID, localPub) {
				continue
			}
			k := peerSessionKey(d.DeviceID, pub)
			seen[k] = true
			if pSt, ok := liveByKey[k]; ok {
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
	for k, pSt := range liveByKey {
		if !seen[k] {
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

func (m *Mesh) sessionPath(key string) (string, bool) {
	m.mu.RLock()
	ps, ok := m.sessions[strings.ToLower(strings.TrimSpace(key))]
	m.mu.RUnlock()
	if !ok || ps == nil {
		return "", false
	}
	return ps.path, true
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
	epochAuthB64 := ""
	if strings.TrimSpace(cfg.EpochKeyB64) != "" && localPub != "" {
		if rawAuth, sErr := cfg.SealSyncOpaque("nektar-brc103-hello-v1", localPub, []byte(strings.ToLower(cfg.GroupTag)+"|"+localPub)); sErr == nil {
			epochAuthB64 = base64.StdEncoding.EncodeToString(rawAuth)
		}
	}
	ap, err := AuthenticateQUICConn(ctx, qconn, BRC103HandshakeConfig{
		Wallet:       m.host.Wallet(),
		GroupTag:     cfg.GroupTag,
		DeviceID:     cfg.LocalDeviceID,
		Label:        cfg.LocalLabel,
		Epoch:        cfg.Epoch,
		EpochAuthB64: epochAuthB64,
		IsInitiator:  isInitiator,
		VerifyEpochAuth: func(peerPub, peerDeviceID, authB64 string) error {
			cur := m.host.GroupConfig()
			if cur == nil {
				return errors.New("sync group unavailable")
			}
			if strings.TrimSpace(cur.EpochKeyB64) == "" {
				return nil
			}
			if strings.TrimSpace(authB64) == "" {
				return errors.New("missing sync group epoch key proof")
			}
			wire, dErr := base64.StdEncoding.DecodeString(strings.TrimSpace(authB64))
			if dErr != nil {
				return errors.New("malformed sync group epoch key proof")
			}
			// Check peer revocation using per-device awareness instead of coarse pubkey-only rejection.
			if cur.IsPeerRevoked(peerDeviceID, peerPub) {
				return errors.New("device revoked")
			}
			plain, oErr := cur.OpenSyncOpaque("nektar-brc103-hello-v1", peerPub, wire)
			if oErr != nil {
				return errors.New("invalid sync group epoch key proof")
			}
			want := strings.ToLower(cur.GroupTag) + "|" + strings.ToLower(strings.TrimSpace(peerPub))
			if string(plain) != want {
				return errors.New("sync group epoch key proof binding mismatch")
			}
			return nil
		},
		IsAllowed: func(peerPub, peerDeviceID string) error {
			cur := m.host.GroupConfig()
			if cur == nil {
				return errors.New("sync group unavailable")
			}
			if (peerDeviceID != "" && cur.LocalDeviceID != "" && strings.EqualFold(peerDeviceID, cur.LocalDeviceID)) ||
				(peerDeviceID == "" && strings.EqualFold(peerPub, localPub)) {
				return errors.New("self connection rejected")
			}
			if cur.IsPeerRevoked(peerDeviceID, peerPub) {
				return errors.New("device revoked")
			}
			return nil
		},
	})
	if err != nil {
		m.mu.Lock()
		m.lastAuthErr = fmt.Sprintf("%s: %v", path, err)
		m.mu.Unlock()
		_ = qconn.CloseWithError(2, "brc103 auth failed")
		if cleanup != nil {
			cleanup()
		}
		return fmt.Errorf("%w: %w", errPeerAuthFailed, err)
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
	key := peerSessionKey(ap.DeviceID, ap.PubHex)
	m.mu.Lock()
	old := m.sessions[key]
	m.sessions[key] = ps
	m.lastAuthErr = ""
	m.mu.Unlock()
	if old != nil && old != ps {
		old.close()
	}
	m.host.OnPeerAuthenticated(ap, path)
	return nil
}

func (m *Mesh) onLANDiscovered(ctx context.Context, p LANPeer) {
	cfg := m.host.GroupConfig()
	localPub := strings.ToLower(strings.TrimSpace(m.host.LocalPubHex()))
	localDev := ""
	if cfg != nil {
		localDev = cfg.LocalDeviceID
	}
	remotePub := strings.ToLower(strings.TrimSpace(p.PubHex))
	if remotePub == "" || (p.DeviceID != "" && localDev != "" && strings.EqualFold(p.DeviceID, localDev)) {
		return
	}
	if p.DeviceID == "" && remotePub == localPub {
		return
	}
	sessKey := peerSessionKey(p.DeviceID, remotePub)
	dialKey := sessKey
	cooldown := dialCooldownPeriod
	if curPath, ok := m.sessionPath(sessKey); ok {
		if curPath != PathTURNRelay {
			return
		}
		// Seamlessly upgrade an active TURN relay session back to 0-sat direct LAN QUIC
		// once both devices are reachable on the same Wi-Fi/LAN subnet.
		dialKey = sessKey + ":lan-upgrade"
		cooldown = lanUpgradeCooldown
	}
	// Deterministic tie-breaking: lexicographically smaller (pubHex|deviceID) dials on LAN,
	// while the larger peer accepts incoming QUIC on its already-open listener!
	if peerTieBreakKey(localPub, localDev) > peerTieBreakKey(remotePub, p.DeviceID) {
		return
	}
	if !m.allowDialAttemptWith(dialKey, cooldown) {
		return
	}
	go func() {
		_ = m.DialDirect(ctx, p.Addr, PathDirectLAN)
	}()
}

func (m *Mesh) allowDialAttempt(pubHex string) bool {
	return m.allowDialAttemptWith(pubHex, dialCooldownPeriod)
}

func (m *Mesh) allowDialAttemptWith(pubHex string, cooldown time.Duration) bool {
	key := strings.ToLower(strings.TrimSpace(pubHex))
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if last, ok := m.dialAttempt[key]; ok && now.Sub(last) < cooldown {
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
		card, oErr := OpenICECard(cfg, env.WriterPub, env.Sealed)
		if oErr != nil {
			continue
		}
		if card.DeviceID != "" && cfg.LocalDeviceID != "" && strings.EqualFold(card.DeviceID, cfg.LocalDeviceID) {
			continue
		}
		if card.DeviceID == "" && strings.EqualFold(env.WriterPub, localPub) {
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
		if d.RevokedAt > 0 || isLocalDevice(d, cfg.LocalDeviceID, localPub) {
			continue
		}
		if !m.hasSession(peerSessionKey(d.DeviceID, d.PubHex)) {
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
	if fromPub == "" || cfg.IsPeerRevoked(card.DeviceID, fromPub) {
		return
	}
	if card.DeviceID != "" && cfg.LocalDeviceID != "" && strings.EqualFold(card.DeviceID, cfg.LocalDeviceID) {
		return
	}
	if card.DeviceID == "" && fromPub == localPub {
		return
	}
	sessKey := peerSessionKey(card.DeviceID, fromPub)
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
		if m.hasSession(sessKey) || !m.claimOfferSession(card.SessionID) {
			return
		}
		go m.answerICEOffer(ctx, cfg, localPub, card)
	case "announce":
		if m.hasSession(sessKey) || !m.allowDialAttempt(sessKey) {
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
		err := m.DialDirect(ctx, addr, "")
		if err == nil {
			return
		}
		// If direct QUIC connected and ONLY BRC-103 auth failed (e.g. awaiting desktop wallet approval
		// or peer revoked), do not escalate to WAN ICE/TURN — wait for the next direct retry.
		if errors.Is(err, errPeerAuthFailed) {
			return
		}
	}
	// Step 2: Deterministic tie-breaking for WAN ICE hole punching (smaller pubHex|deviceID sends ICE offer).
	if peerTieBreakKey(localPub, cfg.LocalDeviceID) >= peerTieBreakKey(card.FromPub, card.DeviceID) {
		return
	}
	m.initiateICEOffer(ctx, cfg, localPub, card.FromPub, peerSessionKey(card.DeviceID, card.FromPub))
}

func (m *Mesh) initiateICEOffer(ctx context.Context, cfg *bstack.SyncGroupConfig, localPub, targetPub, targetSessKey string) {
	// Attempt 1: 0-sat direct/STUN ICE hole punching.
	err := m.runICEOfferAttempt(ctx, cfg, localPub, targetPub, nil, false)
	if err == nil || errors.Is(err, errPeerAuthFailed) {
		return
	}
	if ctx.Err() != nil || m.hasSession(targetSessKey) {
		return
	}
	// Attempt 2 (only if direct LAN + STUN ICE failed, e.g. double symmetric CGNAT):
	// fetch cached/fresh short-lived TURN credentials (BRC-105 metered on commercial Hubs) and retry over TURN!
	turnSpecs := m.getTURNCredentials(ctx)
	if len(turnSpecs) == 0 {
		return
	}
	m.turnFallbacks.Add(1)
	_ = m.runICEOfferAttempt(ctx, cfg, localPub, targetPub, turnSpecs, true)
}

func (m *Mesh) runICEOfferAttempt(ctx context.Context, cfg *bstack.SyncGroupConfig, localPub, targetPub string, turnSpecs []TURNServerSpec, forceRelay bool) error {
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
		IsOfferer:      true,
		SessionID:      sid,
		FromPub:        localPub,
		TargetPub:      targetPub,
		DeviceID:       cfg.LocalDeviceID,
		Label:          cfg.LocalLabel,
		Epoch:          cfg.Epoch,
		STUNURLs:       m.resolveSTUNURLs(cfg),
		TURNServers:    turnSpecs,
		ForceTURNRelay: forceRelay,
		AllowLoopback:  m.cfg.AllowLoopback,
		ServerTLS:      m.serverTLS,
		ClientTLS:      m.clientTLS,
		RemoteCardCh:   ansCh,
		EmitLocalCard: func(c ICECard) error {
			sealed, sErr := SealICECard(cfg, c)
			if sErr != nil {
				return sErr
			}
			return m.host.PublishSignalingCard(ctx, targetPub, sealed)
		},
	})
	if err != nil {
		return err
	}
	return m.attachQUICConn(ctx, qconn, true, path, cleanup)
}

func (m *Mesh) answerICEOffer(ctx context.Context, cfg *bstack.SyncGroupConfig, localPub string, offer ICECard) {
	remCh := make(chan ICECard, 1)
	remCh <- offer
	var turnSpecs []TURNServerSpec
	if offer.RelayOnly {
		turnSpecs = m.getTURNCredentials(ctx)
	}
	qconn, path, cleanup, err := EstablishICEQUIC(ctx, ICEEstablishConfig{
		IsOfferer:      false,
		SessionID:      offer.SessionID,
		FromPub:        localPub,
		TargetPub:      offer.FromPub,
		DeviceID:       cfg.LocalDeviceID,
		Label:          cfg.LocalLabel,
		Epoch:          cfg.Epoch,
		STUNURLs:       m.resolveSTUNURLs(cfg),
		TURNServers:    turnSpecs,
		ForceTURNRelay: offer.RelayOnly && len(turnSpecs) > 0,
		AllowLoopback:  m.cfg.AllowLoopback,
		ServerTLS:      m.serverTLS,
		ClientTLS:      m.clientTLS,
		RemoteCardCh:   remCh,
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

func (m *Mesh) getTURNCredentials(ctx context.Context) []TURNServerSpec {
	now := time.Now().Unix()
	m.turnCacheMu.Lock()
	var valid []TURNServerSpec
	for _, ts := range m.turnCache {
		if ts.ExpiresAt == 0 || ts.ExpiresAt > now+int64(turnCacheSafetyLead.Seconds()) {
			valid = append(valid, ts)
		}
	}
	if len(valid) > 0 {
		out := append([]TURNServerSpec(nil), valid...)
		m.turnCacheMu.Unlock()
		return out
	}
	m.turnCacheMu.Unlock()

	fCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	fresh, err := m.host.FetchTURNCredentials(fCtx)
	if err != nil || len(fresh) == 0 {
		return nil
	}
	m.turnCacheMu.Lock()
	m.turnCache = append([]TURNServerSpec(nil), fresh...)
	m.turnCacheMu.Unlock()
	return fresh
}

func (m *Mesh) roamWatchLoop(ctx context.Context) {
	period := m.cfg.RoamCheckPeriod
	if period <= 0 {
		period = defaultRoamInterval
	}
	lastHash := localInterfaceSnapshotHash()
	lastMono := time.Now()
	lastWall := lastMono.Round(0)

	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			nowMono := time.Now()
			nowWall := nowMono.Round(0)
			monoElapsed := nowMono.Sub(lastMono)
			wallElapsed := nowWall.Sub(lastWall)
			drift := wallElapsed - monoElapsed
			if drift < 0 {
				drift = -drift
			}
			sleepWake := drift > sleepJumpThreshold
			curHash := localInterfaceSnapshotHash()
			netChanged := curHash != lastHash
			lastMono = nowMono
			lastWall = nowWall
			lastHash = curHash
			if sleepWake || netChanged {
				m.HandleNetworkOrWakeEvent(ctx, sleepWake, netChanged)
			}
		}
	}
}

// HandleNetworkOrWakeEvent reacts immediately to Wi-Fi/hotspot interface roaming or laptop sleep/wake:
// clears dial cooldowns, probes active sessions (dropping dead ones fast), renews UPnP/NAT-PMP,
// bursts LAN discovery beacons, and triggers Hub first-contact rendezvous.
func (m *Mesh) HandleNetworkOrWakeEvent(ctx context.Context, sleepWake, netChanged bool) {
	if m == nil {
		return
	}
	m.roamEvents.Add(1)
	m.mu.Lock()
	clear(m.dialAttempt)
	m.mu.Unlock()

	// Probe existing sessions immediately; sessions that don't pong within 2s are torn down cleanly.
	for _, ps := range m.snapshotSessions() {
		go func(s *peerSession) {
			s.sendPing(ctx)
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-s.done:
				return
			case <-timer.C:
				if s.missedPings.Load() > 0 && (sleepWake || netChanged) {
					s.close()
				}
			}
		}(ps)
	}
	if m.portMap != nil {
		m.portMap.ForceRenew()
	}
	if m.lanDisc != nil {
		m.lanDisc.ForceAnnounce()
	}
	m.TriggerRendezvous()
}

func localInterfaceSnapshotHash() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var entries []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range addrs {
			entries = append(entries, iface.Name+"="+a.String())
		}
	}
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	return hex.EncodeToString(sum[:8])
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
