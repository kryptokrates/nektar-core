package p2pgasp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/quic-go/quic-go"

	"github.com/kryptokrates/nektar-core/bstack"
)

const (
	quicALPN           = "nektar-gasp-p2p/1"
	iceCardDomain      = "nektar-sync-ice-v1"
	iceGatherTimeout   = 4 * time.Second
	iceDialTimeout     = 12 * time.Second
	directDialTimeout  = 4 * time.Second

	// PathDirectLAN indicates a direct LAN UDP/QUIC session with zero Hub traffic.
	PathDirectLAN = "direct-lan-quic"
	// PathDirectWAN indicates a direct WAN hole-punched or port-mapped QUIC session with zero Hub relay.
	PathDirectWAN = "direct-wan-ice-quic"
	// PathTURNRelay indicates an ICE TURN-relayed QUIC session (symmetric CGNAT fallback).
	PathTURNRelay = "turn-relay-quic"
)

// TURNServerSpec carries short-lived RFC 5766/8656 TURN REST credentials returned by a Hub.
type TURNServerSpec struct {
	URLs       []string
	Username   string
	Credential string //nolint:gosec // short-lived runtime TURN REST token
	ExpiresAt  int64
}

// ICECard is a tiny (~1 KB) signaling knock exchanged over a Hub's ephemeral rendezvous
// endpoint (always sealed end-to-end with AES-256-GCM under the SyncGroup epoch key).
type ICECard struct {
	Version     int      `json:"v"`
	SessionID   string   `json:"sid,omitempty"`
	FromPub     string   `json:"fromPub"`
	TargetPub   string   `json:"targetPub,omitempty"`
	DeviceID    string   `json:"deviceId"`
	Label       string   `json:"label,omitempty"`
	Role        string   `json:"role"` // "announce" | "offer" | "answer"
	Ufrag       string   `json:"ufrag,omitempty"`
	Pwd         string   `json:"pwd,omitempty"`
	Candidates  []string `json:"candidates,omitempty"`
	DirectAddrs []string `json:"directAddrs,omitempty"`
	RelayOnly   bool     `json:"relayOnly,omitempty"`
	Epoch       uint64   `json:"epoch"`
	CreatedAt   int64    `json:"createdAt"`
}

// SealICECard encrypts card under cfg's current epoch key bound to (iceCardDomain, groupTag, epoch, fromPub).
func SealICECard(cfg *bstack.SyncGroupConfig, card ICECard) ([]byte, error) {
	if cfg == nil {
		return nil, errors.New("p2pgasp: nil sync group config")
	}
	card.Version = 1
	card.FromPub = strings.ToLower(strings.TrimSpace(card.FromPub))
	card.TargetPub = strings.ToLower(strings.TrimSpace(card.TargetPub))
	if card.CreatedAt == 0 {
		card.CreatedAt = time.Now().Unix()
	}
	raw, err := json.Marshal(card)
	if err != nil {
		return nil, err
	}
	return cfg.SealSyncOpaque(iceCardDomain, card.FromPub, raw)
}

// OpenICECard decrypts and authenticates an opaque ICE signaling card from senderPub.
func OpenICECard(cfg *bstack.SyncGroupConfig, senderPub string, wire []byte) (ICECard, error) {
	if cfg == nil {
		return ICECard{}, errors.New("p2pgasp: nil sync group config")
	}
	sPub := strings.ToLower(strings.TrimSpace(senderPub))
	plain, err := cfg.OpenSyncOpaque(iceCardDomain, sPub, wire)
	if err != nil {
		return ICECard{}, err
	}
	var card ICECard
	if err := json.Unmarshal(plain, &card); err != nil || card.Version != 1 {
		return ICECard{}, errors.New("p2pgasp: malformed ICE card")
	}
	if card.FromPub != "" && sPub != "" && !strings.EqualFold(card.FromPub, sPub) {
		return ICECard{}, errors.New("p2pgasp: ICE card fromPub mismatch")
	}
	if card.FromPub == "" {
		card.FromPub = sPub
	}
	return card, nil
}

// newEphemeralQUICTLSConfigs builds ephemeral Ed25519 TLS 1.3 configs for P2P QUIC sessions.
// TLS 1.3 provides forward-secret transport encryption while BRC-103 on stream 0 authenticates BSV identities.
func newEphemeralQUICTLSConfigs() (serverTLS, clientTLS *tls.Config, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("p2pgasp: generate ephemeral tls key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("p2pgasp: create ephemeral tls cert: %w", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	serverTLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{quicALPN},
	}
	clientTLS = &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // BRC-103 mutual BSV identity authentication runs on QUIC stream 0
		NextProtos:         []string{quicALPN},
	}
	return serverTLS, clientTLS, nil
}

func defaultQUICConfig() *quic.Config {
	return &quic.Config{
		KeepAlivePeriod:       15 * time.Second,
		MaxIdleTimeout:        60 * time.Second,
		MaxIncomingStreams:    32,
		MaxIncomingUniStreams: 64,
	}
}

// singlePeerPacketConn adapts a connected *ice.Conn (net.Conn over nominated UDP/ICE pair)
// into a net.PacketConn so quic-go can establish TLS 1.3 multiplexed streams directly across NAT!
type singlePeerPacketConn struct {
	iceConn    *ice.Conn
	agent      *ice.Agent
	localAddr  net.Addr
	remoteAddr net.Addr
	closeOnce  sync.Once
}

func newSinglePeerPacketConn(ic *ice.Conn, agent *ice.Agent) *singlePeerPacketConn {
	return &singlePeerPacketConn{
		iceConn:    ic,
		agent:      agent,
		localAddr:  ic.LocalAddr(),
		remoteAddr: ic.RemoteAddr(),
	}
}

func (c *singlePeerPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.iceConn.Read(p)
	return n, c.remoteAddr, err
}

func (c *singlePeerPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.iceConn.Write(p)
}

func (c *singlePeerPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.iceConn != nil {
			err = c.iceConn.Close()
		}
		if c.agent != nil {
			_ = c.agent.Close()
		}
	})
	return err
}

func (c *singlePeerPacketConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *singlePeerPacketConn) SetDeadline(t time.Time) error      { return c.iceConn.SetDeadline(t) }
func (c *singlePeerPacketConn) SetReadDeadline(t time.Time) error  { return c.iceConn.SetReadDeadline(t) }
func (c *singlePeerPacketConn) SetWriteDeadline(t time.Time) error { return c.iceConn.SetWriteDeadline(t) }

type silentPionLogger struct{}

func (silentPionLogger) Trace(string)          {}
func (silentPionLogger) Tracef(string, ...any) {}
func (silentPionLogger) Debug(string)          {}
func (silentPionLogger) Debugf(string, ...any) {}
func (silentPionLogger) Info(string)           {}
func (silentPionLogger) Infof(string, ...any)  {}
func (silentPionLogger) Warn(string)           {}
func (silentPionLogger) Warnf(string, ...any)  {}
func (silentPionLogger) Error(string)          {}
func (silentPionLogger) Errorf(string, ...any) {}

type silentPionLoggerFactory struct{}

func (silentPionLoggerFactory) NewLogger(string) logging.LeveledLogger { return silentPionLogger{} }

// ICEEstablishConfig drives one RFC 8445 ICE + QUIC session negotiation between two peers.
type ICEEstablishConfig struct {
	IsOfferer      bool
	SessionID      string
	FromPub        string
	TargetPub      string
	DeviceID       string
	Label          string
	Epoch          uint64
	STUNURLs       []string
	TURNServers    []TURNServerSpec
	ForceTURNRelay bool // when true, restricts ICE candidates to TURN relays (symmetric CGNAT fallback / tests)
	AllowLoopback  bool
	ServerTLS      *tls.Config
	ClientTLS      *tls.Config
	EmitLocalCard  func(ICECard) error
	RemoteCardCh   <-chan ICECard
}

// EstablishICEQUIC gathers RFC 8445 ICE candidates (Host + STUN srflx + optional TURN),
// exchanges signaling cards, punches through NAT, and upgrades the nominated pair to QUIC.
func EstablishICEQUIC(ctx context.Context, cfg ICEEstablishConfig) (*quic.Conn, string, func(), error) {
	agent, err := newICEAgent(cfg.STUNURLs, cfg.TURNServers, cfg.AllowLoopback, cfg.ForceTURNRelay)
	if err != nil {
		return nil, "", nil, err
	}
	cands, ufrag, pwd, err := gatherICECandidates(ctx, agent)
	if err != nil {
		_ = agent.Close()
		return nil, "", nil, err
	}
	role := "answer"
	if cfg.IsOfferer {
		role = "offer"
	}
	localCard := ICECard{
		Version:    1,
		SessionID:  cfg.SessionID,
		FromPub:    cfg.FromPub,
		TargetPub:  cfg.TargetPub,
		DeviceID:   cfg.DeviceID,
		Label:      cfg.Label,
		Role:       role,
		Ufrag:      ufrag,
		Pwd:        pwd,
		Candidates: cands,
		RelayOnly:  cfg.ForceTURNRelay,
		Epoch:      cfg.Epoch,
		CreatedAt:  time.Now().Unix(),
	}
	if cfg.EmitLocalCard != nil {
		if err := cfg.EmitLocalCard(localCard); err != nil {
			_ = agent.Close()
			return nil, "", nil, fmt.Errorf("p2pgasp: emit local ICE card: %w", err)
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, iceDialTimeout)
	defer cancel()

	var remoteCard ICECard
	select {
	case rc, ok := <-cfg.RemoteCardCh:
		if !ok {
			_ = agent.Close()
			return nil, "", nil, errors.New("p2pgasp: remote ICE card channel closed")
		}
		remoteCard = rc
	case <-dialCtx.Done():
		_ = agent.Close()
		return nil, "", nil, fmt.Errorf("p2pgasp: waiting for remote ICE card: %w", dialCtx.Err())
	}

	if err := addRemoteICECandidates(agent, remoteCard.Candidates); err != nil {
		_ = agent.Close()
		return nil, "", nil, err
	}
	var ic *ice.Conn
	if cfg.IsOfferer {
		ic, err = agent.Dial(dialCtx, remoteCard.Ufrag, remoteCard.Pwd)
	} else {
		ic, err = agent.Accept(dialCtx, remoteCard.Ufrag, remoteCard.Pwd)
	}
	if err != nil {
		_ = agent.Close()
		return nil, "", nil, fmt.Errorf("p2pgasp: ICE connect: %w", err)
	}

	pathKind := classifyICEPath(agent)
	pktConn := newSinglePeerPacketConn(ic, agent)
	qconn, cleanup, err := upgradePacketConnToQUIC(dialCtx, pktConn, cfg.IsOfferer, cfg.ServerTLS, cfg.ClientTLS)
	if err != nil {
		_ = pktConn.Close()
		return nil, "", nil, err
	}
	return qconn, pathKind, cleanup, nil
}

func newICEAgent(stunURLs []string, turnServers []TURNServerSpec, allowLoopback, forceRelay bool) (*ice.Agent, error) {
	var uris []*stun.URI
	for _, raw := range stunURLs {
		uStr := strings.TrimSpace(raw)
		if uStr == "" {
			continue
		}
		if !strings.Contains(uStr, ":") {
			uStr += ":3478"
		}
		if !strings.HasPrefix(uStr, "stun:") && !strings.HasPrefix(uStr, "turn:") && !strings.HasPrefix(uStr, "turns:") {
			uStr = "stun:" + uStr
		}
		if u, err := stun.ParseURI(uStr); err == nil && u != nil {
			uris = append(uris, u)
		}
	}
	for _, ts := range turnServers {
		for _, raw := range ts.URLs {
			uStr := strings.TrimSpace(raw)
			if uStr == "" {
				continue
			}
			if !strings.HasPrefix(uStr, "turn:") && !strings.HasPrefix(uStr, "turns:") {
				uStr = "turn:" + uStr
			}
			if u, err := stun.ParseURI(uStr); err == nil && u != nil {
				u.Username = ts.Username
				u.Password = ts.Credential
				uris = append(uris, u)
			}
		}
	}
	opts := []ice.AgentOption{
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}),
		ice.WithLoggerFactory(silentPionLoggerFactory{}),
	}
	if allowLoopback {
		opts = append(opts, ice.WithIncludeLoopback())
	}
	if forceRelay {
		opts = append(opts, ice.WithCandidateTypes([]ice.CandidateType{ice.CandidateTypeRelay}))
	}
	if len(uris) > 0 {
		opts = append(opts, ice.WithUrls(uris))
	}
	return ice.NewAgentWithOptions(opts...)
}

func gatherICECandidates(ctx context.Context, agent *ice.Agent) (cands []string, ufrag, pwd string, err error) {
	ufrag, pwd, err = agent.GetLocalUserCredentials()
	if err != nil {
		return nil, "", "", err
	}
	var mu sync.Mutex
	doneCh := make(chan struct{})
	var closeOnce sync.Once
	if err := agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			closeOnce.Do(func() { close(doneCh) })
			return
		}
		mu.Lock()
		cands = append(cands, c.Marshal())
		mu.Unlock()
	}); err != nil {
		return nil, "", "", err
	}
	if err := agent.GatherCandidates(); err != nil {
		return nil, "", "", err
	}
	gCtx, cancel := context.WithTimeout(ctx, iceGatherTimeout)
	defer cancel()
	select {
	case <-doneCh:
	case <-gCtx.Done():
	}
	mu.Lock()
	out := append([]string(nil), cands...)
	mu.Unlock()
	if len(out) == 0 {
		return nil, "", "", errors.New("p2pgasp: no local ICE candidates gathered")
	}
	return out, ufrag, pwd, nil
}

func addRemoteICECandidates(agent *ice.Agent, rawCands []string) error {
	added := 0
	for _, rc := range rawCands {
		cand, err := ice.UnmarshalCandidate(strings.TrimSpace(rc))
		if err != nil {
			continue
		}
		if err := agent.AddRemoteCandidate(cand); err == nil {
			added++
		}
	}
	if added == 0 {
		return errors.New("p2pgasp: no usable remote ICE candidates")
	}
	return nil
}

func classifyICEPath(agent *ice.Agent) string {
	pair, err := agent.GetSelectedCandidatePair()
	if err != nil || pair == nil || pair.Local == nil || pair.Remote == nil {
		return PathDirectWAN
	}
	if pair.Local.Type() == ice.CandidateTypeRelay || pair.Remote.Type() == ice.CandidateTypeRelay {
		return PathTURNRelay
	}
	if pair.Local.Type() == ice.CandidateTypeHost && pair.Remote.Type() == ice.CandidateTypeHost {
		ip := net.ParseIP(pair.Remote.Address())
		if ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			return PathDirectLAN
		}
	}
	return PathDirectWAN
}

func upgradePacketConnToQUIC(
	ctx context.Context,
	pktConn *singlePeerPacketConn,
	isOfferer bool,
	serverTLS, clientTLS *tls.Config,
) (*quic.Conn, func(), error) {
	tr := &quic.Transport{Conn: pktConn}
	if isOfferer {
		qconn, err := tr.Dial(ctx, pktConn.remoteAddr, clientTLS, defaultQUICConfig())
		if err != nil {
			_ = tr.Close()
			return nil, nil, fmt.Errorf("p2pgasp: quic dial over ICE: %w", err)
		}
		return qconn, func() { _ = tr.Close(); _ = pktConn.Close() }, nil
	}
	ln, err := tr.Listen(serverTLS, defaultQUICConfig())
	if err != nil {
		_ = tr.Close()
		return nil, nil, fmt.Errorf("p2pgasp: quic listen over ICE: %w", err)
	}
	qconn, err := ln.Accept(ctx)
	if err != nil {
		_ = ln.Close()
		_ = tr.Close()
		return nil, nil, fmt.Errorf("p2pgasp: quic accept over ICE: %w", err)
	}
	return qconn, func() { _ = ln.Close(); _ = tr.Close(); _ = pktConn.Close() }, nil
}
