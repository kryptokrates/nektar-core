package p2pgasp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

const (
	// DefaultTURNMinPort and DefaultTURNMaxPort bound the ephemeral UDP relay port
	// range opened on Hub firewalls (500 concurrent relay ports).
	DefaultTURNMinPort = uint16(49152)
	DefaultTURNMaxPort = uint16(49652)

	defaultTURNRealm       = "nektar.run"
	defaultTURNMaxAllocs   = 256
	defaultTURNCredTTL     = time.Hour
	minTURNCredTTL         = time.Minute
	maxTURNCredTTL         = 4 * time.Hour
)

var (
	turnRestrictedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmark testing
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Broadcast
	}
)

// TURNConfig configures a unified zero-CGO RFC 5389 STUN + RFC 5766/8656 TURN server
// bound to a single UDP socket (typically :3478) on a Hub node.
type TURNConfig struct {
	ListenAddr     string
	PublicIP       net.IP
	Realm          string
	SharedSecret   string
	MinPort        uint16
	MaxPort        uint16
	MaxAllocations int
	AllowLoopback  bool // strictly for unit tests; production always denies private/loopback/metadata IPs
}

// STUNTURNServer serves free unauthenticated RFC 5389 STUN Binding Requests AND
// time-bounded HMAC-authenticated RFC 5766/8656 TURN relays on a single UDP port.
type STUNTURNServer struct {
	conn       net.PacketConn
	server     *turn.Server
	addr       string
	port       int
	realm      string
	secret     string
	publicIP   net.IP
	minPort    uint16
	maxPort    uint16
	credsOut   atomic.Uint64
	permDenied atomic.Uint64
	closeOnce  sync.Once
}

// IsPrivateOrRestrictedIP returns true if ip is loopback, RFC1918 private, link-local
// (including cloud metadata 169.254.169.254), CGNAT, multicast, unspecified, or non-global.
// Used by the TURN PermissionHandler to completely prevent SSRF through public Hub relays.
func IsPrivateOrRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() ||
		!addr.IsGlobalUnicast() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, pfx := range turnRestrictedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// StartSTUNTURNServer binds a unified STUN + TURN UDP server on cfg.ListenAddr.
func StartSTUNTURNServer(cfg TURNConfig) (*STUNTURNServer, error) {
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		return nil, errors.New("p2pgasp: turn listen address is empty")
	}
	pubIP := cfg.PublicIP
	if pubIP == nil {
		if cfg.AllowLoopback {
			pubIP = net.IPv4(127, 0, 0, 1)
		} else {
			return nil, errors.New("p2pgasp: turn PublicIP is required")
		}
	}
	if v4 := pubIP.To4(); v4 != nil {
		pubIP = v4
	}
	realm := strings.TrimSpace(cfg.Realm)
	if realm == "" {
		realm = defaultTURNRealm
	}
	secret := strings.TrimSpace(cfg.SharedSecret)
	if secret == "" {
		var rnd [32]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, fmt.Errorf("p2pgasp: generate turn secret: %w", err)
		}
		secret = hex.EncodeToString(rnd[:])
	}
	minPort := cfg.MinPort
	maxPort := cfg.MaxPort
	if minPort == 0 {
		minPort = DefaultTURNMinPort
	}
	if maxPort == 0 {
		maxPort = DefaultTURNMaxPort
	}
	if maxPort < minPort {
		return nil, fmt.Errorf("p2pgasp: invalid turn relay port range %d..%d", minPort, maxPort)
	}
	maxAllocs := cfg.MaxAllocations
	if maxAllocs <= 0 {
		maxAllocs = defaultTURNMaxAllocs
	}

	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("p2pgasp: listen stun/turn %s: %w", listenAddr, err)
	}
	bindAddr := "0.0.0.0"
	if cfg.AllowLoopback {
		bindAddr = "127.0.0.1"
	} else if ua, ok := pc.LocalAddr().(*net.UDPAddr); ok && ua != nil && ua.IP != nil && ua.IP.IsLoopback() {
		bindAddr = "127.0.0.1"
	}

	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelError

	st := &STUNTURNServer{
		conn:     pc,
		addr:     pc.LocalAddr().String(),
		realm:    realm,
		secret:   secret,
		publicIP: pubIP,
		minPort:  minPort,
		maxPort:  maxPort,
	}
	if ua, ok := pc.LocalAddr().(*net.UDPAddr); ok {
		st.port = ua.Port
	}

	permHandler := func(_ net.Addr, peerIP net.IP) bool {
		if cfg.AllowLoopback {
			return true
		}
		if IsPrivateOrRestrictedIP(peerIP) {
			st.permDenied.Add(1)
			return false
		}
		return true
	}

	var srvRef atomic.Pointer[turn.Server]
	quotaHandler := func(_, _ string, _ net.Addr) bool {
		if srv := srvRef.Load(); srv != nil && srv.AllocationCount() >= maxAllocs {
			return false
		}
		return true
	}

	srv, err := turn.NewServer(turn.ServerConfig{
		Realm:         realm,
		LoggerFactory: lf,
		AuthHandler:   turn.LongTermTURNRESTAuthHandler(secret, lf.NewLogger("turn-auth")),
		QuotaHandler:  quotaHandler,
		PacketConnConfigs: []turn.PacketConnConfig{
			{
				PacketConn: pc,
				RelayAddressGenerator: &turn.RelayAddressGeneratorPortRange{
					RelayAddress: pubIP,
					Address:      bindAddr,
					MinPort:      minPort,
					MaxPort:      maxPort,
				},
				PermissionHandler: permHandler,
			},
		},
	})
	if err != nil {
		_ = pc.Close()
		return nil, fmt.Errorf("p2pgasp: start turn server: %w", err)
	}
	srvRef.Store(srv)
	st.server = srv
	return st, nil
}

// IssueCredentials mints short-lived RFC-compatible TURN REST credentials (`expiry:user`)
// valid only on this server instance until now + ttl.
func (s *STUNTURNServer) IssueCredentials(user string, ttl time.Duration) (username, credential string, expiresAt time.Time, err error) {
	if s == nil || s.server == nil {
		return "", "", time.Time{}, errors.New("p2pgasp: turn server not running")
	}
	if ttl <= 0 {
		ttl = defaultTURNCredTTL
	}
	if ttl < minTURNCredTTL {
		ttl = minTURNCredTTL
	}
	if ttl > maxTURNCredTTL {
		ttl = maxTURNCredTTL
	}
	u := strings.TrimSpace(user)
	if u == "" {
		u = "peer"
	}
	if len(u) > 64 {
		u = u[:64]
	}
	uname, pwd, err := turn.GenerateLongTermTURNRESTCredentials(s.secret, u, ttl)
	if err != nil {
		return "", "", time.Time{}, err
	}
	s.credsOut.Add(1)
	return uname, pwd, time.Now().Add(ttl), nil
}

// Addr returns the bound UDP listen address.
func (s *STUNTURNServer) Addr() string {
	if s == nil {
		return ""
	}
	return s.addr
}

// Port returns the bound UDP port.
func (s *STUNTURNServer) Port() int {
	if s == nil {
		return 0
	}
	return s.port
}

// Realm returns the TURN authentication realm.
func (s *STUNTURNServer) Realm() string {
	if s == nil {
		return ""
	}
	return s.realm
}

// Allocations returns the live count of active TURN relay allocations.
func (s *STUNTURNServer) Allocations() int {
	if s == nil || s.server == nil {
		return 0
	}
	return s.server.AllocationCount()
}

// CredsIssued returns the cumulative number of TURN credential leases issued.
func (s *STUNTURNServer) CredsIssued() uint64 {
	if s == nil {
		return 0
	}
	return s.credsOut.Load()
}

// PermissionDenied returns the count of TURN CreatePermission/ChannelBind requests blocked by SSRF filtering.
func (s *STUNTURNServer) PermissionDenied() uint64 {
	if s == nil {
		return 0
	}
	return s.permDenied.Load()
}

// Close shuts down the TURN server and its underlying UDP listener.
func (s *STUNTURNServer) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		if s.server != nil {
			err = s.server.Close()
		}
	})
	return err
}
