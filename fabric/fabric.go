package fabric

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/lightwebinc/interest-relay/distributor"
	"github.com/lightwebinc/interest-relay/publish"
	"github.com/lightwebinc/interest-relay/relay"
	"github.com/lightwebinc/shard-common/interest"
	"github.com/lightwebinc/shard-common/objfmt"
	"github.com/lightwebinc/shard-common/shard"

	"github.com/kryptokrates/nektar-core/eventbus"
)

// MaxSubmissionTopics matches BRC-149 / Paper 006 §4.1 (objfmt.BEEFMaxTopics = 15).
const MaxSubmissionTopics = objfmt.BEEFMaxTopics

// TopicID computes the canonical 32-byte BRC-223 / BRC-148 TopicID = SHA-256(UTF-8 topic name).
func TopicID(topic string) interest.TopicID {
	return interest.TopicID(objfmt.TopicID(topic))
}

// ObjectPlaneGroup derives the BRC-148 domain-tagged multicast group index and IPv6 multicast
// address for topic on the BEEF object plane using Lightweb's shard-common/shard.PlaneEngine.
func ObjectPlaneGroup(domain uint8, shardBits uint, topic string) (uint32, net.IP, error) {
	pe, err := shard.NewPlane(0xFF0E, shard.DefaultGroupID, shardBits, domain)
	if err != nil {
		return 0, nil, err
	}
	tid := objfmt.TopicID(topic)
	idx := pe.GroupIndex(&tid)
	return idx, shard.GroupAddr(0xFF0E, shard.DefaultGroupID, shard.GroupIdx(idx)), nil
}

// EncodeSubmissionRecord encodes a canonical BRC-149 submission record (for interest-relay/publish
// or overlay-bridge ingress), enforcing the Paper 006 §4.1 1..15 topic bound.
func EncodeSubmissionRecord(topics []string, beef []byte) ([]byte, []interest.TopicID, error) {
	if len(topics) == 0 {
		return nil, nil, errors.New("fabric: at least one topic is required")
	}
	if len(beef) == 0 {
		return nil, nil, errors.New("fabric: empty BEEF object")
	}
	clean := make([]string, 0, len(topics))
	ids := make([]interest.TopicID, 0, len(topics))
	seen := make(map[interest.TopicID]bool, len(topics))
	for _, t := range topics {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		id := TopicID(t)
		if seen[id] {
			continue
		}
		seen[id] = true
		clean = append(clean, t)
		ids = append(ids, id)
	}
	if len(clean) == 0 {
		return nil, nil, errors.New("fabric: no non-empty topics")
	}
	if len(clean) > MaxSubmissionTopics {
		return nil, nil, fmt.Errorf("fabric: topic count %d exceeds BRC-149 max %d", len(clean), MaxSubmissionTopics)
	}
	subRec, err := objfmt.EncodeBEEFRecord(clean, beef)
	if err != nil {
		return nil, nil, fmt.Errorf("fabric: encode BRC-149 BEEF record: %w", err)
	}
	return subRec, ids, nil
}

// EncodeDeliveryRecord encodes a BRC-149 submission & delivery record matching Lightweb's
// shard-common/objfmt + interest-relay/distributor wire contract.
func EncodeDeliveryRecord(topics []string, beef []byte) ([]byte, []interest.TopicID, error) {
	subRec, ids, err := EncodeSubmissionRecord(topics, beef)
	if err != nil {
		return nil, nil, err
	}
	return objfmt.EncodeBEEFDelivery(ids[0], subRec), ids, nil
}

// DecodeDeliveryRecord decodes one length-delimited BRC-149 delivery record from r, returning
// its primary TopicID, embedded topic names (when wrapped via objfmt.EncodeBEEFRecord), and raw BEEF bytes.
func DecodeDeliveryRecord(r io.Reader, maxRecord int) (interest.TopicID, []string, []byte, error) {
	var tid interest.TopicID
	if maxRecord <= 0 {
		maxRecord = distributor.DefaultMaxRecord
	}
	var hdr [objfmt.BEEFDeliveryHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return tid, nil, nil, err
	}
	copy(tid[:], hdr[:32])
	objLen := binary.BigEndian.Uint32(hdr[32:36])
	total := objfmt.BEEFDeliveryHeaderSize + int64(objLen)
	if objLen == 0 || total > int64(maxRecord) {
		return tid, nil, nil, fmt.Errorf("fabric: delivery record length %d out of bounds (max %d)", objLen, maxRecord)
	}
	payload := make([]byte, objLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return tid, nil, nil, err
	}
	if beef, names, err := objfmt.SplitBEEFPayload(payload); err == nil && len(beef) > 0 {
		return tid, names, beef, nil
	}
	return tid, nil, payload, nil
}

// HubConfig configures an embedded BRC-223 Topic Interest Receiver + BRC-149 Unicast Distributor on a Hub.
type HubConfig struct {
	UDPListen          string          // UDP address for BRC-223 interest datagrams (e.g. "127.0.0.1:0")
	AllowPrefixes      []netip.Prefix  // allowed sender CIDR prefixes (defaults to loopback 127.0.0.0/8 + ::1/128 when empty)
	Scope              *interest.Scope // optional explicit BRC-148 scope; defaults to AllScope(0x01, 0, ...)
	MaxTopicsPerSender int             // default 512
	MaxSenders         int             // default 4096
	Logger             *slog.Logger
	OnTopicInterest    func(topic interest.TopicID, live bool)
}

// DefaultLoopbackAllowPrefixes returns the fail-closed loopback CIDR allowlist
// used when no explicit WireGuard/private tunnel CIDRs are configured (Paper 017 §9).
func DefaultLoopbackAllowPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}
}

// ParseAllowPrefixes parses a comma-separated list of CIDR prefixes (e.g. "127.0.0.0/8,10.42.0.0/16,fd00::/48").
func ParseAllowPrefixes(csv string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for part := range strings.SplitSeq(csv, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("fabric: invalid CIDR prefix %q: %w", s, err)
		}
		out = append(out, pfx.Masked())
	}
	return out, nil
}

// isAllowedThirdPartyPrefix enforces Paper 017 §9: wildcard or overly broad prefixes
// (IPv4 < /8, IPv6 < /16, including 0.0.0.0/0 and ::/0) can NEVER authorize pointing
// outbound TCP streams at a third-party IP (to != from).
func isAllowedThirdPartyPrefix(pfx netip.Prefix) bool {
	if !pfx.IsValid() {
		return false
	}
	if pfx.Addr().Is4() {
		return pfx.Bits() >= 8
	}
	return pfx.Bits() >= 16
}

// HubInterestServer embeds Lightweb's BRC-223 `shard-common/interest.Receiver` and
// `interest-relay/distributor.Distributor` inside a Hub process, delivering admitted BEEFs
// in O(1) non-blocking TCP streams strictly to subscribers that declared interest in the topic.
type HubInterestServer struct {
	cfg      HubConfig
	log      *slog.Logger
	allow    []netip.Prefix
	pol      *hubInterestPolicy
	rcv      *interest.Receiver
	dist     *distributor.Distributor
	udpConn  *net.UDPConn
	udpAddr  netip.AddrPort
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	stopOnce sync.Once
}

type hubInterestPolicy struct {
	allow []netip.Prefix
	scope *interest.Scope
	quota int
}

func (p *hubInterestPolicy) Identify(src netip.AddrPort) (string, bool) {
	a := src.Addr().Unmap()
	if !a.IsValid() {
		return "", false
	}
	for _, pfx := range p.allow {
		if pfx.Contains(a) {
			return a.String(), true
		}
	}
	return "", false
}

func (p *hubInterestPolicy) Scope(string) *interest.Scope { return p.scope }

func (p *hubInterestPolicy) Bound(_ string, topic interest.TopicID) interest.Bound {
	if p.scope != nil && !p.scope.All() && !p.scope.Contains(topic) {
		return interest.BoundDenied
	}
	return interest.BoundQuota
}

func (p *hubInterestPolicy) Quota(string) int { return p.quota }

func (p *hubInterestPolicy) Note(string, interest.TopicID) interest.Status              { return interest.StatusOK }
func (p *hubInterestPolicy) Notes(string, func(interest.TopicID, interest.Status) bool) {}

func (p *hubInterestPolicy) Honor(_ string, src netip.AddrPort, _ interest.TopicID, d interest.Delivery) interest.Status {
	if d.Kind != interest.DeliverUnicast || d.Encoding != interest.EncodeRecords || d.Port == 0 || !d.Addr.IsValid() || d.Addr.IsUnspecified() {
		return interest.StatusAddressNotHonored
	}
	to, from := d.Addr.Unmap(), src.Addr().Unmap()
	if !from.IsValid() || !to.IsValid() {
		return interest.StatusBadAddress
	}
	// Paper 017 §9: a sender may always direct delivery to its own address (after passing Identify),
	// or across loopback during local single-host operation.
	if to == from || (from.IsLoopback() && to.IsLoopback()) {
		return interest.StatusOK
	}
	// Third-party redirection (to != from) is permitted strictly within an explicit non-wildcard
	// private/tunnel prefix configured by the operator.
	for _, pfx := range p.allow {
		if isAllowedThirdPartyPrefix(pfx) && pfx.Contains(from) && pfx.Contains(to) {
			return interest.StatusOK
		}
	}
	return interest.StatusBadAddress
}

// StartHubInterestServer binds a UDP BRC-223 interest socket and starts the non-blocking BRC-149 distributor.
func StartHubInterestServer(parentCtx context.Context, cfg HubConfig) (*HubInterestServer, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	allow := cfg.AllowPrefixes
	if len(allow) == 0 {
		allow = DefaultLoopbackAllowPrefixes()
	}
	if cfg.MaxTopicsPerSender <= 0 {
		cfg.MaxTopicsPerSender = 512
	}
	if cfg.MaxSenders <= 0 {
		cfg.MaxSenders = 4096
	}
	scope := cfg.Scope
	if scope == nil {
		var gen [16]byte
		copy(gen[:], "nektar-plane-v01")
		if sc, sErr := interest.AllScope(0x01, 0, gen); sErr == nil {
			scope = sc
		}
	}
	listenAddr := strings.TrimSpace(cfg.UDPListen)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	udpResolved, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("fabric: resolve UDP %s: %w", listenAddr, err)
	}
	udpConn, err := net.ListenUDP("udp", udpResolved)
	if err != nil {
		return nil, fmt.Errorf("fabric: listen UDP %s: %w", listenAddr, err)
	}
	ap, err := netip.ParseAddrPort(udpConn.LocalAddr().String())
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}

	dist := distributor.New(distributor.Config{
		Listen: "127.0.0.1:0",
		Logger: cfg.Logger,
	})
	pol := &hubInterestPolicy{
		allow: allow,
		scope: scope,
		quota: cfg.MaxTopicsPerSender,
	}
	rcv := interest.NewReceiver(interest.ReceiverConfig{
		Policy:             pol,
		OnDelivery:         dist.Route,
		Lifetimes:          interest.DefaultLifetimes,
		MaxTopicsPerSender: cfg.MaxTopicsPerSender,
		MaxSenders:         cfg.MaxSenders,
		OnChange: func(_ string, t interest.TopicID, live bool) {
			if cfg.OnTopicInterest != nil {
				cfg.OnTopicInterest(t, live)
			}
		},
	})

	ctx, cancel := context.WithCancel(parentCtx)
	s := &HubInterestServer{
		cfg:     cfg,
		log:     cfg.Logger,
		allow:   allow,
		pol:     pol,
		rcv:     rcv,
		dist:    dist,
		udpConn: udpConn,
		udpAddr: ap,
		cancel:  cancel,
	}
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		_ = interest.ServeReceiver(ctx, udpConn, rcv, interest.ServeOptions{})
	}()
	go func() {
		defer s.wg.Done()
		_ = dist.Serve(ctx)
	}()
	return s, nil
}

// UDPAddr returns the bound BRC-223 UDP endpoint that downstream agents & relays announce interest to.
func (s *HubInterestServer) UDPAddr() netip.AddrPort { return s.udpAddr }

// DistributorStats returns live routing & delivery telemetry from the embedded BRC-149 distributor.
func (s *HubInterestServer) DistributorStats() distributor.Stats { return s.dist.Stats() }

// Fanout encodes a BRC-149 delivery record once and copies it non-blockingly to every downstream host
// routed for any of `topics` (excluding `skip`).
func (s *HubInterestServer) Fanout(topics []string, beef []byte, skip netip.Addr) int {
	if s == nil || s.dist == nil || len(topics) == 0 || len(beef) == 0 {
		return 0
	}
	drec, ids, err := EncodeDeliveryRecord(topics, beef)
	if err != nil {
		return 0
	}
	return s.dist.Copy(ids, drec, skip)
}

// Close shuts down the BRC-223 UDP receiver and BRC-149 TCP distributor cleanly.
func (s *HubInterestServer) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.stopOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		if s.udpConn != nil {
			closeErr = s.udpConn.Close()
		}
		s.wg.Wait()
	})
	return closeErr
}

// DeliveryEvent represents one verified BRC-149 BEEF object pushed over the BRC-223 interest plane.
type DeliveryEvent struct {
	TopicID interest.TopicID
	Topic   string
	Topics  []string
	BEEF    []byte
}

// SubscriberConfig configures an Agent or Leaf Hub BRC-223 topic interest announcer + BRC-149 TCP receiver.
type SubscriberConfig struct {
	Label          string // stable node label passed to interest.NewSenderID
	Upstreams      []netip.AddrPort
	DeliveryListen string // local TCP address to receive BRC-149 records (default "127.0.0.1:0")
	AdvertiseAddr  netip.Addr
	Bus            *eventbus.Bus
	OnObject       func(ctx context.Context, ev DeliveryEvent)
	Logger         *slog.Logger
}

// Subscriber announces dynamic topic interest (`tm_nektar_<net>_dom_<slug>`, `tm_nektar_<net>_ont_<id16>`,
// `tm_bbox_<office>`, `tm_finger`, `tm_bstore_<bucket>`) upstream via BRC-223 UDP datagrams and receives
// pushed BRC-149 BEEF records over TCP with zero polling.
type Subscriber struct {
	cfg         SubscriberConfig
	log         *slog.Logger
	cli         *interest.Client
	udpConn     *net.UDPConn
	tcpLn       net.Listener
	deliverAddr netip.AddrPort
	deliveryExt []byte

	mu        sync.RWMutex
	topicByID map[interest.TopicID]string
	wanted    map[interest.TopicID]bool

	cancel   context.CancelFunc
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// StartSubscriber starts a BRC-223 `interest.Client` + TCP BRC-149 listener with zero polling.
func StartSubscriber(parentCtx context.Context, cfg SubscriberConfig) (*Subscriber, error) {
	if len(cfg.Upstreams) == 0 {
		return nil, errors.New("fabric: at least one upstream BRC-223 AddrPort is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	dlListen := strings.TrimSpace(cfg.DeliveryListen)
	if dlListen == "" {
		if cfg.AdvertiseAddr.IsValid() && !cfg.AdvertiseAddr.IsUnspecified() {
			dlListen = netip.AddrPortFrom(cfg.AdvertiseAddr.Unmap(), 0).String()
		} else {
			dlListen = "127.0.0.1:0"
		}
	}
	var lc net.ListenConfig
	tcpLn, err := lc.Listen(parentCtx, "tcp", dlListen)
	if err != nil {
		return nil, fmt.Errorf("fabric: listen delivery TCP %s: %w", dlListen, err)
	}
	tcpAP, err := netip.ParseAddrPort(tcpLn.Addr().String())
	if err != nil {
		_ = tcpLn.Close()
		return nil, err
	}
	advAddr := cfg.AdvertiseAddr
	if !advAddr.IsValid() || advAddr.IsUnspecified() {
		advAddr = tcpAP.Addr()
		if advAddr.IsUnspecified() {
			advAddr = netip.MustParseAddr("127.0.0.1")
		}
	}
	deliverAP := netip.AddrPortFrom(advAddr.Unmap(), tcpAP.Port())
	dl := interest.Delivery{
		Kind:     interest.DeliverUnicast,
		Encoding: interest.EncodeRecords,
		Addr:     deliverAP.Addr(),
		Port:     deliverAP.Port(),
	}
	dlVal, err := dl.AppendValue(nil)
	if err != nil {
		_ = tcpLn.Close()
		return nil, err
	}
	ext := interest.AppendTLV(nil, interest.ExtDelivery, dlVal)

	udpBind := "127.0.0.1:0"
	if cfg.AdvertiseAddr.IsValid() && !cfg.AdvertiseAddr.IsUnspecified() {
		udpBind = netip.AddrPortFrom(cfg.AdvertiseAddr.Unmap(), 0).String()
	} else if !cfg.Upstreams[0].Addr().IsLoopback() {
		udpBind = ":0"
	}
	udpResolved, err := net.ResolveUDPAddr("udp", udpBind)
	if err != nil {
		_ = tcpLn.Close()
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", udpResolved)
	if err != nil {
		_ = tcpLn.Close()
		return nil, err
	}

	label := strings.TrimSpace(cfg.Label)
	if label == "" {
		label = fmt.Sprintf("nektar-%s", deliverAP.String())
	}
	cli := interest.NewClient(interest.ClientConfig{
		SenderID:  interest.NewSenderID(label),
		Upstreams: cfg.Upstreams,
	})

	ctx, cancel := context.WithCancel(parentCtx)
	sub := &Subscriber{
		cfg:         cfg,
		log:         cfg.Logger,
		cli:         cli,
		udpConn:     udpConn,
		tcpLn:       tcpLn,
		deliverAddr: deliverAP,
		deliveryExt: ext,
		topicByID:   make(map[interest.TopicID]string),
		wanted:      make(map[interest.TopicID]bool),
		cancel:      cancel,
	}
	sub.wg.Add(2)
	go func() {
		defer sub.wg.Done()
		_ = interest.RunClient(ctx, udpConn, cli, interest.RunOptions{WithdrawOnExit: true})
	}()
	go func() {
		defer sub.wg.Done()
		sub.acceptLoop(ctx)
	}()
	return sub, nil
}

// DeliveryAddr returns the local TCP `AddrPort` advertised in BRC-223 `ExtDelivery`.
func (s *Subscriber) DeliveryAddr() netip.AddrPort { return s.deliverAddr }

// Client returns the underlying BRC-223 `interest.Client` for status/sync telemetry.
func (s *Subscriber) Client() *interest.Client { return s.cli }

// SetTopics updates the exact set of dynamic overlay topics this node wants delivered.
func (s *Subscriber) SetTopics(topics []string) {
	next := make(map[interest.TopicID]string, len(topics))
	for _, t := range topics {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		next[TopicID(t)] = t
	}
	s.mu.Lock()
	var drop []interest.TopicID
	for id := range s.wanted {
		if _, ok := next[id]; !ok {
			drop = append(drop, id)
			delete(s.wanted, id)
			delete(s.topicByID, id)
		}
	}
	var add []interest.TopicID
	for id, name := range next {
		s.topicByID[id] = name
		if !s.wanted[id] {
			s.wanted[id] = true
			add = append(add, id)
		}
	}
	ext := append([]byte(nil), s.deliveryExt...)
	s.mu.Unlock()

	for _, id := range drop {
		s.cli.Remove(id)
	}
	for _, id := range add {
		s.cli.Set(id, ext)
	}
}

func (s *Subscriber) acceptLoop(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() { _ = s.tcpLn.Close() })
	defer stop()
	sem := make(chan struct{}, 64)
	var connWG sync.WaitGroup
	defer connWG.Wait()
	for {
		c, err := s.tcpLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		connWG.Add(1)
		go func(conn net.Conn) {
			defer func() {
				<-sem
				connWG.Done()
			}()
			s.readLaneConn(ctx, conn)
		}(c)
	}
}

func (s *Subscriber) readLaneConn(ctx context.Context, c net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	defer func() { _ = c.Close() }()
	br := bufio.NewReaderSize(c, 64<<10)
	for {
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		tid, names, beef, err := DecodeDeliveryRecord(br, distributor.DefaultMaxRecord)
		if err != nil {
			return
		}
		s.mu.RLock()
		var matched []string
		seenMatched := make(map[string]bool, len(names)+1)
		if s.wanted[tid] {
			if tName := s.topicByID[tid]; tName != "" {
				matched = append(matched, tName)
				seenMatched[tName] = true
			}
		}
		for _, nm := range names {
			nm = strings.TrimSpace(nm)
			if nm == "" || seenMatched[nm] {
				continue
			}
			if s.wanted[TopicID(nm)] {
				matched = append(matched, nm)
				seenMatched[nm] = true
			}
		}
		primary := ""
		if len(matched) > 0 {
			primary = matched[0]
		} else if tName := s.topicByID[tid]; tName != "" {
			primary = tName
		} else if len(names) > 0 {
			primary = names[0]
		}
		s.mu.RUnlock()
		ev := DeliveryEvent{
			TopicID: tid,
			Topic:   primary,
			Topics:  names,
			BEEF:    beef,
		}
		if s.cfg.OnObject != nil {
			s.cfg.OnObject(ctx, ev)
		}
		if s.cfg.Bus != nil {
			if len(matched) > 0 {
				for _, mt := range matched {
					evCopy := ev
					evCopy.Topic = mt
					evCopy.TopicID = TopicID(mt)
					s.cfg.Bus.Publish("fabric:"+mt, "delivery", evCopy)
				}
			} else {
				busTopic := "fabric:object"
				if primary != "" {
					busTopic = "fabric:" + primary
				}
				s.cfg.Bus.Publish(busTopic, "delivery", ev)
			}
		}
	}
}

// Close withdraws BRC-223 topic interest and closes all UDP/TCP sockets cleanly.
func (s *Subscriber) Close() error {
	if s == nil {
		return nil
	}
	s.stopOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		if s.tcpLn != nil {
			_ = s.tcpLn.Close()
		}
		s.wg.Wait()
		if s.udpConn != nil {
			_ = s.udpConn.Close()
		}
	})
	return nil
}

// LanRelayConfig configures an embedded Lightweb `interest-relay/relay` + `interest-relay/publish`
// server for RFC-004 `lan-relay` mode (Paper 010 §5/§8.2 — one tunnel, zero self-echo, union interest).
type LanRelayConfig struct {
	Label           string
	DownUDPListen   string           // downstream BRC-223 UDP listen address (default "127.0.0.1:0")
	Upstreams       []netip.AddrPort // upstream BRC-223 interest receivers (at least 1)
	AllowPrefixes   []netip.Prefix   // allowed downstream sender prefixes (defaults to loopback 127.0.0.0/8 + ::1/128)
	DistributeAddr  string           // TCP address where the relay receives the upstream lane (default "127.0.0.1:0")
	AdvertiseAddr   netip.Addr       // optional advertise IP for downstream lane delivery
	PublishListen   string           // optional TCP address for local publish point (`interest-relay/publish`)
	PublishIngress  []string         // upstream edge ingress addresses when PublishListen != ""
	PublishSource   netip.Addr       // consumer inner tunnel IP excluded from lane when PublishListen != ""
	WithdrawOnExit  bool
	Logger          *slog.Logger
}

// LanRelayServer embeds stock `interest-relay/relay.Relay` (with distributor enabled) and
// optionally `interest-relay/publish.Server` for zero-echo sibling fanout in a LAN/cluster.
type LanRelayServer struct {
	rel         *relay.Relay
	pub         *publish.Server
	downUDP     *net.UDPConn
	upUDP       *net.UDPConn
	downAddr    netip.AddrPort
	pubLn       net.Listener
	pubAddr     netip.AddrPort
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	stopOnce    sync.Once
}

// StartLanRelayServer starts an embedded Lightweb distributing topic interest relay.
func StartLanRelayServer(parentCtx context.Context, cfg LanRelayConfig) (*LanRelayServer, error) {
	if len(cfg.Upstreams) == 0 {
		return nil, errors.New("fabric lan-relay: at least one upstream BRC-223 AddrPort is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	allow := cfg.AllowPrefixes
	if len(allow) == 0 {
		allow = DefaultLoopbackAllowPrefixes()
	}
	downListen := strings.TrimSpace(cfg.DownUDPListen)
	if downListen == "" {
		downListen = "127.0.0.1:0"
	}
	downRes, err := net.ResolveUDPAddr("udp", downListen)
	if err != nil {
		return nil, fmt.Errorf("fabric lan-relay: resolve down UDP %s: %w", downListen, err)
	}
	downUDP, err := net.ListenUDP("udp", downRes)
	if err != nil {
		return nil, fmt.Errorf("fabric lan-relay: listen down UDP %s: %w", downListen, err)
	}
	downAP, err := netip.ParseAddrPort(downUDP.LocalAddr().String())
	if err != nil {
		_ = downUDP.Close()
		return nil, err
	}
	upBind := "127.0.0.1:0"
	if !cfg.Upstreams[0].Addr().IsLoopback() {
		upBind = ":0"
	}
	upRes, err := net.ResolveUDPAddr("udp", upBind)
	if err != nil {
		_ = downUDP.Close()
		return nil, err
	}
	upUDP, err := net.ListenUDP("udp", upRes)
	if err != nil {
		_ = downUDP.Close()
		return nil, err
	}

	distListen := strings.TrimSpace(cfg.DistributeAddr)
	if distListen == "" {
		distListen = "127.0.0.1:0"
	}
	// Reserve an ephemeral TCP port if :0 was requested so relay.Config.Advertise carries the exact port.
	var advAP netip.AddrPort
	if host, port, sErr := net.SplitHostPort(distListen); sErr == nil && port == "0" {
		var lc net.ListenConfig
		probe, pErr := lc.Listen(parentCtx, "tcp", distListen)
		if pErr != nil {
			_ = downUDP.Close()
			_ = upUDP.Close()
			return nil, fmt.Errorf("fabric lan-relay: reserve distributor port: %w", pErr)
		}
		distListen = probe.Addr().String()
		_ = probe.Close()
		_ = host
	}
	if parsed, pErr := netip.ParseAddrPort(distListen); pErr == nil {
		advIP := cfg.AdvertiseAddr
		if !advIP.IsValid() || advIP.IsUnspecified() {
			advIP = parsed.Addr()
			if advIP.IsUnspecified() {
				advIP = netip.MustParseAddr("127.0.0.1")
			}
		}
		advAP = netip.AddrPortFrom(advIP.Unmap(), parsed.Port())
	}

	label := strings.TrimSpace(cfg.Label)
	if label == "" {
		label = "nektar-lan-relay-" + downAP.String()
	}
	rel, err := relay.New(relay.Config{
		Upstreams:      cfg.Upstreams,
		Allow:          allow,
		SenderID:       interest.NewSenderID(label),
		WithdrawOnExit: cfg.WithdrawOnExit,
		Distribute: &distributor.Config{
			Listen: distListen,
			Logger: cfg.Logger,
		},
		Advertise: advAP,
		Logger:    cfg.Logger,
	})
	if err != nil {
		_ = downUDP.Close()
		_ = upUDP.Close()
		return nil, fmt.Errorf("fabric lan-relay: init relay: %w", err)
	}

	var pubSrv *publish.Server
	var pubLn net.Listener
	var pubAP netip.AddrPort
	if strings.TrimSpace(cfg.PublishListen) != "" && len(cfg.PublishIngress) > 0 && cfg.PublishSource.IsValid() {
		var lc net.ListenConfig
		pubLn, err = lc.Listen(parentCtx, "tcp", strings.TrimSpace(cfg.PublishListen))
		if err != nil {
			_ = downUDP.Close()
			_ = upUDP.Close()
			return nil, fmt.Errorf("fabric lan-relay: listen publish %s: %w", cfg.PublishListen, err)
		}
		pubAP, _ = netip.ParseAddrPort(pubLn.Addr().String())
		pubSrv, err = publish.New(publish.Config{
			Listen:  pubLn.Addr().String(),
			Allow:   allow,
			Ingress: cfg.PublishIngress,
			Source:  cfg.PublishSource,
			Logger:  cfg.Logger,
		}, rel.Distributor())
		if err != nil {
			_ = pubLn.Close()
			_ = downUDP.Close()
			_ = upUDP.Close()
			return nil, fmt.Errorf("fabric lan-relay: init publish server: %w", err)
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	srv := &LanRelayServer{
		rel:      rel,
		pub:      pubSrv,
		downUDP:  downUDP,
		upUDP:    upUDP,
		downAddr: downAP,
		pubLn:    pubLn,
		pubAddr:  pubAP,
		cancel:   cancel,
	}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		_ = rel.Serve(ctx, downUDP, upUDP)
	}()
	if pubSrv != nil && pubLn != nil {
		srv.wg.Add(1)
		go func() {
			defer srv.wg.Done()
			_ = pubSrv.ServeListener(ctx, pubLn)
		}()
	}
	return srv, nil
}

// DownUDPAddr returns the BRC-223 UDP endpoint for downstream agents & bridges.
func (s *LanRelayServer) DownUDPAddr() netip.AddrPort { return s.downAddr }

// PublishAddr returns the bound `interest-relay/publish` TCP address (zero if publish server disabled).
func (s *LanRelayServer) PublishAddr() netip.AddrPort { return s.pubAddr }

// Relay returns the underlying Lightweb `interest-relay/relay.Relay`.
func (s *LanRelayServer) Relay() *relay.Relay { return s.rel }

// PublishStats returns publish server telemetry (zero value if disabled).
func (s *LanRelayServer) PublishStats() publish.Stats {
	if s == nil || s.pub == nil {
		return publish.Stats{}
	}
	return s.pub.Stats()
}

// Fanout copies a BRC-149 delivery record to downstream hosts routed for any of topics, skipping skip.
func (s *LanRelayServer) Fanout(topics []string, beef []byte, skip netip.Addr) int {
	if s == nil || s.rel == nil || s.rel.Distributor() == nil {
		return 0
	}
	drec, ids, err := EncodeDeliveryRecord(topics, beef)
	if err != nil {
		return 0
	}
	return s.rel.Distributor().Copy(ids, drec, skip)
}

// Close stops the relay, distributor, and publish listener cleanly.
func (s *LanRelayServer) Close() error {
	if s == nil {
		return nil
	}
	s.stopOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		if s.pubLn != nil {
			_ = s.pubLn.Close()
		}
		if s.downUDP != nil {
			_ = s.downUDP.Close()
		}
		if s.upUDP != nil {
			_ = s.upUDP.Close()
		}
		s.wg.Wait()
	})
	return nil
}

// PublishRecordToAddr writes a single BRC-149 submission record (objfmt.EncodeBEEFRecord)
// over TCP to an `interest-relay/publish` or edge ingress endpoint.
func PublishRecordToAddr(ctx context.Context, addr string, topics []string, beef []byte) error {
	rec, _, err := EncodeSubmissionRecord(topics, beef)
	if err != nil {
		return err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("fabric: dial publish %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(dl)
	}
	if _, err := conn.Write(rec); err != nil {
		return fmt.Errorf("fabric: write BRC-149 submission record: %w", err)
	}
	return nil
}


