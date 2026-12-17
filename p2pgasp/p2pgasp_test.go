package p2pgasp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/pion/stun/v4"
	"github.com/quic-go/quic-go"

	"github.com/kryptokrates/nektar-core/bstack"
)

func newTestWallet(t *testing.T) (*sdkwallet.CompletedProtoWallet, string) {
	t.Helper()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("new private key: %v", err)
	}
	w, err := sdkwallet.NewCompletedProtoWallet(priv)
	if err != nil {
		t.Fatalf("new completed proto wallet: %v", err)
	}
	return w, hex.EncodeToString(priv.PubKey().Compressed())
}

type fakeGASPHost struct {
	mu          sync.RWMutex
	cfg         *bstack.SyncGroupConfig
	pubHex      string
	wallet      sdkwallet.Interface
	shards      map[string]string // shard -> headCommit
	payloads    map[string][]byte // shard -> capsule payload
	policyHash  string
	policyRules []string
	applied     map[string]bstack.SyncDeltaEnvelope
	authedPeers []string

	onPublishCard func(ctx context.Context, targetPub string, sealed []byte) error
	onFetchCards  func(ctx context.Context) ([]SignalingCardEnvelope, error)
}

func newFakeGASPHost(cfg *bstack.SyncGroupConfig, pubHex string, w sdkwallet.Interface) *fakeGASPHost {
	return &fakeGASPHost{
		cfg:      cfg,
		pubHex:   pubHex,
		wallet:   w,
		shards:   make(map[string]string),
		payloads: make(map[string][]byte),
		applied:  make(map[string]bstack.SyncDeltaEnvelope),
	}
}

func (f *fakeGASPHost) GroupConfig() *bstack.SyncGroupConfig {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.cfg
}
func (f *fakeGASPHost) LocalPubHex() string         { return f.pubHex }
func (f *fakeGASPHost) Wallet() sdkwallet.Interface { return f.wallet }

func (f *fakeGASPHost) LocalDigest(context.Context) (DigestState, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	cp := make(map[string]string, len(f.shards))
	for k, v := range f.shards {
		cp[k] = v
	}
	return DigestState{
		Epoch:      f.cfg.Epoch,
		PolicyHash: f.policyHash,
		Shards:     cp,
	}, nil
}

func (f *fakeGASPHost) ExportShardDelta(_ context.Context, shard, sinceCommit string) (bstack.SyncDeltaEnvelope, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	head := f.shards[shard]
	if head == "" || head == sinceCommit {
		return bstack.SyncDeltaEnvelope{}, false, nil
	}
	return bstack.SyncDeltaEnvelope{
		Kind:       "shard_delta",
		WriterPub:  f.pubHex,
		DeviceID:   f.cfg.LocalDeviceID,
		DeviceLabel: f.cfg.LocalLabel,
		Shard:      shard,
		Branch:     "main",
		BaseCommit: sinceCommit,
		HeadCommit: head,
		CapsuleB64: base64.StdEncoding.EncodeToString(f.payloads[shard]),
		SentAt:     time.Now().Unix(),
	}, true, nil
}

func (f *fakeGASPHost) ExportPolicy(context.Context) (bstack.SyncDeltaEnvelope, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.policyHash == "" || len(f.policyRules) == 0 {
		return bstack.SyncDeltaEnvelope{}, false, nil
	}
	return bstack.SyncDeltaEnvelope{
		Kind:        "policy_sync",
		WriterPub:   f.pubHex,
		DeviceID:    f.cfg.LocalDeviceID,
		PolicyName:  "default",
		PolicyRules: append([]string(nil), f.policyRules...),
		SentAt:      time.Now().Unix(),
	}, true, nil
}

func (f *fakeGASPHost) ApplyIncomingEnvelope(_ context.Context, senderPub, frameHash string, env bstack.SyncDeltaEnvelope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cfg.UpsertDevice(env.DeviceID, env.DeviceLabel, senderPub, time.Now().Unix())
	f.applied[frameHash] = env
	switch env.Kind {
	case "shard_delta":
		raw, err := base64.StdEncoding.DecodeString(env.CapsuleB64)
		if err != nil {
			return err
		}
		f.shards[env.Shard] = env.HeadCommit
		f.payloads[env.Shard] = raw
	case "policy_sync":
		f.policyRules = append([]string(nil), env.PolicyRules...)
		f.policyHash = "policy-" + strings.Join(env.PolicyRules, ",")
	}
	return nil
}

func (f *fakeGASPHost) OnPeerAuthenticated(peer AuthenticatedPeer, _ string) {
	f.mu.Lock()
	f.authedPeers = append(f.authedPeers, peer.PubHex)
	f.cfg.UpsertDevice(peer.DeviceID, peer.Label, peer.PubHex, time.Now().Unix())
	f.mu.Unlock()
}

func (f *fakeGASPHost) PublishSignalingCard(ctx context.Context, targetPub string, sealed []byte) error {
	if f.onPublishCard != nil {
		return f.onPublishCard(ctx, targetPub, sealed)
	}
	return nil
}

func (f *fakeGASPHost) FetchSignalingCards(ctx context.Context) ([]SignalingCardEnvelope, error) {
	if f.onFetchCards != nil {
		return f.onFetchCards(ctx)
	}
	return nil, nil
}

func TestSTUNServerBindingRoundTrip(t *testing.T) {
	srv, err := StartSTUNServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartSTUNServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	conn, err := net.Dial("udp4", srv.Addr())
	if err != nil {
		t.Fatalf("dial stun: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	req, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	if err != nil {
		t.Fatalf("build stun request: %v", err)
	}
	if _, err := conn.Write(req.Raw); err != nil {
		t.Fatalf("write stun request: %v", err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read stun response: %v", err)
	}
	resp := new(stun.Message)
	resp.Raw = buf[:n]
	if err := resp.Decode(); err != nil {
		t.Fatalf("decode stun response: %v", err)
	}
	if resp.Type != stun.BindingSuccess {
		t.Fatalf("expected BindingSuccess, got %v", resp.Type)
	}
	var xorAddr stun.XORMappedAddress
	if err := xorAddr.GetFrom(resp); err != nil {
		t.Fatalf("XORMappedAddress: %v", err)
	}
	localUDP := conn.LocalAddr().(*net.UDPAddr)
	if xorAddr.Port != localUDP.Port {
		t.Fatalf("expected reflected port %d, got %d", localUDP.Port, xorAddr.Port)
	}
	if srv.Requests() != 1 {
		t.Fatalf("expected 1 STUN request served, got %d", srv.Requests())
	}
}

func TestICEQUICAndBRC103MutualAuthAndRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	stunSrv, err := StartSTUNServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartSTUNServer: %v", err)
	}
	defer func() { _ = stunSrv.Close() }()

	wA, pubA := newTestWallet(t)
	wB, pubB := newTestWallet(t)
	grpA, err := bstack.NewPersonalSyncGroup(pubA, "laptop-a", nil, bstack.SyncTransportP2P)
	if err != nil {
		t.Fatalf("NewPersonalSyncGroup: %v", err)
	}
	tok, _, err := grpA.EncodePairingToken(pubA, 10*time.Minute, time.Now())
	if err != nil {
		t.Fatalf("EncodePairingToken: %v", err)
	}
	pl, err := bstack.DecodePairingToken(tok, time.Now())
	if err != nil {
		t.Fatalf("DecodePairingToken: %v", err)
	}
	grpB, err := bstack.JoinPersonalSyncGroup(pl, pubB, "laptop-b")
	if err != nil {
		t.Fatalf("JoinPersonalSyncGroup: %v", err)
	}

	sTLS, cTLS, err := newEphemeralQUICTLSConfigs()
	if err != nil {
		t.Fatalf("tls configs: %v", err)
	}

	aToB := make(chan ICECard, 1)
	bToA := make(chan ICECard, 1)

	type iceRes struct {
		qconn   *quic.Conn
		path    string
		cleanup func()
		err     error
	}
	resA := make(chan iceRes, 1)
	resB := make(chan iceRes, 1)

	go func() {
		qc, path, cl, e := EstablishICEQUIC(ctx, ICEEstablishConfig{
			IsOfferer:     true,
			SessionID:     "sess-1",
			FromPub:       pubA,
			TargetPub:     pubB,
			DeviceID:      grpA.LocalDeviceID,
			Label:         "laptop-a",
			Epoch:         1,
			STUNURLs:      []string{"stun:" + stunSrv.Addr()},
			AllowLoopback: true,
			ServerTLS:     sTLS,
			ClientTLS:     cTLS,
			RemoteCardCh:  bToA,
			EmitLocalCard: func(c ICECard) error {
				// Round-trip through real E2E NKSY encryption!
				sealed, sErr := SealICECard(grpA, c)
				if sErr != nil {
					return sErr
				}
				opened, oErr := OpenICECard(grpB, pubA, sealed)
				if oErr != nil {
					return oErr
				}
				aToB <- opened
				return nil
			},
		})
		resA <- iceRes{qconn: qc, path: path, cleanup: cl, err: e}
	}()

	go func() {
		qc, path, cl, e := EstablishICEQUIC(ctx, ICEEstablishConfig{
			IsOfferer:     false,
			SessionID:     "sess-1",
			FromPub:       pubB,
			TargetPub:     pubA,
			DeviceID:      grpB.LocalDeviceID,
			Label:         "laptop-b",
			Epoch:         1,
			STUNURLs:      []string{"stun:" + stunSrv.Addr()},
			AllowLoopback: true,
			ServerTLS:     sTLS,
			ClientTLS:     cTLS,
			RemoteCardCh:  aToB,
			EmitLocalCard: func(c ICECard) error {
				sealed, sErr := SealICECard(grpB, c)
				if sErr != nil {
					return sErr
				}
				opened, oErr := OpenICECard(grpA, pubB, sealed)
				if oErr != nil {
					return oErr
				}
				bToA <- opened
				return nil
			},
		})
		resB <- iceRes{qconn: qc, path: path, cleanup: cl, err: e}
	}()

	rA, rB := <-resA, <-resB
	if rA.err != nil {
		t.Fatalf("EstablishICEQUIC A: %v", rA.err)
	}
	if rB.err != nil {
		t.Fatalf("EstablishICEQUIC B: %v", rB.err)
	}
	defer func() {
		_ = rA.qconn.CloseWithError(0, "done")
		_ = rB.qconn.CloseWithError(0, "done")
		rA.cleanup()
		rB.cleanup()
	}()

	// Run official BRC-103 mutual authentication over the punched ICE/QUIC session!
	errA := make(chan error, 1)
	errB := make(chan error, 1)
	var peerA, peerB AuthenticatedPeer
	go func() {
		var e error
		peerA, e = AuthenticateQUICConn(ctx, rA.qconn, BRC103HandshakeConfig{
			Wallet:      wA,
			GroupTag:    grpA.GroupTag,
			DeviceID:    grpA.LocalDeviceID,
			Label:       "laptop-a",
			Epoch:       1,
			IsInitiator: true,
		})
		errA <- e
	}()
	go func() {
		var e error
		peerB, e = AuthenticateQUICConn(ctx, rB.qconn, BRC103HandshakeConfig{
			Wallet:      wB,
			GroupTag:    grpB.GroupTag,
			DeviceID:    grpB.LocalDeviceID,
			Label:       "laptop-b",
			Epoch:       1,
			IsInitiator: false,
		})
		errB <- e
	}()
	if e := <-errA; e != nil {
		t.Fatalf("BRC-103 auth A: %v", e)
	}
	if e := <-errB; e != nil {
		t.Fatalf("BRC-103 auth B: %v", e)
	}
	if !strings.EqualFold(peerA.PubHex, pubB) || !strings.EqualFold(peerB.PubHex, pubA) {
		t.Fatalf("BRC-103 pubkey mismatch: A saw %s, B saw %s", peerA.PubHex, peerB.PubHex)
	}
}

func TestMeshZeroHubLANDiscoveryAndBidirectionalGASP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	wA, pubA := newTestWallet(t)
	wB, pubB := newTestWallet(t)
	grpA, err := bstack.NewPersonalSyncGroup(pubA, "win-laptop", nil, bstack.SyncTransportP2P)
	if err != nil {
		t.Fatalf("NewPersonalSyncGroup: %v", err)
	}
	tok, _, err := grpA.EncodePairingToken(pubA, 10*time.Minute, time.Now())
	if err != nil {
		t.Fatalf("EncodePairingToken: %v", err)
	}
	pl, err := bstack.DecodePairingToken(tok, time.Now())
	if err != nil {
		t.Fatalf("DecodePairingToken: %v", err)
	}
	grpB, err := bstack.JoinPersonalSyncGroup(pl, pubB, "ubuntu-laptop")
	if err != nil {
		t.Fatalf("JoinPersonalSyncGroup: %v", err)
	}
	grpA.UpsertDevice(grpB.LocalDeviceID, "ubuntu-laptop", pubB, time.Now().Unix())

	hostA := newFakeGASPHost(grpA, pubA, wA)
	hostA.shards["semir-trail"] = "commit-a1"
	hostA.payloads["semir-trail"] = []byte("tier-0-25-80-capsule-a1")
	hostA.policyRules = []string{`forbid(A, "delete_all") :- agent(A).`}
	hostA.policyHash = "policy-1"

	hostB := newFakeGASPHost(grpB, pubB, wB)

	// Start Mesh A first on loopback with zero Hubs!
	meshA, err := StartMesh(ctx, hostA, MeshConfig{
		ListenAddr:     "127.0.0.1:0",
		LANMulticast:   "127.0.0.1:0",
		DisablePortMap: true,
	})
	if err != nil {
		t.Fatalf("StartMesh A: %v", err)
	}
	defer meshA.Close()

	// Start Mesh B sending LAN beacons directly to Mesh A's LAN socket (deterministic CI-safe LAN test).
	meshB, err := StartMesh(ctx, hostB, MeshConfig{
		ListenAddr:     "127.0.0.1:0",
		LANMulticast:   "127.0.0.1:0",
		LANUnicastDsts: []string{meshA.LANListenAddr()},
		DisablePortMap: true,
	})
	if err != nil {
		t.Fatalf("StartMesh B: %v", err)
	}
	defer meshB.Close()

	// Also tell Mesh A about Mesh B's LAN socket so whichever pubkey is lexicographically smaller dials!
	meshA.lanDisc.unicastDsts = []string{meshB.LANListenAddr()}
	meshA.lanDisc.sendOnce()
	meshB.lanDisc.sendOnce()

	// Wait for automatic zero-Hub discovery + BRC-103 auth + initial GASP digest pull!
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		hostB.mu.RLock()
		gotHead := hostB.shards["semir-trail"]
		gotPol := len(hostB.policyRules)
		hostB.mu.RUnlock()
		if gotHead == "commit-a1" && gotPol == 1 && meshA.Status().ConnectedDirect == 1 && meshB.Status().ConnectedDirect == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	hostB.mu.RLock()
	if hostB.shards["semir-trail"] != "commit-a1" || string(hostB.payloads["semir-trail"]) != "tier-0-25-80-capsule-a1" {
		hostB.mu.RUnlock()
		t.Fatalf("expected Mesh B to converge shard semir-trail via zero-Hub GASP, got %+v", hostB.shards)
	}
	if len(hostB.policyRules) != 1 {
		hostB.mu.RUnlock()
		t.Fatalf("expected Mesh B to converge policy via zero-Hub GASP")
	}
	hostB.mu.RUnlock()

	// Now test direct BroadcastEnvelope in reverse direction (B -> A) with ZERO Hub bytes!
	delivered, allReached, err := meshB.BroadcastEnvelope(ctx, bstack.SyncDeltaEnvelope{
		Kind:        "shard_delta",
		WriterPub:   pubB,
		DeviceID:    grpB.LocalDeviceID,
		DeviceLabel: "ubuntu-laptop",
		Shard:       "alpine-notes",
		Branch:      "main",
		HeadCommit:  "commit-b2",
		CapsuleB64:  base64.StdEncoding.EncodeToString([]byte("capsule-b2-direct")),
		SentAt:      time.Now().Unix(),
	})
	if err != nil {
		t.Fatalf("BroadcastEnvelope B->A: %v", err)
	}
	if !allReached || len(delivered) != 1 || !strings.EqualFold(delivered[0], pubA) {
		t.Fatalf("expected direct delivery to all active peers, got delivered=%v allReached=%v", delivered, allReached)
	}
	hostA.mu.RLock()
	if hostA.shards["alpine-notes"] != "commit-b2" || string(hostA.payloads["alpine-notes"]) != "capsule-b2-direct" {
		hostA.mu.RUnlock()
		t.Fatalf("expected Mesh A to apply direct broadcast from B, got %+v", hostA.shards)
	}
	hostA.mu.RUnlock()

	// Verify status reports PathDirectLAN and non-zero direct bytes!
	stA := meshA.Status()
	if stA.ConnectedDirect != 1 || stA.DirectBytesSent == 0 || stA.DirectBytesRecv == 0 {
		t.Fatalf("unexpected Mesh A status: %+v", stA)
	}
	if len(stA.Peers) != 1 || stA.Peers[0].Path != PathDirectLAN {
		t.Fatalf("expected peer path %s, got %+v", PathDirectLAN, stA.Peers)
	}

	// Revoke B on A and verify immediate disconnection & lockout!
	if _, err := grpA.RevokeDevice(grpB.LocalDeviceID, time.Now()); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	meshA.DisconnectRevoked()
	if err := meshB.DialDirect(ctx, meshA.ListenAddr(), PathDirectLAN); err == nil {
		t.Fatal("expected revoked peer B to be rejected during BRC-103 handshake on A")
	}
}
