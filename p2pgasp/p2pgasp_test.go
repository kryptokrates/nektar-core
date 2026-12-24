package p2pgasp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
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
	shards      map[string]string          // shard -> headCommit
	commits     map[string]map[string]bool // shard -> commitHash -> seen
	payloads    map[string][]byte          // shard -> capsule payload
	policyHash  string
	policyRules []string
	applied     map[string]bstack.SyncDeltaEnvelope
	authedPeers []string
	asm         *bstack.SyncChunkAssembler

	onPublishCard func(ctx context.Context, targetPub string, sealed []byte) error
	onFetchCards  func(ctx context.Context) ([]SignalingCardEnvelope, error)
	onFetchTURN   func(ctx context.Context) ([]TURNServerSpec, error)
	onBeforeApply func(env bstack.SyncDeltaEnvelope)
}

func newFakeGASPHost(cfg *bstack.SyncGroupConfig, pubHex string, w sdkwallet.Interface) *fakeGASPHost {
	return &fakeGASPHost{
		cfg:      cfg,
		pubHex:   pubHex,
		wallet:   w,
		shards:   make(map[string]string),
		commits:  make(map[string]map[string]bool),
		payloads: make(map[string][]byte),
		applied:  make(map[string]bstack.SyncDeltaEnvelope),
		asm:      bstack.NewSyncChunkAssembler(""),
	}
}

func (f *fakeGASPHost) putShard(shard, head string, payload []byte) {
	f.mu.Lock()
	f.shards[shard] = head
	f.payloads[shard] = payload
	if f.commits[shard] == nil {
		f.commits[shard] = make(map[string]bool)
	}
	f.commits[shard][head] = true
	f.mu.Unlock()
}

func (f *fakeGASPHost) HasCommit(shard, commitHash string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.shards[shard] == commitHash {
		return true
	}
	return f.commits[shard][commitHash]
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
	maps.Copy(cp, f.shards)
	return DigestState{
		Epoch:      f.cfg.Epoch,
		PolicyHash: f.policyHash,
		Shards:     cp,
	}, nil
}

func (f *fakeGASPHost) ExportShardDelta(_ context.Context, shard, sinceCommit string) ([]bstack.SyncDeltaEnvelope, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	head := f.shards[shard]
	if head == "" || head == sinceCommit {
		return nil, false, nil
	}
	payload := f.payloads[shard]
	if len(payload) == 0 {
		payload = []byte("empty-test-shard")
	}
	chunks, _, _, err := bstack.EncodeSyncShardChunks(bstack.SyncDeltaEnvelope{
		Kind:        "shard_delta",
		WriterPub:   f.pubHex,
		DeviceID:    f.cfg.LocalDeviceID,
		DeviceLabel: f.cfg.LocalLabel,
		Shard:       shard,
		Branch:      "main",
		BaseCommit:  sinceCommit,
		HeadCommit:  head,
		SentAt:      time.Now().Unix(),
	}, nil, payload)
	if err != nil {
		return nil, false, err
	}
	return chunks, true, nil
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
	if f.onBeforeApply != nil {
		f.onBeforeApply(env)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cfg.UpsertDevice(env.DeviceID, env.DeviceLabel, senderPub, time.Now().Unix())
	f.applied[frameHash] = env
	switch env.Kind {
	case "shard_delta":
		if f.commits[env.Shard] != nil && f.commits[env.Shard][env.HeadCommit] {
			return nil
		}
		_, raw, complete, err := f.asm.Accept(env)
		if err != nil {
			return err
		}
		if !complete {
			return nil
		}
		f.shards[env.Shard] = env.HeadCommit
		f.payloads[env.Shard] = raw
		if f.commits[env.Shard] == nil {
			f.commits[env.Shard] = make(map[string]bool)
		}
		f.commits[env.Shard][env.HeadCommit] = true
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

func (f *fakeGASPHost) FetchTURNCredentials(ctx context.Context) ([]TURNServerSpec, error) {
	if f.onFetchTURN != nil {
		return f.onFetchTURN(ctx)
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
	meshA.lanDisc.SetUnicastDestinations([]string{meshB.LANListenAddr()})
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
	b2Chunks, _, _, cErr := bstack.EncodeSyncShardChunks(bstack.SyncDeltaEnvelope{
		Kind:        "shard_delta",
		WriterPub:   pubB,
		DeviceID:    grpB.LocalDeviceID,
		DeviceLabel: "ubuntu-laptop",
		Shard:       "alpine-notes",
		Branch:      "main",
		HeadCommit:  "commit-b2",
		SentAt:      time.Now().Unix(),
	}, nil, []byte("capsule-b2-direct"))
	if cErr != nil || len(b2Chunks) != 1 {
		t.Fatalf("EncodeSyncShardChunks B->A: len=%d err=%v", len(b2Chunks), cErr)
	}
	delivered, allReached, err := meshB.BroadcastEnvelope(ctx, b2Chunks[0])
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

func TestSTUNTURNServerRelayAndSSRFProtection(t *testing.T) {
	// 1. Verify SSRF IP filter blocks all private, loopback, CGNAT, and cloud metadata targets.
	for _, blocked := range []string{
		"127.0.0.1", "10.0.0.5", "172.16.1.1", "192.168.1.107",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "255.255.255.255",
		"::1", "fc00::1", "fe80::1",
	} {
		if !IsPrivateOrRestrictedIP(net.ParseIP(blocked)) {
			t.Fatalf("expected SSRF filter to block %s", blocked)
		}
	}
	for _, allowed := range []string{"167.233.174.91", "34.44.182.202", "83.78.121.71"} {
		if IsPrivateOrRestrictedIP(net.ParseIP(allowed)) {
			t.Fatalf("expected SSRF filter to allow public IP %s", allowed)
		}
	}

	// 2. Start unified pure-Go STUN + TURN server on a single loopback UDP socket.
	turnSrv, err := StartSTUNTURNServer(TURNConfig{
		ListenAddr:    "127.0.0.1:0",
		AllowLoopback: true,
		MinPort:       49152,
		MaxPort:       49652,
	})
	if err != nil {
		t.Fatalf("StartSTUNTURNServer: %v", err)
	}
	defer func() { _ = turnSrv.Close() }()

	// 3. Verify unauthenticated RFC 5389 STUN Binding works on the exact same UDP port!
	conn, err := net.Dial("udp4", turnSrv.Addr())
	if err != nil {
		t.Fatalf("dial stun on turn port: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	req, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(req.Raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read STUN response from unified STUN+TURN server: %v", err)
	}
	resp := new(stun.Message)
	resp.Raw = buf[:n]
	if err := resp.Decode(); err != nil || resp.Type != stun.BindingSuccess {
		t.Fatalf("expected STUN BindingSuccess on unified STUN+TURN socket, got err=%v type=%v", err, resp.Type)
	}

	// 4. Issue short-lived REST credentials and connect two peers strictly via TURN relay!
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	wA, pubA := newTestWallet(t)
	wB, pubB := newTestWallet(t)
	grpA, err := bstack.NewPersonalSyncGroup(pubA, "turn-a", nil, bstack.SyncTransportP2P)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := grpA.EncodePairingToken(pubA, 10*time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pl, err := bstack.DecodePairingToken(tok, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	grpB, err := bstack.JoinPersonalSyncGroup(pl, pubB, "turn-b")
	if err != nil {
		t.Fatal(err)
	}

	uA, pA, expA, err := turnSrv.IssueCredentials(pubA, time.Hour)
	if err != nil {
		t.Fatalf("IssueCredentials A: %v", err)
	}
	uB, pB, expB, err := turnSrv.IssueCredentials(pubB, time.Hour)
	if err != nil {
		t.Fatalf("IssueCredentials B: %v", err)
	}
	turnURL := fmt.Sprintf("turn:%s?transport=udp", turnSrv.Addr())

	sTLS, cTLS, err := newEphemeralQUICTLSConfigs()
	if err != nil {
		t.Fatal(err)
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
			IsOfferer:      true,
			SessionID:      "turn-sess-1",
			FromPub:        pubA,
			TargetPub:      pubB,
			DeviceID:       grpA.LocalDeviceID,
			Label:          "turn-a",
			Epoch:          1,
			TURNServers:    []TURNServerSpec{{URLs: []string{turnURL}, Username: uA, Credential: pA, ExpiresAt: expA.Unix()}},
			ForceTURNRelay: true,
			AllowLoopback:  true,
			ServerTLS:      sTLS,
			ClientTLS:      cTLS,
			RemoteCardCh:   bToA,
			EmitLocalCard: func(c ICECard) error {
				aToB <- c
				return nil
			},
		})
		resA <- iceRes{qconn: qc, path: path, cleanup: cl, err: e}
	}()
	go func() {
		qc, path, cl, e := EstablishICEQUIC(ctx, ICEEstablishConfig{
			IsOfferer:      false,
			SessionID:      "turn-sess-1",
			FromPub:        pubB,
			TargetPub:      pubA,
			DeviceID:       grpB.LocalDeviceID,
			Label:          "turn-b",
			Epoch:          1,
			TURNServers:    []TURNServerSpec{{URLs: []string{turnURL}, Username: uB, Credential: pB, ExpiresAt: expB.Unix()}},
			ForceTURNRelay: true,
			AllowLoopback:  true,
			ServerTLS:      sTLS,
			ClientTLS:      cTLS,
			RemoteCardCh:   aToB,
			EmitLocalCard: func(c ICECard) error {
				bToA <- c
				return nil
			},
		})
		resB <- iceRes{qconn: qc, path: path, cleanup: cl, err: e}
	}()

	rA, rB := <-resA, <-resB
	if rA.err != nil {
		t.Fatalf("TURN EstablishICEQUIC A: %v", rA.err)
	}
	if rB.err != nil {
		t.Fatalf("TURN EstablishICEQUIC B: %v", rB.err)
	}
	defer func() {
		_ = rA.qconn.CloseWithError(0, "done")
		_ = rB.qconn.CloseWithError(0, "done")
		rA.cleanup()
		rB.cleanup()
	}()
	if rA.path != PathTURNRelay || rB.path != PathTURNRelay {
		t.Fatalf("expected PathTURNRelay on both peers, got A=%s B=%s", rA.path, rB.path)
	}
	if turnSrv.Allocations() < 1 || turnSrv.CredsIssued() != 2 {
		t.Fatalf("expected active TURN allocations and 2 issued creds, got allocs=%d creds=%d", turnSrv.Allocations(), turnSrv.CredsIssued())
	}

	// Verify official BRC-103 mutual auth works cleanly over the TURN-relayed QUIC tunnel!
	errA := make(chan error, 1)
	errB := make(chan error, 1)
	go func() {
		_, e := AuthenticateQUICConn(ctx, rA.qconn, BRC103HandshakeConfig{
			Wallet: wA, GroupTag: grpA.GroupTag, DeviceID: grpA.LocalDeviceID, Label: "turn-a", Epoch: 1, IsInitiator: true,
		})
		errA <- e
	}()
	go func() {
		_, e := AuthenticateQUICConn(ctx, rB.qconn, BRC103HandshakeConfig{
			Wallet: wB, GroupTag: grpB.GroupTag, DeviceID: grpB.LocalDeviceID, Label: "turn-b", Epoch: 1, IsInitiator: false,
		})
		errB <- e
	}()
	if e := <-errA; e != nil {
		t.Fatalf("BRC-103 over TURN A: %v", e)
	}
	if e := <-errB; e != nil {
		t.Fatalf("BRC-103 over TURN B: %v", e)
	}
}

func TestBulkStreamDoesNotBlockSmallLiveEdit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	wA, pubA := newTestWallet(t)
	wB, pubB := newTestWallet(t)
	grpA, err := bstack.NewPersonalSyncGroup(pubA, "bulk-a", nil, bstack.SyncTransportP2P)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := grpA.EncodePairingToken(pubA, 10*time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pl, err := bstack.DecodePairingToken(tok, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	grpB, err := bstack.JoinPersonalSyncGroup(pl, pubB, "bulk-b")
	if err != nil {
		t.Fatal(err)
	}
	grpA.UpsertDevice(grpB.LocalDeviceID, "bulk-b", pubB, time.Now().Unix())

	hostA := newFakeGASPHost(grpA, pubA, wA)
	hostB := newFakeGASPHost(grpB, pubB, wB)

	bulkStarted := make(chan struct{}, 1)
	var bulkDoneAt, fastDoneAt time.Time
	var tsMu sync.Mutex
	hostB.onBeforeApply = func(env bstack.SyncDeltaEnvelope) {
		switch env.Shard {
		case "huge-history":
			if env.TotalChunks <= 1 || env.ChunkIndex == env.TotalChunks-1 {
				select {
				case bulkStarted <- struct{}{}:
				default:
				}
				// Simulate a slow multi-megabyte historical SQLite import!
				time.Sleep(600 * time.Millisecond)
				tsMu.Lock()
				bulkDoneAt = time.Now()
				tsMu.Unlock()
			}
		case "live-edit":
			tsMu.Lock()
			fastDoneAt = time.Now()
			tsMu.Unlock()
		}
	}

	meshA, err := StartMesh(ctx, hostA, MeshConfig{
		ListenAddr: "127.0.0.1:0", DisableLAN: true, DisablePortMap: true, DisableRoamWatch: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer meshA.Close()

	meshB, err := StartMesh(ctx, hostB, MeshConfig{
		ListenAddr: "127.0.0.1:0", DisableLAN: true, DisablePortMap: true, DisableRoamWatch: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer meshB.Close()

	if err := meshA.DialDirect(ctx, meshB.ListenAddr(), PathDirectLAN); err != nil {
		t.Fatalf("DialDirect: %v", err)
	}

	// Stream an incompressible 1.2 MiB multi-chunk transfer (>=7 x 160 KiB chunks on ONE QUIC uni-stream)
	// concurrently with a 2 KiB single-chunk live edit on the fast control stream!
	bulkPayload := make([]byte, 1200<<10)
	if _, rErr := rand.Read(bulkPayload); rErr != nil {
		t.Fatal(rErr)
	}
	bulkChunks, _, _, err := bstack.EncodeSyncShardChunks(bstack.SyncDeltaEnvelope{
		Kind: "shard_delta", WriterPub: pubA, DeviceID: grpA.LocalDeviceID,
		Shard: "huge-history", Branch: "main", HeadCommit: "bulk-1",
		SentAt: time.Now().Unix(),
	}, nil, bulkPayload)
	if err != nil || len(bulkChunks) < 7 {
		t.Fatalf("EncodeSyncShardChunks bulk: err=%v count=%d", err, len(bulkChunks))
	}
	bulkErrCh := make(chan error, 1)
	go func() {
		_, allOK, bErr := meshA.BroadcastEnvelopes(ctx, bulkChunks)
		if bErr == nil && !allOK {
			bErr = fmt.Errorf("bulk not acknowledged by all peers")
		}
		bulkErrCh <- bErr
	}()

	select {
	case <-bulkStarted:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for bulk stream to enter ApplyIncomingEnvelope")
	}

	fastChunks, _, _, err := bstack.EncodeSyncShardChunks(bstack.SyncDeltaEnvelope{
		Kind: "shard_delta", WriterPub: pubA, DeviceID: grpA.LocalDeviceID,
		Shard: "live-edit", Branch: "main", HeadCommit: "live-1",
		SentAt: time.Now().Unix(),
	}, nil, []byte("tiny-2kb-live-edit"))
	if err != nil || len(fastChunks) != 1 {
		t.Fatalf("EncodeSyncShardChunks fast: err=%v count=%d", err, len(fastChunks))
	}
	fastStart := time.Now()
	_, fastAllOK, fastErr := meshA.BroadcastEnvelopes(ctx, fastChunks)
	fastElapsed := time.Since(fastStart)
	if fastErr != nil || !fastAllOK {
		t.Fatalf("fast live edit failed: err=%v allOK=%v", fastErr, fastAllOK)
	}
	if bErr := <-bulkErrCh; bErr != nil {
		t.Fatalf("bulk envelope failed: %v", bErr)
	}

	tsMu.Lock()
	bDone := bulkDoneAt
	fDone := fastDoneAt
	tsMu.Unlock()
	if !fDone.Before(bDone) {
		t.Fatalf("HEAD-OF-LINE BLOCKING DETECTED: fast live edit (%v) did not overtake in-flight bulk shard (%v)!", fDone, bDone)
	}
	if fastElapsed > 450*time.Millisecond {
		t.Fatalf("fast live edit took too long (%v) while bulk stream was in flight", fastElapsed)
	}
	// Verify dedicated uni-stream counter incremented!
	sessA := meshA.snapshotSessions()
	if len(sessA) != 1 || sessA[0].bulkSent.Load() != 1 {
		t.Fatalf("expected exactly 1 bulk QUIC uni-stream sent, got %d sessions", len(sessA))
	}
}

func TestMeshSameIdentityAndThreePeerRoamSleepWakeSoak(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Device A and Device C intentionally share ONE identity key (same seed, different DeviceIDs!),
	// while Device B uses its own separate identity key!
	wAC, pubAC := newTestWallet(t)
	wB, pubB := newTestWallet(t)

	grpA, err := bstack.NewPersonalSyncGroup(pubAC, "desktop-a", nil, bstack.SyncTransportP2P)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := grpA.EncodePairingToken(pubAC, 10*time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pl, err := bstack.DecodePairingToken(tok, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	grpB, err := bstack.JoinPersonalSyncGroup(pl, pubB, "laptop-b")
	if err != nil {
		t.Fatal(err)
	}
	grpC, err := bstack.JoinPersonalSyncGroup(pl, pubAC, "laptop-c-same-seed")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	grpA.UpsertDevice(grpB.LocalDeviceID, "laptop-b", pubB, now)
	grpA.UpsertDevice(grpC.LocalDeviceID, "laptop-c-same-seed", pubAC, now)
	grpB.UpsertDevice(grpC.LocalDeviceID, "laptop-c-same-seed", pubAC, now)
	grpC.UpsertDevice(grpB.LocalDeviceID, "laptop-b", pubB, now)

	hostA := newFakeGASPHost(grpA, pubAC, wAC)
	hostB := newFakeGASPHost(grpB, pubB, wB)
	hostC := newFakeGASPHost(grpC, pubAC, wAC)

	meshA, err := StartMesh(ctx, hostA, MeshConfig{
		ListenAddr: "127.0.0.1:0", LANMulticast: "127.0.0.1:0", DisablePortMap: true, RoamCheckPeriod: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer meshA.Close()

	meshB, err := StartMesh(ctx, hostB, MeshConfig{
		ListenAddr: "127.0.0.1:0", LANMulticast: "127.0.0.1:0", DisablePortMap: true, RoamCheckPeriod: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	meshC, err := StartMesh(ctx, hostC, MeshConfig{
		ListenAddr: "127.0.0.1:0", LANMulticast: "127.0.0.1:0", DisablePortMap: true, RoamCheckPeriod: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer meshC.Close()

	wireLAN := func(mA, mB, mC *Mesh) {
		mA.lanDisc.SetUnicastDestinations([]string{mB.LANListenAddr(), mC.LANListenAddr()})
		mB.lanDisc.SetUnicastDestinations([]string{mA.LANListenAddr(), mC.LANListenAddr()})
		mC.lanDisc.SetUnicastDestinations([]string{mA.LANListenAddr(), mB.LANListenAddr()})
		mA.lanDisc.ForceAnnounce()
		mB.lanDisc.ForceAnnounce()
		mC.lanDisc.ForceAnnounce()
	}
	wireLAN(meshA, meshB, meshC)

	waitConnected := func(m *Mesh, want int) {
		t.Helper()
		dl := time.Now().Add(8 * time.Second)
		for time.Now().Before(dl) {
			if m.Status().ConnectedDirect >= want {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("mesh %s only reached %d/%d direct peers (status=%+v)", m.host.GroupConfig().LocalLabel, m.Status().ConnectedDirect, want, m.Status())
	}
	waitConnected(meshA, 2)
	waitConnected(meshB, 2)
	waitConnected(meshC, 2)

	// Phase 1: 15 rapid edits rotating across A, B, and C (same-seed peer)!
	for i := 1; i <= 15; i++ {
		shard := fmt.Sprintf("soak-%d", i%5)
		head := fmt.Sprintf("commit-p1-%02d", i)
		payload := []byte(fmt.Sprintf("payload-p1-%02d", i))
		var srcHost *fakeGASPHost
		var srcMesh *Mesh
		switch i % 3 {
		case 0:
			srcHost, srcMesh = hostA, meshA
		case 1:
			srcHost, srcMesh = hostB, meshB
		default:
			srcHost, srcMesh = hostC, meshC
		}
		srcHost.putShard(shard, head, payload)
		ch, _, _, cErr := bstack.EncodeSyncShardChunks(bstack.SyncDeltaEnvelope{
			Kind: "shard_delta", WriterPub: srcHost.pubHex, DeviceID: srcHost.cfg.LocalDeviceID,
			Shard: shard, Branch: "main", HeadCommit: head, SentAt: time.Now().Unix(),
		}, nil, payload)
		if cErr != nil || len(ch) != 1 {
			t.Fatalf("phase 1 edit %d encode chunks failed: len=%d err=%v", i, len(ch), cErr)
		}
		_, allOK, bErr := srcMesh.BroadcastEnvelope(ctx, ch[0])
		if bErr != nil || !allOK {
			t.Fatalf("phase 1 edit %d broadcast failed: err=%v allOK=%v", i, bErr, allOK)
		}
	}

	// Phase 2: Simulate Device B sleeping / roaming onto a brand new Wi-Fi port!
	meshB.Close()
	// Push 10 more edits between A and C while B is asleep.
	for i := 16; i <= 25; i++ {
		shard := fmt.Sprintf("soak-%d", i%5)
		head := fmt.Sprintf("commit-p2-%02d", i)
		payload := []byte(fmt.Sprintf("payload-p2-%02d", i))
		hostA.putShard(shard, head, payload)
		ch, _, _, cErr := bstack.EncodeSyncShardChunks(bstack.SyncDeltaEnvelope{
			Kind: "shard_delta", WriterPub: pubAC, DeviceID: grpA.LocalDeviceID,
			Shard: shard, Branch: "main", HeadCommit: head, SentAt: time.Now().Unix(),
		}, nil, payload)
		if cErr != nil || len(ch) != 1 {
			t.Fatalf("phase 2 edit %d encode chunks failed: len=%d err=%v", i, len(ch), cErr)
		}
		delivered, _, bErr := meshA.BroadcastEnvelope(ctx, ch[0])
		if bErr != nil || len(delivered) != 1 {
			t.Fatalf("phase 2 edit %d expected 1 live peer (C), got err=%v delivered=%v", i, bErr, delivered)
		}
	}

	// Device B wakes up on a fresh ephemeral UDP port and A+C experience a roam/wake event!
	meshB2, err := StartMesh(ctx, hostB, MeshConfig{
		ListenAddr: "127.0.0.1:0", LANMulticast: "127.0.0.1:0", DisablePortMap: true, RoamCheckPeriod: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer meshB2.Close()

	wireLAN(meshA, meshB2, meshC)
	meshA.HandleNetworkOrWakeEvent(ctx, true, true)
	meshC.HandleNetworkOrWakeEvent(ctx, true, true)
	waitConnected(meshB2, 2)

	// Wait for automatic anti-entropy GASP digest pull to converge Device B bit-for-bit on all 5 shards!
	dl := time.Now().Add(8 * time.Second)
	for time.Now().Before(dl) {
		allMatch := true
		hostA.mu.RLock()
		hostB.mu.RLock()
		hostC.mu.RLock()
		for k, wantHead := range hostA.shards {
			if hostB.shards[k] != wantHead || hostC.shards[k] != wantHead {
				allMatch = false
				break
			}
		}
		hostC.mu.RUnlock()
		hostB.mu.RUnlock()
		hostA.mu.RUnlock()
		if allMatch {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	hostA.mu.RLock()
	hostB.mu.RLock()
	hostC.mu.RLock()
	defer hostA.mu.RUnlock()
	defer hostB.mu.RUnlock()
	defer hostC.mu.RUnlock()
	for k, wantHead := range hostA.shards {
		if hostB.shards[k] != wantHead || hostC.shards[k] != wantHead {
			t.Fatalf("3-peer convergence mismatch on %s: A=%s B=%s C=%s", k, wantHead, hostB.shards[k], hostC.shards[k])
		}
		if !bytes.Equal(hostB.payloads[k], hostA.payloads[k]) || !bytes.Equal(hostC.payloads[k], hostA.payloads[k]) {
			t.Fatalf("3-peer payload mismatch on %s", k)
		}
	}
	if meshA.Status().RoamEvents < 1 || meshC.Status().RoamEvents < 1 {
		t.Fatalf("expected roam events tracked on A & C")
	}
}
