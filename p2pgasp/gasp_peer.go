package p2pgasp

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/kryptokrates/nektar-core/bstack"
)

const (
	maxGASPFrameBytes     = 32 << 20 // 32 MiB direct P2P capsule limit (no CHIRP or Hub ceiling!)
	gaspAntiEntropyPeriod = 30 * time.Second
	gaspBroadcastAckWait  = 4 * time.Second

	gaspKindDigest   = "digest"
	gaspKindWant     = "want"
	gaspKindEnvelope = "envelope"
	gaspKindAck      = "ack"
	gaspKindPing     = "ping"
	gaspKindPong     = "pong"
)

// DigestState is a compact BRC-88-style tip summary exchanged asynchronously between paired devices.
type DigestState struct {
	Epoch      uint64            `json:"epoch"`
	PolicyHash string            `json:"policyHash,omitempty"`
	Shards     map[string]string `json:"shards"`
}

type gaspShardWant struct {
	Shard       string `json:"shard"`
	SinceCommit string `json:"sinceCommit,omitempty"`
}

type gaspFrame struct {
	V          int             `json:"v"`
	Kind       string          `json:"kind"`
	Digest     *DigestState    `json:"digest,omitempty"`
	WantShards []gaspShardWant `json:"wantShards,omitempty"`
	WantPolicy bool            `json:"wantPolicy,omitempty"`
	FrameHash  string          `json:"frameHash,omitempty"`
	Wire       []byte          `json:"wire,omitempty"`
	OK         bool            `json:"ok,omitempty"`
	Err        string          `json:"err,omitempty"`
	Nonce      int64           `json:"nonce,omitempty"`
}

// PeerStatus summarizes one live or offline paired peer's direct P2P GASP transport state.
type PeerStatus struct {
	DeviceID      string `json:"deviceId"`
	Label         string `json:"label,omitempty"`
	PubHex        string `json:"pubHex"`
	Connected     bool   `json:"connected"`
	Path          string `json:"path"` // direct-lan-quic | direct-wan-ice-quic | turn-relay-quic | offline
	RemoteAddr    string `json:"remoteAddr,omitempty"`
	LatencyMs     int64  `json:"latencyMs,omitempty"`
	LastSeenAt    int64  `json:"lastSeenAt,omitempty"`
	BytesSent     uint64 `json:"bytesSent"`
	BytesRecv     uint64 `json:"bytesRecv"`
	EnvelopesSent uint64 `json:"envelopesSent"`
	EnvelopesRecv uint64 `json:"envelopesRecv"`
}

type peerSession struct {
	mesh       *Mesh
	peer       AuthenticatedPeer
	path       string
	remoteAddr string
	qconn      *quic.Conn
	stream     *quic.Stream
	cleanup    func()

	sendMu sync.Mutex
	ackMu  sync.Mutex
	ackChs map[string]chan error

	pingMu    sync.Mutex
	pingSent  map[int64]time.Time
	latencyMs atomic.Int64
	lastSeen  atomic.Int64
	bytesSent atomic.Uint64
	bytesRecv atomic.Uint64
	envSent   atomic.Uint64
	envRecv   atomic.Uint64

	cancel    context.CancelFunc
	closeOnce sync.Once
	done      chan struct{}
}

func newPeerSession(
	parent context.Context,
	mesh *Mesh,
	ap AuthenticatedPeer,
	path string,
	qconn *quic.Conn,
	stream *quic.Stream,
	cleanup func(),
) *peerSession {
	ctx, cancel := context.WithCancel(parent)
	remoteAddr := ""
	if qconn != nil && qconn.RemoteAddr() != nil {
		remoteAddr = qconn.RemoteAddr().String()
	}
	ps := &peerSession{
		mesh:       mesh,
		peer:       ap,
		path:       path,
		remoteAddr: remoteAddr,
		qconn:      qconn,
		stream:     stream,
		cleanup:    cleanup,
		ackChs:     make(map[string]chan error),
		pingSent:   make(map[int64]time.Time),
		cancel:     cancel,
		done:       make(chan struct{}),
	}
	ps.lastSeen.Store(time.Now().Unix())
	go ps.run(ctx)
	return ps
}

func (ps *peerSession) status() PeerStatus {
	return PeerStatus{
		DeviceID:      ps.peer.DeviceID,
		Label:         ps.peer.Label,
		PubHex:        ps.peer.PubHex,
		Connected:     true,
		Path:          ps.path,
		RemoteAddr:    ps.remoteAddr,
		LatencyMs:     ps.latencyMs.Load(),
		LastSeenAt:    ps.lastSeen.Load(),
		BytesSent:     ps.bytesSent.Load(),
		BytesRecv:     ps.bytesRecv.Load(),
		EnvelopesSent: ps.envSent.Load(),
		EnvelopesRecv: ps.envRecv.Load(),
	}
}

func (ps *peerSession) close() {
	ps.closeOnce.Do(func() {
		if ps.cancel != nil {
			ps.cancel()
		}
		if ps.stream != nil {
			_ = ps.stream.Close()
		}
		if ps.qconn != nil {
			_ = ps.qconn.CloseWithError(0, "session closed")
		}
		if ps.cleanup != nil {
			ps.cleanup()
		}
		ps.failPendingAcks(errors.New("p2pgasp: peer session closed"))
	})
}

func (ps *peerSession) failPendingAcks(err error) {
	ps.ackMu.Lock()
	for k, ch := range ps.ackChs {
		select {
		case ch <- err:
		default:
		}
		delete(ps.ackChs, k)
	}
	ps.ackMu.Unlock()
}

func (ps *peerSession) writeFrame(ctx context.Context, f gaspFrame) error {
	f.V = 1
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > maxGASPFrameBytes {
		return fmt.Errorf("p2pgasp: frame size %d out of bounds", len(raw))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw))) //nolint:gosec // bounded by maxGASPFrameBytes

	ps.sendMu.Lock()
	defer ps.sendMu.Unlock()
	if dl, ok := ctx.Deadline(); ok {
		_ = ps.stream.SetWriteDeadline(dl)
		defer func() { _ = ps.stream.SetWriteDeadline(time.Time{}) }()
	}
	if _, err := ps.stream.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := ps.stream.Write(raw); err != nil {
		return err
	}
	n := uint64(4 + len(raw))
	ps.bytesSent.Add(n)
	ps.mesh.directBytesSent.Add(n)
	return nil
}

func (ps *peerSession) sendDigest(ctx context.Context) error {
	dig, err := ps.mesh.host.LocalDigest(ctx)
	if err != nil {
		return err
	}
	return ps.writeFrame(ctx, gaspFrame{Kind: gaspKindDigest, Digest: &dig})
}

func (ps *peerSession) sendPing(ctx context.Context) {
	nonce := time.Now().UnixNano()
	ps.pingMu.Lock()
	ps.pingSent[nonce] = time.Now()
	if len(ps.pingSent) > 32 {
		clear(ps.pingSent)
		ps.pingSent[nonce] = time.Now()
	}
	ps.pingMu.Unlock()
	_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindPing, Nonce: nonce})
}

func (ps *peerSession) sendEnvelopeAndWaitAck(ctx context.Context, frameHash string, wire []byte) error {
	ch := make(chan error, 1)
	ps.ackMu.Lock()
	ps.ackChs[frameHash] = ch
	ps.ackMu.Unlock()
	defer func() {
		ps.ackMu.Lock()
		delete(ps.ackChs, frameHash)
		ps.ackMu.Unlock()
	}()

	if err := ps.writeFrame(ctx, gaspFrame{
		Kind:      gaspKindEnvelope,
		FrameHash: frameHash,
		Wire:      wire,
	}); err != nil {
		return err
	}
	ps.envSent.Add(1)
	ps.mesh.directEnvelopesSent.Add(1)

	waitCtx, cancel := context.WithTimeout(ctx, gaspBroadcastAckWait)
	defer cancel()
	select {
	case err := <-ch:
		return err
	case <-waitCtx.Done():
		return fmt.Errorf("p2pgasp: ack timeout from %s", ps.peer.DeviceID)
	}
}

func (ps *peerSession) run(ctx context.Context) {
	defer func() {
		ps.close()
		ps.mesh.removeSession(ps.peer.PubHex, ps)
		close(ps.done)
	}()

	// Initial asynchronous GASP digest & RTT ping on connect.
	_ = ps.sendDigest(ctx)
	ps.sendPing(ctx)

	go ps.antiEntropyLoop(ctx)

	var hdr [4]byte
	for {
		if ctx.Err() != nil {
			return
		}
		if _, err := io.ReadFull(ps.stream, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > maxGASPFrameBytes {
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(ps.stream, buf); err != nil {
			return
		}
		recBytes := uint64(4 + n)
		ps.bytesRecv.Add(recBytes)
		ps.mesh.directBytesRecv.Add(recBytes)
		ps.lastSeen.Store(time.Now().Unix())

		var frame gaspFrame
		if json.Unmarshal(buf, &frame) != nil {
			continue
		}
		ps.handleFrame(ctx, frame)
	}
}

func (ps *peerSession) antiEntropyLoop(ctx context.Context) {
	ticker := time.NewTicker(gaspAntiEntropyPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = ps.sendDigest(ctx)
			ps.sendPing(ctx)
		}
	}
}

func (ps *peerSession) handleFrame(ctx context.Context, f gaspFrame) {
	switch f.Kind {
	case gaspKindDigest:
		ps.handleDigest(ctx, f.Digest)
	case gaspKindWant:
		ps.handleWant(ctx, f.WantShards, f.WantPolicy)
	case gaspKindEnvelope:
		ps.handleEnvelope(ctx, f.FrameHash, f.Wire)
	case gaspKindAck:
		ps.handleAck(f.FrameHash, f.OK, f.Err)
	case gaspKindPing:
		_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindPong, Nonce: f.Nonce})
	case gaspKindPong:
		ps.pingMu.Lock()
		sentAt, ok := ps.pingSent[f.Nonce]
		delete(ps.pingSent, f.Nonce)
		ps.pingMu.Unlock()
		if ok {
			ms := time.Since(sentAt).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			ps.latencyMs.Store(ms)
		}
	}
}

func (ps *peerSession) handleDigest(ctx context.Context, remote *DigestState) {
	if remote == nil {
		return
	}
	local, err := ps.mesh.host.LocalDigest(ctx)
	if err != nil {
		return
	}
	cfg := ps.mesh.host.GroupConfig()
	var wants []gaspShardWant
	for sh, remoteHead := range remote.Shards {
		if remoteHead == "" {
			continue
		}
		if cfg != nil && cfg.IsShardExcluded(sh) {
			continue
		}
		localHead := local.Shards[sh]
		if localHead != remoteHead {
			wants = append(wants, gaspShardWant{Shard: sh, SinceCommit: localHead})
		}
	}
	wantPolicy := remote.PolicyHash != "" && remote.PolicyHash != local.PolicyHash
	if len(wants) == 0 && !wantPolicy {
		return
	}
	_ = ps.writeFrame(ctx, gaspFrame{
		Kind:       gaspKindWant,
		WantShards: wants,
		WantPolicy: wantPolicy,
	})
}

func (ps *peerSession) handleWant(ctx context.Context, wants []gaspShardWant, wantPolicy bool) {
	cfg := ps.mesh.host.GroupConfig()
	if cfg == nil {
		return
	}
	localPub := strings.ToLower(strings.TrimSpace(ps.mesh.host.LocalPubHex()))
	for _, w := range wants {
		env, ok, err := ps.mesh.host.ExportShardDelta(ctx, w.Shard, w.SinceCommit)
		if err != nil || !ok {
			continue
		}
		wire, err := cfg.SealSyncEnvelope(env)
		if err != nil {
			continue
		}
		fh := bstack.ComputeSyncFrameHash(cfg.GroupTag, localPub, wire)
		_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindEnvelope, FrameHash: fh, Wire: wire})
		ps.envSent.Add(1)
		ps.mesh.directEnvelopesSent.Add(1)
	}
	if wantPolicy {
		env, ok, err := ps.mesh.host.ExportPolicy(ctx)
		if err == nil && ok {
			if wire, sErr := cfg.SealSyncEnvelope(env); sErr == nil {
				fh := bstack.ComputeSyncFrameHash(cfg.GroupTag, localPub, wire)
				_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindEnvelope, FrameHash: fh, Wire: wire})
				ps.envSent.Add(1)
				ps.mesh.directEnvelopesSent.Add(1)
			}
		}
	}
}

func (ps *peerSession) handleEnvelope(ctx context.Context, frameHash string, wire []byte) {
	cfg := ps.mesh.host.GroupConfig()
	if cfg == nil || len(wire) == 0 {
		_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindAck, FrameHash: frameHash, OK: false, Err: "group not configured"})
		return
	}
	env, err := cfg.OpenSyncEnvelope(wire, ps.peer.PubHex)
	if err != nil {
		_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindAck, FrameHash: frameHash, OK: false, Err: err.Error()})
		return
	}
	if frameHash == "" {
		frameHash = bstack.ComputeSyncFrameHash(cfg.GroupTag, ps.peer.PubHex, wire)
	}
	ps.envRecv.Add(1)
	ps.mesh.directEnvelopesRecv.Add(1)

	if err := ps.mesh.host.ApplyIncomingEnvelope(ctx, ps.peer.PubHex, frameHash, env); err != nil {
		_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindAck, FrameHash: frameHash, OK: false, Err: err.Error()})
		return
	}
	_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindAck, FrameHash: frameHash, OK: true})
}

func (ps *peerSession) handleAck(frameHash string, ok bool, errStr string) {
	ps.ackMu.Lock()
	ch := ps.ackChs[frameHash]
	delete(ps.ackChs, frameHash)
	ps.ackMu.Unlock()
	if ch == nil {
		return
	}
	if ok {
		ch <- nil
		return
	}
	if errStr == "" {
		errStr = "peer rejected envelope"
	}
	ch <- errors.New(errStr)
}

func ensureSyncedEnvelopeSender(env *bstack.SyncDeltaEnvelope, pubHex string) {
	if env.WriterPub == "" {
		env.WriterPub = strings.ToLower(strings.TrimSpace(pubHex))
	}
}
