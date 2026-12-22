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
	maxGASPFrameBytes     = 32 << 20  // 32 MiB direct P2P capsule limit (no CHIRP or Hub ceiling!)
	bulkStreamThreshold   = 256 << 10 // >256 KiB capsules use dedicated QUIC uni-streams (zero head-of-line blocking!)
	gaspAntiEntropyPeriod = 30 * time.Second
	gaspPingWatchPeriod   = 10 * time.Second
	gaspMaxMissedPings    = 2
	gaspBroadcastAckWait  = 4 * time.Second
	gaspBulkAckWait       = 15 * time.Second
	gaspMaxBulkAckWait    = 90 * time.Second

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

	pingMu      sync.Mutex
	pingSent    map[int64]time.Time
	missedPings atomic.Int32
	wantedMu    sync.Mutex
	lastWant    map[string]string // shard -> last remoteHead already requested on this session
	lastPolW    string            // last remote policyHash already requested on this session
	latencyMs   atomic.Int64
	lastSeen    atomic.Int64
	bytesSent   atomic.Uint64
	bytesRecv   atomic.Uint64
	envSent     atomic.Uint64
	envRecv     atomic.Uint64
	bulkSent    atomic.Uint64
	bulkRecv    atomic.Uint64

	cancel    context.CancelFunc
	closeOnce sync.Once
	done      chan struct{}
	fastInCh  chan gaspFrame // high-priority control digests & small live edits (<=256 KiB)
	bulkInCh  chan gaspFrame // dedicated low-priority bulk capsules (>256 KiB) from uni-streams
	outCh     chan gaspFrame // outbound wants (separate goroutine prevents bidirectional stream deadlock!)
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
		lastWant:   make(map[string]string),
		cancel:     cancel,
		done:       make(chan struct{}),
		fastInCh:   make(chan gaspFrame, 256),
		bulkInCh:   make(chan gaspFrame, 32),
		outCh:      make(chan gaspFrame, 64),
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

type sealedGASPChunk struct {
	frameHash string
	wire      []byte
}

func (ps *peerSession) writeBulkChunkStream(ctx context.Context, chunks []sealedGASPChunk) error {
	if len(chunks) == 0 {
		return nil
	}
	if ps.qconn == nil {
		for _, c := range chunks {
			if err := ps.writeFrame(ctx, gaspFrame{Kind: gaspKindEnvelope, FrameHash: c.frameHash, Wire: c.wire}); err != nil {
				return err
			}
		}
		return nil
	}
	openCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	uni, err := ps.qconn.OpenUniStreamSync(openCtx)
	cancel()
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = uni.SetWriteDeadline(dl)
	}
	var totalBytes uint64
	var hdr [4]byte
	for _, c := range chunks {
		f := gaspFrame{V: 1, Kind: gaspKindEnvelope, FrameHash: c.frameHash, Wire: c.wire}
		raw, mErr := json.Marshal(f)
		if mErr != nil {
			_ = uni.Close()
			return mErr
		}
		if len(raw) == 0 || len(raw) > maxGASPFrameBytes {
			_ = uni.Close()
			return fmt.Errorf("p2pgasp: bulk frame size %d out of bounds", len(raw))
		}
		binary.BigEndian.PutUint32(hdr[:], uint32(len(raw))) //nolint:gosec // bounded by maxGASPFrameBytes
		if _, wErr := uni.Write(hdr[:]); wErr != nil {
			_ = uni.Close()
			return wErr
		}
		if _, wErr := uni.Write(raw); wErr != nil {
			_ = uni.Close()
			return wErr
		}
		totalBytes += uint64(4 + len(raw))
	}
	if err := uni.Close(); err != nil {
		return err
	}
	ps.bytesSent.Add(totalBytes)
	ps.bulkSent.Add(1)
	ps.mesh.directBytesSent.Add(totalBytes)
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
	if ps.missedPings.Add(1) > gaspMaxMissedPings {
		ps.close()
		return
	}
	nonce := time.Now().UnixNano()
	ps.pingMu.Lock()
	ps.pingSent[nonce] = time.Now()
	if len(ps.pingSent) > 32 {
		clear(ps.pingSent)
		ps.pingSent[nonce] = time.Now()
	}
	ps.pingMu.Unlock()
	if err := ps.writeFrame(ctx, gaspFrame{Kind: gaspKindPing, Nonce: nonce}); err != nil {
		ps.close()
	}
}

func (ps *peerSession) sendChunksAndWaitAck(ctx context.Context, chunks []sealedGASPChunk) error {
	if len(chunks) == 0 {
		return nil
	}
	ackKey := chunks[len(chunks)-1].frameHash
	ch := make(chan error, 1)
	ps.ackMu.Lock()
	ps.ackChs[ackKey] = ch
	ps.ackMu.Unlock()
	defer func() {
		ps.ackMu.Lock()
		delete(ps.ackChs, ackKey)
		ps.ackMu.Unlock()
	}()

	isBulk := len(chunks) > 1 || len(chunks[0].wire) > bulkStreamThreshold
	var err error
	if isBulk {
		err = ps.writeBulkChunkStream(ctx, chunks)
	} else {
		err = ps.writeFrame(ctx, gaspFrame{
			Kind:      gaspKindEnvelope,
			FrameHash: chunks[0].frameHash,
			Wire:      chunks[0].wire,
		})
	}
	if err != nil {
		return err
	}
	ps.envSent.Add(uint64(len(chunks)))
	ps.mesh.directEnvelopesSent.Add(uint64(len(chunks)))

	ackWait := gaspBroadcastAckWait
	if isBulk {
		ackWait = min(max(gaspBulkAckWait, time.Duration(len(chunks))*250*time.Millisecond), gaspMaxBulkAckWait)
	}
	waitCtx, cancel := context.WithTimeout(ctx, ackWait)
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
		ps.mesh.removeSession(peerSessionKey(ps.peer.DeviceID, ps.peer.PubHex), ps)
		close(ps.done)
	}()

	// Dedicated fast lane (digests + live small edits <=256 KiB), separate bulk lane (>256 KiB
	// unidirectional QUIC streams), and outbound want loop prevent both QUIC stream deadlock
	// and head-of-line blocking behind multi-megabyte historical shards!
	go ps.fastInboundLoop(ctx)
	go ps.bulkInboundLoop(ctx)
	go ps.acceptBulkUniStreamsLoop(ctx)
	go ps.outboundLoop(ctx)
	go func() {
		_ = ps.sendDigest(ctx)
		ps.sendPing(ctx)
	}()
	go ps.antiEntropyLoop(ctx)
	go ps.pingWatchdogLoop(ctx)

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
		ps.missedPings.Store(0)

		var frame gaspFrame
		if json.Unmarshal(buf, &frame) != nil {
			continue
		}
		switch frame.Kind {
		case gaspKindAck:
			ps.handleAck(frame.FrameHash, frame.OK, frame.Err)
		case gaspKindPong:
			ps.handlePong(frame.Nonce)
		case gaspKindPing:
			go func(nonce int64) { _ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindPong, Nonce: nonce}) }(frame.Nonce)
		case gaspKindWant:
			select {
			case ps.outCh <- frame:
			case <-ctx.Done():
				return
			}
		default:
			if frame.Kind == gaspKindEnvelope && len(frame.Wire) > bulkStreamThreshold {
				select {
				case ps.bulkInCh <- frame:
				case <-ctx.Done():
					return
				}
			} else {
				select {
				case ps.fastInCh <- frame:
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

func (ps *peerSession) acceptBulkUniStreamsLoop(ctx context.Context) {
	if ps.qconn == nil {
		return
	}
	sem := make(chan struct{}, 8)
	for {
		uni, err := ps.qconn.AcceptUniStream(ctx)
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
			go func(u *quic.ReceiveStream) {
				defer func() { <-sem }()
				ps.readBulkUniStream(ctx, u)
			}(uni)
		case <-ctx.Done():
			uni.CancelRead(0)
			return
		default:
			uni.CancelRead(0)
		}
	}
}

func (ps *peerSession) readBulkUniStream(ctx context.Context, uni *quic.ReceiveStream) {
	var hdr [4]byte
	for {
		if ctx.Err() != nil {
			return
		}
		if _, err := io.ReadFull(uni, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > maxGASPFrameBytes {
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(uni, buf); err != nil {
			return
		}
		recBytes := uint64(4 + n)
		ps.bytesRecv.Add(recBytes)
		ps.bulkRecv.Add(1)
		ps.mesh.directBytesRecv.Add(recBytes)
		ps.lastSeen.Store(time.Now().Unix())
		ps.missedPings.Store(0)

		var frame gaspFrame
		if json.Unmarshal(buf, &frame) != nil || frame.Kind != gaspKindEnvelope {
			return
		}
		select {
		case ps.bulkInCh <- frame:
		case <-ctx.Done():
			return
		}
	}
}

func (ps *peerSession) fastInboundLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-ps.fastInCh:
			ps.handleFrame(ctx, f)
		}
	}
}

func (ps *peerSession) bulkInboundLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-ps.bulkInCh:
			ps.handleFrame(ctx, f)
		}
	}
}

func (ps *peerSession) pingWatchdogLoop(ctx context.Context) {
	ticker := time.NewTicker(gaspPingWatchPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ps.sendPing(ctx)
		}
	}
}

func (ps *peerSession) outboundLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-ps.outCh:
			ps.handleWant(ctx, f.WantShards, f.WantPolicy)
		}
	}
}

func (ps *peerSession) handlePong(nonce int64) {
	ps.missedPings.Store(0)
	ps.pingMu.Lock()
	sentAt, ok := ps.pingSent[nonce]
	delete(ps.pingSent, nonce)
	ps.pingMu.Unlock()
	if ok {
		ms := max(time.Since(sentAt).Milliseconds(), 1)
		ps.latencyMs.Store(ms)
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
		ps.handlePong(f.Nonce)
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
	ps.wantedMu.Lock()
	var wants []gaspShardWant
	for sh, remoteHead := range remote.Shards {
		if remoteHead == "" {
			continue
		}
		if cfg != nil && cfg.IsShardExcluded(sh) {
			continue
		}
		localHead := local.Shards[sh]
		if localHead == remoteHead || ps.mesh.host.HasCommit(sh, remoteHead) {
			delete(ps.lastWant, sh)
			continue
		}
		if ps.lastWant[sh] == remoteHead {
			continue
		}
		ps.lastWant[sh] = remoteHead
		wants = append(wants, gaspShardWant{Shard: sh, SinceCommit: localHead})
	}
	wantPolicy := false
	if remote.PolicyHash != "" && remote.PolicyHash != local.PolicyHash && ps.lastPolW != remote.PolicyHash {
		ps.lastPolW = remote.PolicyHash
		wantPolicy = true
	}
	ps.wantedMu.Unlock()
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
		envs, ok, err := ps.mesh.host.ExportShardDelta(ctx, w.Shard, w.SinceCommit)
		if err != nil || !ok || len(envs) == 0 {
			continue
		}
		sealed := make([]sealedGASPChunk, 0, len(envs))
		sealOK := true
		for _, env := range envs {
			ensureSyncedEnvelopeSender(&env, localPub)
			wire, sErr := cfg.SealSyncEnvelope(env)
			if sErr != nil {
				sealOK = false
				break
			}
			fh := bstack.ComputeSyncFrameHash(cfg.GroupTag, localPub, wire)
			sealed = append(sealed, sealedGASPChunk{frameHash: fh, wire: wire})
		}
		if !sealOK || len(sealed) == 0 {
			continue
		}
		if len(sealed) > 1 || len(sealed[0].wire) > bulkStreamThreshold {
			go func(chunks []sealedGASPChunk) {
				if wErr := ps.writeBulkChunkStream(ctx, chunks); wErr == nil {
					ps.envSent.Add(uint64(len(chunks)))
					ps.mesh.directEnvelopesSent.Add(uint64(len(chunks)))
				}
			}(sealed)
		} else {
			_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindEnvelope, FrameHash: sealed[0].frameHash, Wire: sealed[0].wire})
			ps.envSent.Add(1)
			ps.mesh.directEnvelopesSent.Add(1)
		}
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
	// For multi-chunk transfers, emit one final ACK on the last chunk so sender does not stall on N ACKs.
	if env.TotalChunks <= 1 || env.ChunkIndex == env.TotalChunks-1 {
		_ = ps.writeFrame(ctx, gaspFrame{Kind: gaspKindAck, FrameHash: frameHash, OK: true})
	}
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
