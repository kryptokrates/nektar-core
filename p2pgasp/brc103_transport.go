package p2pgasp

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/quic-go/quic-go"
)

const (
	maxBRC103FrameBytes = 1 << 20 // 1 MiB cap on BRC-103 auth messages
	brc103HandshakeWait = 10 * time.Second
)

// AuthenticatedPeer carries the verified BRC-103 peer identity after a mutual QUIC stream handshake.
type AuthenticatedPeer struct {
	PubHex   string
	DeviceID string
	Label    string
	Epoch    uint64
}

type brc103Hello struct {
	V              int    `json:"v"`
	GroupTag       string `json:"groupTag"`
	DeviceID       string `json:"deviceId"`
	Label          string `json:"label,omitempty"`
	Epoch          uint64 `json:"epoch"`
	EpochAuthB64   string `json:"epochAuthB64,omitempty"`
	ChannelBindHex string `json:"channelBindHex,omitempty"`
}

// quicAuthTransport adapts a bidirectional QUIC stream into a BRC-103 auth.Transport
// using length-prefixed JSON framing (uint32 BE length + AuthMessage JSON).
type quicAuthTransport struct {
	ctx    context.Context
	stream *quic.Stream
	sendMu sync.Mutex

	cbMu sync.RWMutex
	cb   func(context.Context, *auth.AuthMessage) error

	startOnce sync.Once
	cancel    context.CancelFunc
	done      chan struct{}
}

func newQUICAuthTransport(parent context.Context, s *quic.Stream) *quicAuthTransport {
	ctx, cancel := context.WithCancel(parent)
	return &quicAuthTransport{
		ctx:    ctx,
		stream: s,
		cancel: cancel,
		done:   make(chan struct{}),
	}
}

func (t *quicAuthTransport) Close() {
	if t.cancel != nil {
		t.cancel()
	}
}

func (t *quicAuthTransport) Send(ctx context.Context, message *auth.AuthMessage) error {
	raw, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("brc103 marshal: %w", err)
	}
	if len(raw) == 0 || len(raw) > maxBRC103FrameBytes {
		return fmt.Errorf("brc103 message size %d out of bounds", len(raw))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw))) //nolint:gosec // bounded by maxBRC103FrameBytes

	t.sendMu.Lock()
	defer t.sendMu.Unlock()
	if dl, ok := ctx.Deadline(); ok {
		_ = t.stream.SetWriteDeadline(dl)
		defer func() { _ = t.stream.SetWriteDeadline(time.Time{}) }()
	}
	if _, err := t.stream.Write(hdr[:]); err != nil {
		return err
	}
	_, err = t.stream.Write(raw)
	return err
}

func (t *quicAuthTransport) OnData(callback func(context.Context, *auth.AuthMessage) error) error {
	t.cbMu.Lock()
	t.cb = callback
	t.cbMu.Unlock()
	t.startOnce.Do(func() {
		go t.readLoop(t.ctx)
	})
	return nil
}

func (t *quicAuthTransport) GetRegisteredOnData() (func(context.Context, *auth.AuthMessage) error, error) {
	t.cbMu.RLock()
	cb := t.cb
	t.cbMu.RUnlock()
	if cb == nil {
		return nil, errors.New("brc103: no OnData callback registered")
	}
	return cb, nil
}

func (t *quicAuthTransport) readLoop(ctx context.Context) {
	defer close(t.done)
	var hdr [4]byte
	for {
		if ctx.Err() != nil {
			return
		}
		if _, err := io.ReadFull(t.stream, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > maxBRC103FrameBytes {
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(t.stream, buf); err != nil {
			return
		}
		var msg auth.AuthMessage
		if json.Unmarshal(buf, &msg) != nil {
			continue
		}
		t.cbMu.RLock()
		cb := t.cb
		t.cbMu.RUnlock()
		if cb != nil {
			// Run callback asynchronously so auth.Peer's waiting ToPeer/GetAuthenticatedSession
			// never deadlocks while the reader loop continues reading initialResponse frames!
			mCopy := msg
			go func() {
				_ = cb(ctx, &mCopy)
			}()
		}
	}
}

func silentSlogLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// BRC103HandshakeConfig supplies local credentials and peer authorization policy for a P2P handshake.
type BRC103HandshakeConfig struct {
	Wallet          sdkwallet.Interface
	GroupTag        string
	DeviceID        string
	Label           string
	Epoch           uint64
	EpochAuthB64    string
	VerifyEpochAuth func(peerPubHex, peerDeviceID, epochAuthB64 string) error
	IsAllowed       func(peerPubHex, peerDeviceID string) error
	IsInitiator     bool
}

// AuthenticateQUICConn performs official BRC-103 mutual authentication (go-sdk/auth.Peer)
// over QUIC stream 0, rejecting revoked or unauthorized peers before any sync data is exchanged.
func AuthenticateQUICConn(ctx context.Context, conn *quic.Conn, cfg BRC103HandshakeConfig) (AuthenticatedPeer, error) {
	if conn == nil || cfg.Wallet == nil {
		return AuthenticatedPeer{}, errors.New("brc103: nil conn or wallet")
	}
	hCtx, cancel := context.WithTimeout(ctx, brc103HandshakeWait)
	defer cancel()

	var stream *quic.Stream
	var err error
	if cfg.IsInitiator {
		stream, err = conn.OpenStreamSync(hCtx)
	} else {
		stream, err = conn.AcceptStream(hCtx)
	}
	if err != nil {
		return AuthenticatedPeer{}, fmt.Errorf("brc103 open/accept stream: %w", err)
	}
	defer func() { _ = stream.Close() }()

	tr := newQUICAuthTransport(hCtx, stream)
	defer tr.Close()

	peer := auth.NewPeer(&auth.PeerOptions{
		Wallet:    cfg.Wallet,
		Transport: tr,
		Logger:    silentSlogLogger(),
	})
	defer func() { _ = peer.Stop() }()

	tlsState := conn.ConnectionState().TLS
	ekm, eErr := tlsState.ExportKeyingMaterial("EXPORTER-nektar-brc103-v2", nil, 32)
	if eErr != nil || len(ekm) != 32 {
		return AuthenticatedPeer{}, fmt.Errorf("brc103 export TLS 1.3 channel binding: %w", eErr)
	}
	channelBindHex := hex.EncodeToString(ekm)
	localHelloBytes, err := json.Marshal(brc103Hello{
		V:              2,
		GroupTag:       cfg.GroupTag,
		DeviceID:       cfg.DeviceID,
		Label:          cfg.Label,
		Epoch:          cfg.Epoch,
		EpochAuthB64:   cfg.EpochAuthB64,
		ChannelBindHex: channelBindHex,
	})
	if err != nil {
		return AuthenticatedPeer{}, err
	}

	type authResult struct {
		peer AuthenticatedPeer
		err  error
	}
	resCh := make(chan authResult, 1)

	peer.ListenForGeneralMessages(func(msgCtx context.Context, senderPub *ec.PublicKey, payload []byte) error {
		ap, aErr := verifyIncomingHello(senderPub, payload, cfg, channelBindHex)
		if aErr != nil {
			select {
			case resCh <- authResult{err: aErr}:
			default:
			}
			return aErr
		}
		if !cfg.IsInitiator {
			// Responder sends back its mutually authenticated BRC-103 hello over the established session.
			if sErr := peer.ToPeer(msgCtx, localHelloBytes, senderPub, int(brc103HandshakeWait.Milliseconds())); sErr != nil {
				select {
				case resCh <- authResult{err: sErr}:
				default:
				}
				return sErr
			}
		}
		select {
		case resCh <- authResult{peer: ap}:
		default:
		}
		return nil
	})

	if cfg.IsInitiator {
		if err := peer.ToPeer(hCtx, localHelloBytes, nil, int(brc103HandshakeWait.Milliseconds())); err != nil {
			return AuthenticatedPeer{}, fmt.Errorf("brc103 initiator handshake: %w", err)
		}
	}

	select {
	case r := <-resCh:
		if r.err != nil {
			return AuthenticatedPeer{}, r.err
		}
		// Wait briefly for the initiator to receive our final authenticated BRC-103 message
		// and close stream 0 cleanly (returns in <1 ms on LAN, never truncates under heavy CPU / -race).
		if !cfg.IsInitiator {
			flushTimer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-tr.done:
			case <-flushTimer.C:
			case <-hCtx.Done():
			}
			flushTimer.Stop()
		}
		return r.peer, nil
	case <-tr.done:
		return AuthenticatedPeer{}, errors.New("brc103 handshake rejected or stream closed by peer")
	case <-hCtx.Done():
		return AuthenticatedPeer{}, fmt.Errorf("brc103 handshake timeout: %w", hCtx.Err())
	}
}

func verifyIncomingHello(senderPub *ec.PublicKey, payload []byte, cfg BRC103HandshakeConfig, wantChannelBindHex string) (AuthenticatedPeer, error) {
	if senderPub == nil {
		return AuthenticatedPeer{}, errors.New("brc103: missing sender public key")
	}
	pubHex := strings.ToLower(hex.EncodeToString(senderPub.Compressed()))
	var h brc103Hello
	if err := json.Unmarshal(payload, &h); err != nil || h.V != 2 {
		return AuthenticatedPeer{}, errors.New("brc103: malformed or unsupported peer hello version (require v2)")
	}
	gotBind := strings.ToLower(strings.TrimSpace(h.ChannelBindHex))
	wantBind := strings.ToLower(strings.TrimSpace(wantChannelBindHex))
	if len(gotBind) != 64 || len(wantBind) != 64 || subtle.ConstantTimeCompare([]byte(gotBind), []byte(wantBind)) != 1 {
		return AuthenticatedPeer{}, errors.New("brc103: TLS 1.3 channel binding mismatch")
	}
	if !strings.EqualFold(h.GroupTag, cfg.GroupTag) {
		return AuthenticatedPeer{}, errors.New("brc103: sync groupTag mismatch")
	}
	if cfg.DeviceID != "" && h.DeviceID != "" && strings.EqualFold(cfg.DeviceID, h.DeviceID) {
		return AuthenticatedPeer{}, errors.New("brc103: self connection rejected")
	}
	if cfg.IsAllowed != nil {
		if err := cfg.IsAllowed(pubHex, h.DeviceID); err != nil {
			return AuthenticatedPeer{}, fmt.Errorf("brc103: unauthorized peer %s: %w", pubHex, err)
		}
	}
	if cfg.VerifyEpochAuth != nil {
		if err := cfg.VerifyEpochAuth(pubHex, h.DeviceID, h.EpochAuthB64); err != nil {
			return AuthenticatedPeer{}, fmt.Errorf("brc103: epoch key proof failed for %s: %w", pubHex, err)
		}
	}
	return AuthenticatedPeer{
		PubHex:   pubHex,
		DeviceID: h.DeviceID,
		Label:    h.Label,
		Epoch:    h.Epoch,
	}, nil
}
