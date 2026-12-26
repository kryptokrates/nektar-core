package fabric

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/lightwebinc/bcommon/interestsig"
	"github.com/lightwebinc/shard-common/interest"
)

const maxPooledPublishConnsPerAddr = 4

// PublishPool reuses persistent outbound TCP connections to BRC-149 `interest-relay/publish`
// and edge ingress endpoints (eliminating per-record TCP handshake churn).
type PublishPool struct {
	mu    sync.Mutex
	conns map[string][]net.Conn
}

var defaultPublishPool = NewPublishPool()

// NewPublishPool creates an empty persistent TCP BRC-149 publisher pool.
func NewPublishPool() *PublishPool {
	return &PublishPool{conns: make(map[string][]net.Conn)}
}

func (p *PublishPool) take(addr string) net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.conns[addr]
	if len(list) == 0 {
		return nil
	}
	c := list[len(list)-1]
	p.conns[addr] = list[:len(list)-1]
	return c
}

func (p *PublishPool) put(addr string, c net.Conn) {
	if c == nil {
		return
	}
	_ = c.SetWriteDeadline(time.Time{})
	p.mu.Lock()
	list := p.conns[addr]
	if len(list) >= maxPooledPublishConnsPerAddr {
		p.mu.Unlock()
		_ = c.Close()
		return
	}
	p.conns[addr] = append(list, c)
	p.mu.Unlock()
}

// Publish encodes a BRC-149 submission record and writes it over a pooled TCP connection to addr,
// transparently redialing once if a pooled connection went stale.
func (p *PublishPool) Publish(ctx context.Context, addr string, topics []string, beef []byte) error {
	target := strings.TrimSpace(addr)
	if target == "" {
		return fmt.Errorf("fabric: empty publish address")
	}
	rec, _, err := EncodeSubmissionRecord(topics, beef)
	if err != nil {
		return err
	}
	if pooled := p.take(target); pooled != nil {
		if dl, ok := ctx.Deadline(); ok {
			_ = pooled.SetWriteDeadline(dl)
		} else {
			_ = pooled.SetWriteDeadline(time.Now().Add(10 * time.Second))
		}
		if _, wErr := pooled.Write(rec); wErr == nil {
			p.put(target, pooled)
			return nil
		}
		_ = pooled.Close()
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return fmt.Errorf("fabric: dial publish %s: %w", target, err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetNoDelay(true)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(dl)
	} else {
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	}
	if _, err := conn.Write(rec); err != nil {
		_ = conn.Close()
		return fmt.Errorf("fabric: write BRC-149 submission record: %w", err)
	}
	p.put(target, conn)
	return nil
}

// Close closes and evicts all pooled idle TCP connections.
func (p *PublishPool) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	all := p.conns
	p.conns = make(map[string][]net.Conn)
	p.mu.Unlock()
	for _, list := range all {
		for _, c := range list {
			_ = c.Close()
		}
	}
	return nil
}

type brc77KeySetAuthorizer struct {
	keys interestsig.KeySet
}

func (a brc77KeySetAuthorizer) Verify(_ string, _ netip.AddrPort, signed, sig []byte) ([]byte, bool) {
	if len(sig) == 0 {
		return nil, false
	}
	var (
		key []byte
		err error
	)
	if len(a.keys) == 0 {
		key, err = interestsig.Verify(signed, sig)
	} else {
		key, err = a.keys.Verify(signed, sig)
	}
	if err != nil {
		return nil, false
	}
	return key, true
}

func (a brc77KeySetAuthorizer) Admit(_ string, _ []byte, _ interest.TopicID, _ []byte) interest.Status {
	return interest.StatusUnsupported
}

func (a brc77KeySetAuthorizer) Object(_ string, _ []byte, _ byte, _ []byte) interest.Status {
	return interest.StatusUnsupported
}

func (a brc77KeySetAuthorizer) Terms(_ string) []byte {
	return nil
}

// NewBRC77InterestAuthorizer returns a BRC-223 Wire v1 `interest.Authorizer` backed by
// `bcommon/interestsig` (checking BRC-77 "anyone" signatures against `allowedPubsCSV`, or accepting
// any valid BRC-77 signature when `allowedPubsCSV` is empty).
func NewBRC77InterestAuthorizer(allowedPubsCSV string) (interest.Authorizer, error) {
	ks, err := interestsig.ParseKeys(allowedPubsCSV)
	if err != nil {
		return nil, err
	}
	return brc77KeySetAuthorizer{keys: ks}, nil
}
