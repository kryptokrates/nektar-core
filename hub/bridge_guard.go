package hub

import (
	"crypto/sha256"
	"net/http"
	"time"

	obguard "github.com/lightwebinc/overlay-bridge/guard"
	"github.com/lightwebinc/shard-common/objfmt"
	"github.com/lightwebinc/teranode-bridge/registry"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	// DefaultBridgeGuardTTL matches overlay-bridge/guard's 30-minute generational TTL.
	DefaultBridgeGuardTTL = 30 * time.Minute
	// DefaultBridgeGuardCap bounds the generational seen-set capacity without a sweeper goroutine.
	DefaultBridgeGuardCap = 524288
)

// bridgeGuard wraps Lightweb's stock `overlay-bridge/guard.Guard` (64-shard generational
// seen-set keyed on ContentID = SHA-256d(rawBEEF) and TopicID = SHA-256(topic)).
type bridgeGuard struct {
	g *obguard.Guard
}

func newBridgeGuard() *bridgeGuard {
	return &bridgeGuard{
		g: obguard.New(DefaultBridgeGuardTTL, DefaultBridgeGuardCap),
	}
}

func beefContentID(raw []byte) [32]byte {
	h1 := sha256.Sum256(raw)
	return sha256.Sum256(h1[:])
}

// TopicIDOf returns the canonical 32-byte BRC-148/223 TopicID = SHA-256(topic).
func TopicIDOf(topic string) [32]byte {
	return objfmt.TopicID(topic)
}

// Seen reports whether (rawBEEF, topic) has already been marked in either direction.
func (b *bridgeGuard) Seen(rawBEEF []byte, topic string) bool {
	if b == nil || b.g == nil {
		return false
	}
	_, known := b.g.Lookup(beefContentID(rawBEEF), objfmt.TopicID(topic))
	return known
}

// MarkIfUnseen marks (rawBEEF, topic) in direction dir and returns true iff it was previously unseen.
func (b *bridgeGuard) MarkIfUnseen(rawBEEF []byte, topic string, dir registry.Direction) bool {
	if b == nil || b.g == nil {
		return true
	}
	_, known := b.g.Mark(beefContentID(rawBEEF), objfmt.TopicID(topic), dir)
	return !known
}

// isLoopbackRemote reports whether an HTTP request originated directly from a local loopback socket
// WITHOUT passing through a reverse proxy (Caddy/Nginx/Cloudflare) or browser cross-site context.
func isLoopbackRemote(r *http.Request) bool {
	return sysutil.IsStrictDirectLoopback(r)
}
