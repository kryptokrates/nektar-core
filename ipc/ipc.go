// Package ipc provides peer-authenticated local IPC transports (Windows Named Pipes with SDDL +
// GetNamedPipeClientProcessId, Linux SO_PEERCRED Unix domain sockets, macOS LOCAL_PEERCRED Unix
// domain sockets) eliminating readable bearer-token files on disk in Hardened mode (arXiv:2506.13246 §7).
package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// Role identifies a Nektar daemon endpoint for peer-authenticated IPC.
type Role string

const (
	RoleRules  Role = "rules"
	RoleMemory Role = "memory"
	RoleSigner Role = "signer"
)

// PeerIdentity carries the kernel-verified identity of a local IPC caller.
type PeerIdentity struct {
	Verified bool   `json:"verified"`
	PID      int    `json:"pid,omitempty"`
	UID      int    `json:"uid,omitempty"`
	GID      int    `json:"gid,omitempty"`
	SID      string `json:"sid,omitempty"`
}

// PeerPolicy restricts accepted callers on a peer-authenticated listener.
type PeerPolicy struct {
	AllowedUIDs []int
	AllowedSIDs []string
}

// Allows reports whether id satisfies policy (fails closed when !id.Verified).
func (p PeerPolicy) Allows(id PeerIdentity) bool {
	if !id.Verified {
		return false
	}
	if len(p.AllowedUIDs) == 0 && len(p.AllowedSIDs) == 0 {
		return true
	}
	for _, u := range p.AllowedUIDs {
		if id.SID == "" && id.UID == u {
			return true
		}
	}
	for _, s := range p.AllowedSIDs {
		if id.SID != "" && strings.EqualFold(strings.TrimSpace(id.SID), strings.TrimSpace(s)) {
			return true
		}
	}
	return false
}

type peerCtxKey struct{}

// PeerFromContext returns the kernel-verified PeerIdentity attached by ServeHTTPWithPeerAuth.
func PeerFromContext(ctx context.Context) (PeerIdentity, bool) {
	id, ok := ctx.Value(peerCtxKey{}).(PeerIdentity)
	return id, ok && id.Verified
}

// ConnPeer wraps a net.Conn with kernel-verified peer metadata captured at Accept time.
type ConnPeer interface {
	net.Conn
	PeerIdentity() PeerIdentity
}

type peerConn struct {
	net.Conn
	peer PeerIdentity
}

func (c *peerConn) PeerIdentity() PeerIdentity { return c.peer }

// ErrPeerDenied indicates the kernel rejected or failed to verify a connecting peer.
var ErrPeerDenied = errors.New("ipc: peer identity denied")

// DefaultEndpoint returns the canonical OS-native IPC endpoint for (network, role).
func DefaultEndpoint(network string, role Role) string {
	n := strings.ToLower(strings.TrimSpace(network))
	if n == "" {
		n = "main"
	}
	return defaultEndpointOS(n, string(role))
}

// DialHTTPClient returns an *http.Client talking strictly over the OS-native IPC endpoint.
func DialHTTPClient(endpoint string, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return Dial(ctx, endpoint)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// NewHTTPServer constructs an *http.Server that extracts kernel-verified PeerIdentity from every
// accepted ConnPeer and enforces policy before any handler executes (fail-closed HTTP 403).
func NewHTTPServer(policy PeerPolicy, next http.Handler) *http.Server {
	return &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if pc, ok := c.(ConnPeer); ok {
				return context.WithValue(ctx, peerCtxKey{}, pc.PeerIdentity())
			}
			return ctx
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, ok := PeerFromContext(r.Context())
			if !ok || !policy.Allows(id) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":    false,
					"error": fmt.Sprintf("%s: caller not authorized by peer-credential policy", ErrPeerDenied),
				})
				return
			}
			next.ServeHTTP(w, r)
		}),
	}
}
