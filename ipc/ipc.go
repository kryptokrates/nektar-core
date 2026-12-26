// Package ipc provides peer-authenticated local IPC transports (Windows Named Pipes with SDDL +
// GetNamedPipeClientProcessId, Linux SO_PEERCRED Unix domain sockets, macOS LOCAL_PEERCRED Unix
// domain sockets) eliminating readable bearer-token files on disk in Hardened mode (arXiv:2506.13246 §7).
package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strconv"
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

// Flags holds peer-authenticated IPC listener flags (`--ipc`, `--allow-sid`, `--allow-uid`).
type Flags struct {
	Endpoint string
	AllowSID string
	AllowUID string
}

// BindFlags registers `-ipc`, `-allow-sid`, and `-allow-uid` on fs.
func BindFlags(fs *flag.FlagSet, f *Flags, defaultEndpoint string) {
	fs.StringVar(&f.Endpoint, "ipc", strings.TrimSpace(defaultEndpoint), "Peer-authenticated IPC endpoint (Named Pipe or Unix socket)")
	fs.StringVar(&f.AllowSID, "allow-sid", "", "Comma-separated authorized client Windows SIDs for -ipc")
	fs.StringVar(&f.AllowUID, "allow-uid", "", "Comma-separated authorized client POSIX UIDs for -ipc")
}

// BuildPeerPolicy parses comma-separated Windows SIDs / POSIX UIDs (defaulting to current Windows user SID).
func BuildPeerPolicy(allowSID, allowUID string) (PeerPolicy, error) {
	var pol PeerPolicy
	if raw := strings.TrimSpace(allowUID); raw != "" {
		for s := range strings.SplitSeq(raw, ",") {
			if t := strings.TrimSpace(s); t != "" {
				uid, err := strconv.Atoi(t)
				if err != nil {
					return pol, fmt.Errorf("invalid allow-uid %q: %w", t, err)
				}
				pol.AllowedUIDs = append(pol.AllowedUIDs, uid)
			}
		}
	}
	if runtime.GOOS == "windows" {
		if raw := strings.TrimSpace(allowSID); raw != "" {
			for s := range strings.SplitSeq(raw, ",") {
				if t := strings.TrimSpace(s); t != "" {
					pol.AllowedSIDs = append(pol.AllowedSIDs, t)
				}
			}
		} else if sid, err := CurrentUserSID(); err == nil && sid != "" {
			pol.AllowedSIDs = []string{sid}
		}
	}
	return pol, nil
}

// ListenAndServe opens a peer-authenticated OS IPC listener and returns it with a configured *http.Server.
func ListenAndServe(endpoint, allowSID, allowUID string, handler http.Handler) (net.Listener, *http.Server, error) {
	pol, err := BuildPeerPolicy(allowSID, allowUID)
	if err != nil {
		return nil, nil, err
	}
	ln, err := Listen(endpoint, pol)
	if err != nil {
		return nil, nil, fmt.Errorf("listen ipc %s: %w", endpoint, err)
	}
	return ln, NewHTTPServer(pol, handler), nil
}

// ServeHTTPWithDrain starts a peer-authenticated *http.Server with drainCtx base context.
func ServeHTTPWithDrain(ctx context.Context, ln net.Listener, f Flags, handler http.Handler, onClose func()) (chan error, chan struct{}, context.CancelFunc) {
	drainCtx, cancelDrain := context.WithCancel(context.WithoutCancel(ctx))
	pol, _ := BuildPeerPolicy(f.AllowSID, f.AllowUID)
	httpSrv := NewHTTPServer(pol, handler)
	httpSrv.BaseContext = func(net.Listener) context.Context { return drainCtx }
	serveErrCh := make(chan error, 1)
	go func() { serveErrCh <- httpSrv.Serve(ln) }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		cancelDrain()
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		_ = ln.Close()
		if onClose != nil {
			onClose()
		}
	}()
	return serveErrCh, done, cancelDrain
}
