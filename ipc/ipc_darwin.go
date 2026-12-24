//go:build darwin

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func defaultEndpointOS(network, role string) string {
	return filepath.Join("/var/run/nektar", network, role+".sock")
}

type unixPeerListener struct {
	*net.UnixListener
	policy PeerPolicy
}

// Listen creates a mode-0660 Unix domain socket listener enforcing LOCAL_PEERCRED on every accepted connection.
func Listen(endpoint string, policy PeerPolicy) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(endpoint), 0o750); err != nil {
		return nil, fmt.Errorf("ipc: mkdir socket dir: %w", err)
	}
	_ = os.Remove(endpoint)
	ul, err := net.ListenUnix("unix", &net.UnixAddr{Name: endpoint, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(endpoint, 0o660); err != nil { // #nosec G302 -- group-scoped socket protected by OS group + LOCAL_PEERCRED
		_ = ul.Close()
		return nil, err
	}
	return &unixPeerListener{UnixListener: ul, policy: policy}, nil
}

func (l *unixPeerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		peer, pErr := peerCredDarwin(c)
		if pErr != nil || !l.policy.Allows(peer) {
			_ = c.Close()
			continue
		}
		return &peerConn{Conn: c, peer: peer}, nil
	}
}

func peerCredDarwin(c *net.UnixConn) (PeerIdentity, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return PeerIdentity{}, err
	}
	var cred *unix.Xucred
	var sErr error
	if err := rc.Control(func(fd uintptr) {
		cred, sErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return PeerIdentity{}, err
	}
	if sErr != nil {
		return PeerIdentity{}, sErr
	}
	gid := -1
	if cred.Ngroups > 0 {
		gid = int(cred.Groups[0])
	}
	return PeerIdentity{
		Verified: true,
		UID:      int(cred.Uid),
		GID:      gid,
	}, nil
}

// Dial connects to a local Unix domain socket endpoint.
func Dial(ctx context.Context, endpoint string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", endpoint)
}

// CurrentUserSID returns empty on POSIX platforms (UID policies are used instead).
func CurrentUserSID() (string, error) { return "", nil }
