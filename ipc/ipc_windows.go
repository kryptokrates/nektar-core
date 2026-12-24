//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func defaultEndpointOS(network, role string) string {
	return `\\.\pipe\nektar-` + network + `-` + role
}

const (
	pipeRejectRemoteClients = 0x00000008
	pipeBufSize             = 64 * 1024
)

var (
	modKernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procGetNamedPipeClientPID = modKernel32.NewProc("GetNamedPipeClientProcessId")
	procWaitNamedPipeW        = modKernel32.NewProc("WaitNamedPipeW")
)

func buildPipeSDDL(allowedSIDs []string) string {
	// Protected DACL granting full control only to SYSTEM (SY) and explicitly allowlisted SIDs (or current user SID).
	var b strings.Builder
	b.WriteString("D:P(A;;GA;;;SY)")
	if len(allowedSIDs) == 0 {
		if sid, err := currentUserSIDString(); err == nil && sid != "" {
			b.WriteString("(A;;GA;;;")
			b.WriteString(sid)
			b.WriteByte(')')
		}
		return b.String()
	}
	for _, s := range allowedSIDs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		b.WriteString("(A;;GA;;;")
		b.WriteString(s)
		b.WriteByte(')')
	}
	return b.String()
}

func currentUserSIDString() (string, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}

func processSID(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}

func clientPeerFromPipe(h windows.Handle) PeerIdentity {
	var pid uint32
	r1, _, _ := procGetNamedPipeClientPID.Call(uintptr(h), uintptr(unsafe.Pointer(&pid))) // #nosec G103 -- Win32 GetNamedPipeClientProcessId out-param
	if r1 == 0 || pid == 0 {
		return PeerIdentity{}
	}
	sid, err := processSID(pid)
	if err != nil || sid == "" {
		return PeerIdentity{}
	}
	return PeerIdentity{
		Verified: true,
		PID:      int(pid), // #nosec G115 -- Windows PID fits int on 64-bit
		SID:      sid,
	}
}

type pipeListener struct {
	name   string
	sddl   string
	sa     *windows.SecurityAttributes
	policy PeerPolicy
	closed atomic.Bool
	mu     sync.Mutex
	firstH windows.Handle
	curH   windows.Handle
}

// Listen creates a protected, local-only Windows Named Pipe listener enforcing SDDL + client SID verification.
// The initial pipe instance is created synchronously so Dial succeeds immediately once Listen returns.
func Listen(endpoint string, policy PeerPolicy) (net.Listener, error) {
	if !strings.HasPrefix(strings.ToLower(endpoint), `\\.\pipe\`) {
		return nil, fmt.Errorf("ipc: invalid Windows named pipe endpoint %q", endpoint)
	}
	sddl := buildPipeSDDL(policy.AllowedSIDs)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("ipc: parse pipe SDDL %q: %w", sddl, err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})), // #nosec G103 -- Win32 struct size
		SecurityDescriptor: sd,
	}
	l := &pipeListener{
		name:   endpoint,
		sddl:   sddl,
		sa:     sa,
		policy: policy,
	}
	h, err := l.createInstance(true)
	if err != nil {
		return nil, fmt.Errorf("ipc: create initial named pipe %q: %w", endpoint, err)
	}
	l.firstH = h
	return l, nil
}

func (l *pipeListener) createInstance(first bool) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(l.name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	openMode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		openMode |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	pipeMode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | pipeRejectRemoteClients)
	h, err := windows.CreateNamedPipe(namePtr, openMode, pipeMode, windows.PIPE_UNLIMITED_INSTANCES, pipeBufSize, pipeBufSize, 0, l.sa)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return h, nil
}

func (l *pipeListener) Accept() (net.Conn, error) {
	for {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		l.mu.Lock()
		h := l.firstH
		l.firstH = 0
		l.mu.Unlock()
		if h == 0 || h == windows.InvalidHandle {
			var err error
			h, err = l.createInstance(false)
			if err != nil {
				return nil, err
			}
		}
		l.mu.Lock()
		if l.closed.Load() {
			l.mu.Unlock()
			_ = windows.CloseHandle(h)
			return nil, net.ErrClosed
		}
		l.curH = h
		l.mu.Unlock()

		ev, evErr := windows.CreateEvent(nil, 1, 0, nil)
		if evErr != nil {
			_ = windows.CloseHandle(h)
			return nil, evErr
		}
		var ov windows.Overlapped
		ov.HEvent = ev
		cErr := windows.ConnectNamedPipe(h, &ov)
		if errors.Is(cErr, windows.ERROR_IO_PENDING) {
			var dummy uint32
			cErr = windows.GetOverlappedResult(h, &ov, &dummy, true)
		}
		_ = windows.CloseHandle(ev)
		if cErr != nil && !errors.Is(cErr, windows.ERROR_PIPE_CONNECTED) {
			_ = windows.CloseHandle(h)
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			continue
		}
		peer := clientPeerFromPipe(h)
		if !l.policy.Allows(peer) {
			_ = windows.DisconnectNamedPipe(h)
			_ = windows.CloseHandle(h)
			continue
		}
		return &peerConn{Conn: &pipeConn{h: h, addr: pipeAddr(l.name), isServer: true}, peer: peer}, nil
	}
}

func (l *pipeListener) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	l.mu.Lock()
	fh := l.firstH
	l.firstH = 0
	h := l.curH
	l.mu.Unlock()
	if fh != 0 && fh != windows.InvalidHandle {
		_ = windows.CloseHandle(fh)
	}
	if h != 0 && h != windows.InvalidHandle {
		_ = windows.CancelIoEx(h, nil)
	}
	namePtr, err := windows.UTF16PtrFromString(l.name)
	if err == nil {
		if ch, oErr := windows.CreateFile(namePtr, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0); oErr == nil {
			_ = windows.CloseHandle(ch)
		}
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr(l.name) }

// Dial connects to a local Windows Named Pipe endpoint.
func Dial(ctx context.Context, endpoint string) (net.Conn, error) {
	namePtr, err := windows.UTF16PtrFromString(endpoint)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	}
	for {
		h, err := windows.CreateFile(namePtr, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
		if err == nil {
			return &pipeConn{h: h, addr: pipeAddr(endpoint)}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			return nil, err
		}
		waitMs := uint32(max(time.Until(deadline).Milliseconds(), int64(10)))                                  // #nosec G115 -- clamped positive wait
		_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(min(waitMs, uint32(250)))) // #nosec G103 -- Win32 WaitNamedPipeW
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
	}
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeConn struct {
	h        windows.Handle
	addr     pipeAddr
	isServer bool
	closed   atomic.Bool
}

func (c *pipeConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()
	var ov windows.Overlapped
	ov.HEvent = ev
	var n uint32
	err = windows.ReadFile(c.h, p, &n, &ov)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		err = windows.GetOverlappedResult(c.h, &ov, &n, true)
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) || errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		return int(n), io.EOF
	}
	return int(n), err
}

func (c *pipeConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, os.ErrClosed
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()
	var ov windows.Overlapped
	ov.HEvent = ev
	var n uint32
	err = windows.WriteFile(c.h, p, &n, &ov)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		err = windows.GetOverlappedResult(c.h, &ov, &n, true)
	}
	return int(n), err
}

func (c *pipeConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = windows.CancelIoEx(c.h, nil)
	if c.isServer {
		_ = windows.DisconnectNamedPipe(c.h)
	}
	return windows.CloseHandle(c.h)
}

func (c *pipeConn) LocalAddr() net.Addr              { return c.addr }
func (c *pipeConn) RemoteAddr() net.Addr             { return c.addr }
func (c *pipeConn) SetDeadline(time.Time) error      { return nil }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }

// CurrentUserSID returns the current Windows user's SID string (used to configure PeerPolicy).
func CurrentUserSID() (string, error) { return currentUserSIDString() }
