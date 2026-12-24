//go:build !windows && !linux && !darwin

package ipc

import (
	"context"
	"errors"
	"net"
)

func defaultEndpointOS(network, role string) string { return "" }

func Listen(string, PeerPolicy) (net.Listener, error) {
	return nil, errors.New("ipc: peer-authenticated local IPC unsupported on this platform")
}

func Dial(context.Context, string) (net.Conn, error) {
	return nil, errors.New("ipc: peer-authenticated local IPC unsupported on this platform")
}

func CurrentUserSID() (string, error) { return "", nil }
