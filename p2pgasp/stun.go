package p2pgasp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/pion/stun/v4"
)

// STUNServer is a lightweight, zero-CGO stateless RFC 5389 STUN Binding reflector
// run on Hub nodes (typically UDP :3478) so paired Nektar devices learn their public
// NAT-mapped IP:port for direct ICE hole punching at virtually zero CPU/bandwidth cost.
type STUNServer struct {
	conn     net.PacketConn
	addr     string
	requests atomic.Uint64
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// StartSTUNServer binds a UDP socket on listenAddr (e.g. ":3478" or "127.0.0.1:0")
// and serves stateless RFC 5389 STUN Binding requests until Close is called.
func StartSTUNServer(listenAddr string) (*STUNServer, error) {
	if listenAddr == "" {
		return nil, errors.New("p2pgasp: stun listen address is empty")
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("p2pgasp: listen stun %s: %w", listenAddr, err)
	}
	s := &STUNServer{
		conn: pc,
		addr: pc.LocalAddr().String(),
	}
	s.wg.Go(s.serveLoop)
	return s, nil
}

// Addr returns the bound UDP listen address (useful when binding ":0" in tests).
func (s *STUNServer) Addr() string {
	if s == nil {
		return ""
	}
	return s.addr
}

// Requests returns the cumulative number of valid STUN Binding responses served.
func (s *STUNServer) Requests() uint64 {
	if s == nil {
		return 0
	}
	return s.requests.Load()
}

// Close shuts down the STUN UDP socket and waits for the reflector loop to exit.
func (s *STUNServer) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.stopOnce.Do(func() {
		if s.conn != nil {
			err = s.conn.Close()
		}
	})
	s.wg.Wait()
	return err
}

func (s *STUNServer) serveLoop() {
	buf := make([]byte, 1500)
	req := new(stun.Message)
	resp := new(stun.Message)
	for {
		n, raddr, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		udpAddr, ok := raddr.(*net.UDPAddr)
		if !ok || n < 20 || !stun.IsMessage(buf[:n]) {
			continue
		}
		req.Reset()
		req.Raw = append(req.Raw[:0], buf[:n]...)
		if dErr := req.Decode(); dErr != nil {
			continue
		}
		if req.Type != stun.BindingRequest {
			continue
		}
		resp.Reset()
		if bErr := resp.Build(
			req,
			stun.BindingSuccess,
			&stun.XORMappedAddress{IP: udpAddr.IP, Port: udpAddr.Port},
			stun.Fingerprint,
		); bErr != nil {
			continue
		}
		if _, wErr := s.conn.WriteTo(resp.Raw, udpAddr); wErr == nil {
			s.requests.Add(1)
		}
	}
}
