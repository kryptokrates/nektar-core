//go:build linux || darwin

package ipc

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnixPeerCredAllowsSelfAndRejectsWrongUID(t *testing.T) {
	ctx := context.Background()
	selfUID := os.Getuid()
	ep := filepath.Join(t.TempDir(), "peer.sock")

	// 1. AllowedUIDs containing selfUID verifies PeerIdentity via kernel SO_PEERCRED / LOCAL_PEERCRED.
	allowPol := PeerPolicy{AllowedUIDs: []int{selfUID}}
	ln, err := Listen(ep, allowPol)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := NewHTTPServer(allowPol, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, ok := PeerFromContext(r.Context())
		if !ok || !peer.Verified || peer.UID != selfUID {
			t.Errorf("unexpected peer identity: ok=%v peer=%+v wantUID=%d", ok, peer, selfUID)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	go func() { _ = srv.Serve(ln) }()

	cli := DialHTTPClient(ep, 2*time.Second)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://nektar-ipc/ok", nil)
	resp, err := cli.Do(req)
	if err != nil {
		_ = srv.Close()
		_ = ln.Close()
		t.Fatalf("expected own UID to succeed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	_ = srv.Close()
	_ = ln.Close()

	// 2. Listener allowing only a different UID MUST drop our connection fail-closed before HTTP handler runs.
	denyEP := filepath.Join(t.TempDir(), "deny.sock")
	denyPol := PeerPolicy{AllowedUIDs: []int{selfUID + 1}}
	dln, err := Listen(denyEP, denyPol)
	if err != nil {
		t.Fatalf("Listen deny: %v", err)
	}
	hit := false
	dsrv := NewHTTPServer(denyPol, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	go func() { _ = dsrv.Serve(dln) }()
	defer func() { _ = dsrv.Close(); _ = dln.Close() }()

	dcli := DialHTTPClient(denyEP, 2*time.Second)
	dreq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://nektar-ipc/deny", nil)
	if dresp, dErr := dcli.Do(dreq); dErr == nil {
		_ = dresp.Body.Close()
		t.Fatalf("SECURITY FAILURE: disallowed UID received HTTP %d", dresp.StatusCode)
	}
	if hit {
		t.Fatal("SECURITY FAILURE: HTTP handler executed for disallowed UID")
	}
}
