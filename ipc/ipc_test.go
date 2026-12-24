package ipc

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func testEndpoint(t *testing.T, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`\\.\pipe\nektar-ipc-test-%s-%d`, name, time.Now().UnixNano())
	}
	// Use /tmp directly so macOS sun_path never exceeds its 104-byte limit.
	dir, err := os.MkdirTemp("/tmp", "nkt-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name+".sock")
}

func TestPeerPolicyFailClosed(t *testing.T) {
	p := PeerPolicy{AllowedUIDs: []int{1000}}
	if p.Allows(PeerIdentity{Verified: false, UID: 1000}) {
		t.Fatal("unverified peer must be denied")
	}
	if p.Allows(PeerIdentity{Verified: true, UID: 1001}) {
		t.Fatal("mismatched UID must be denied")
	}
	if !p.Allows(PeerIdentity{Verified: true, UID: 1000}) {
		t.Fatal("matching verified UID must be allowed")
	}
	sp := PeerPolicy{AllowedSIDs: []string{"S-1-5-21-100"}}
	if sp.Allows(PeerIdentity{Verified: true, SID: "S-1-5-21-999"}) {
		t.Fatal("mismatched SID must be denied")
	}
	if !sp.Allows(PeerIdentity{Verified: true, SID: "s-1-5-21-100"}) {
		t.Fatal("matching verified SID must be allowed")
	}
}

func TestPeerAuthenticatedHTTPRoundTrip(t *testing.T) {
	ep := testEndpoint(t, "ok")
	var pol PeerPolicy
	if runtime.GOOS == "windows" {
		sid, err := CurrentUserSID()
		if err != nil || sid == "" {
			t.Fatalf("CurrentUserSID: %v", err)
		}
		pol.AllowedSIDs = []string{sid}
	} else {
		pol.AllowedUIDs = []int{os.Getuid()}
	}
	ln, err := Listen(ep, pol)
	if err != nil {
		t.Fatalf("Listen(%s): %v", ep, err)
	}
	srv := NewHTTPServer(pol, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := PeerFromContext(r.Context())
		if !ok {
			t.Error("expected verified peer in handler context")
		}
		_, _ = fmt.Fprintf(w, "ok:verified=%v", id.Verified)
	}))
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()

	cli := DialHTTPClient(ep, 3*time.Second)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://nektar-ipc/ping", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("IPC HTTP request failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "ok:verified=true" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}
}
