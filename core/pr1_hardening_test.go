package core_test

import (
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/kryptokrates/nektar-core/sysutil"
)

func TestSSRFBlocksNAT64AndTunnelPrefixes(t *testing.T) {
	blocked := []string{
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"64:ff9b::a9fe:a9fe",                      // NAT64 GCP/Hetzner metadata translation
		"64:ff9b::7f00:1",                         // NAT64 127.0.0.1 translation
		"64:ff9b:1::a00:1",                        // RFC 8215 local NAT64
		"2002:7f00:1::1",                          // 6to4 loopback
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2", // Teredo
		"198.18.0.1",
		"2001:db8::1",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if !sysutil.IsBlockedOutboundIP(ip) {
			t.Errorf("expected %s to be blocked by IsBlockedOutboundIP", raw)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		ip := netip.MustParseAddr(raw)
		if sysutil.IsBlockedOutboundIP(ip) {
			t.Errorf("expected public IP %s to be allowed", raw)
		}
	}
}

func TestStrictDirectLoopbackRejectsProxiedRequests(t *testing.T) {
	direct, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:18421/admin/stats", nil)
	direct.RemoteAddr = "127.0.0.1:54321"
	if !sysutil.IsStrictDirectLoopback(direct) {
		t.Fatal("expected direct loopback request without proxy headers to be accepted")
	}

	// Simulate Caddy reverse-proxy (`caddy reverse-proxy --from overlay.example.com --to 127.0.0.1:18421`)
	proxiedHost, _ := http.NewRequest(http.MethodPost, "http://overlay.example.com/admin/checkpoint", nil)
	proxiedHost.RemoteAddr = "127.0.0.1:54322"
	proxiedHost.Host = "overlay.example.com"
	if sysutil.IsStrictDirectLoopback(proxiedHost) {
		t.Fatal("expected reverse-proxied Host header to be rejected")
	}

	proxiedXFF, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:18421/admin/checkpoint", nil)
	proxiedXFF.RemoteAddr = "127.0.0.1:54323"
	proxiedXFF.Header.Set("X-Forwarded-For", "203.0.113.9")
	if sysutil.IsStrictDirectLoopback(proxiedXFF) {
		t.Fatal("expected X-Forwarded-For request to be rejected")
	}
}

func TestTrustedClientAddrDefeatsLeftmostXFFSpoofing(t *testing.T) {
	trusted := sysutil.ParseTrustedProxies("127.0.0.1,172.18.0.0/16")

	// Attacker sends fake leftmost X-Forwarded-For; reverse proxy appends real client IP 198.51.100.42
	r, _ := http.NewRequest(http.MethodPost, "https://overlay.nektar.run/submit", nil)
	r.RemoteAddr = "172.18.0.2:44112"
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 5.6.7.8, 198.51.100.42")

	got, ok := sysutil.ExtractTrustedClientAddr(r, trusted)
	if !ok || got.String() != "198.51.100.42" {
		t.Fatalf("expected rightmost untrusted hop 198.51.100.42, got %v (ok=%v)", got, ok)
	}

	// Untrusted direct caller tries to spoof X-Forwarded-For -> ignored completely
	rDirect, _ := http.NewRequest(http.MethodPost, "https://overlay.nektar.run/submit", nil)
	rDirect.RemoteAddr = "198.51.100.99:55111"
	rDirect.Header.Set("X-Forwarded-For", "1.2.3.4")
	gotDirect, ok := sysutil.ExtractTrustedClientAddr(rDirect, trusted)
	if !ok || gotDirect.String() != "198.51.100.99" {
		t.Fatalf("expected untrusted RemoteAddr 198.51.100.99, got %v", gotDirect)
	}

	// Two IPv6 /128 addresses in the same /64 map to the exact same rate key
	salt := sysutil.ProcessHMACSalt()
	r6a, _ := http.NewRequest(http.MethodPost, "https://overlay.nektar.run/submit", nil)
	r6a.RemoteAddr = "[2001:db8:abcd:1234::1]:4000"
	r6b, _ := http.NewRequest(http.MethodPost, "https://overlay.nektar.run/submit", nil)
	r6b.RemoteAddr = "[2001:db8:abcd:1234:ffff:eeee:dddd:cccc]:4001"
	if sysutil.ClientRateKey(r6a, nil, salt) != sysutil.ClientRateKey(r6b, nil, salt) {
		t.Fatal("expected IPv6 addresses in same /64 to map to identical rate-limit bucket")
	}
}

func TestSecretFileACLAndDiskCircuitBreaker(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "wallet.key")
	if err := os.WriteFile(secretPath, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := sysutil.HardenSecretFileACL(secretPath); err != nil {
		t.Fatalf("HardenSecretFileACL failed: %v", err)
	}
	if err := sysutil.VerifySecretFileACL(secretPath); err != nil {
		t.Fatalf("VerifySecretFileACL failed after hardening: %v", err)
	}

	st, err := sysutil.DiskUsage(filepath.Join(dir, "nonexistent", "child"))
	if err != nil {
		t.Fatalf("DiskUsage failed: %v", err)
	}
	if st.TotalBytes == 0 || st.FreeBytes == 0 {
		t.Fatalf("unexpected zero disk stats: %+v", st)
	}
	if err := sysutil.CheckDiskCircuitBreaker(dir, ^uint64(0), 0); !errors.Is(err, sysutil.ErrInsufficientDiskSpace) {
		t.Fatalf("expected ErrInsufficientDiskSpace on impossible floor, got %v", err)
	}
}
