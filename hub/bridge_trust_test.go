package hub

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestBridgeTrustVerifier(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "marker.key")
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := loadBridgeTrustFromEnv(func(k string) string {
		switch k {
		case "OVERLAY_TRUST_BRIDGE_VERIFY":
			return "true"
		case "OVERLAY_BRIDGE_MARKER_KEY_FILE":
			return keyPath
		default:
			return ""
		}
	})
	if err != nil || v == nil {
		t.Fatalf("loadBridgeTrustFromEnv failed: v=%v err=%v", v, err)
	}

	body := []byte("sample-atomic-beef-payload")
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(bridgeMarkerLabel))
	_, _ = mac.Write(body)
	goodHdr := bridgeMarkerPrefix + hex.EncodeToString(mac.Sum(nil))

	// Valid loopback + valid HMAC -> accepted
	req := httptest.NewRequest(http.MethodPost, "/submit", nil)
	req.RemoteAddr = "127.0.0.1:45678"
	req.Header.Set(bridgeMarkerHeader, goodHdr)
	if !v.Verify(req, body) {
		t.Fatal("expected valid loopback HMAC marker to be accepted")
	}

	// Non-loopback -> ignored (false)
	reqRemote := httptest.NewRequest(http.MethodPost, "/submit", nil)
	reqRemote.RemoteAddr = "192.0.2.10:45678"
	reqRemote.Header.Set(bridgeMarkerHeader, goodHdr)
	if v.Verify(reqRemote, body) {
		t.Fatal("expected non-loopback marker to be rejected")
	}

	// Tampered body -> ignored (false)
	if v.Verify(req, []byte("different-body")) {
		t.Fatal("expected marker over different body to be rejected")
	}
}
