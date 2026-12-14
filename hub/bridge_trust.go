package hub

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
)

const (
	bridgeMarkerHeader = "X-Overlay-Bridge-Verified"
	bridgeMarkerPrefix = "v1="
	bridgeMarkerLabel  = "overlay-bridge-verified/v1\x00"
)

// bridgeTrustVerifier implements LightBSV overlay-engine's internal/bridgetrust contract
// (docs/bridge-trust.md): accepts a loopback X-Overlay-Bridge-Verified HMAC-SHA256 marker
// so POST /submit can skip re-running scripts already verified by overlay-bridge (-verify enforce).
type bridgeTrustVerifier struct {
	key []byte
}

func loadBridgeTrustFromEnv(getenv func(string) string) (*bridgeTrustVerifier, error) {
	if getenv == nil {
		return nil, nil
	}
	rawTrust := strings.TrimSpace(getenv("OVERLAY_TRUST_BRIDGE_VERIFY"))
	if !strings.EqualFold(rawTrust, "true") && rawTrust != "1" {
		return nil, nil
	}
	keyPath := strings.TrimSpace(getenv("OVERLAY_BRIDGE_MARKER_KEY_FILE"))
	if keyPath == "" {
		return nil, fmt.Errorf("hub: OVERLAY_TRUST_BRIDGE_VERIFY=true requires OVERLAY_BRIDGE_MARKER_KEY_FILE")
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("hub: stat OVERLAY_BRIDGE_MARKER_KEY_FILE: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("hub: OVERLAY_BRIDGE_MARKER_KEY_FILE %q must be mode 0600 (got %04o)", keyPath, info.Mode().Perm())
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("hub: read OVERLAY_BRIDGE_MARKER_KEY_FILE: %w", err)
	}
	if len(key) < 32 {
		return nil, fmt.Errorf("hub: OVERLAY_BRIDGE_MARKER_KEY_FILE must be at least 32 bytes (got %d)", len(key))
	}
	return &bridgeTrustVerifier{key: key}, nil
}

// Verify returns true iff the request arrived on loopback and carries exactly one valid
// X-Overlay-Bridge-Verified: v1=<hex> HMAC-SHA256 over (bridgeMarkerLabel || body).
// Any mismatch returns false (caller falls back to full SPV verification, never refuses).
func (v *bridgeTrustVerifier) Verify(r *http.Request, body []byte) bool {
	if v == nil || len(v.key) < 32 || r == nil {
		return false
	}
	if !isLoopbackRemoteAddr(r.RemoteAddr) {
		return false
	}
	vals := r.Header.Values(bridgeMarkerHeader)
	if len(vals) != 1 {
		return false
	}
	hdr := strings.TrimSpace(vals[0])
	if !strings.HasPrefix(hdr, bridgeMarkerPrefix) {
		return false
	}
	gotMAC, err := hex.DecodeString(strings.TrimPrefix(hdr, bridgeMarkerPrefix))
	if err != nil || len(gotMAC) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, v.key)
	_, _ = mac.Write([]byte(bridgeMarkerLabel))
	_, _ = mac.Write(body)
	return hmac.Equal(gotMAC, mac.Sum(nil))
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
