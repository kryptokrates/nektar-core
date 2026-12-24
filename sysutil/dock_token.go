package sysutil

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	// ClientDockTokenPrefix marks an HMAC-bound per-client dock bearer token (`nktd1.<clientId>.<hmacHex>`).
	ClientDockTokenPrefix = "nktd1."
	dockClientHMACDomain  = "nektar-dock-client-v1|"
)

// NormalizeDockClientID canonicalizes an AI client identifier to lowercase [a-z0-9_-]{1,32}.
// Returns "" if raw does not contain a valid client ID.
func NormalizeDockClientID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "auto" || len(s) > 32 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return ""
		}
	}
	return s
}

// DeriveClientDockToken deterministically derives an unforgeable per-client HMAC-SHA256 bearer token
// (`nktd1.<clientId>.<hmacHex>`) from masterDockToken. If masterDockToken is empty, already an
// HMAC-bound `nktd1.*` token, or clientID normalizes to "", masterDockToken is returned unchanged.
func DeriveClientDockToken(masterDockToken, clientID string) string {
	master := strings.TrimSpace(masterDockToken)
	if master == "" || strings.HasPrefix(master, ClientDockTokenPrefix) {
		return master
	}
	cid := NormalizeDockClientID(clientID)
	if cid == "" {
		return master
	}
	mac := computeDockClientHMAC(master, cid)
	return ClientDockTokenPrefix + cid + "." + hex.EncodeToString(mac[:])
}

// VerifyClientDockToken verifies an HMAC-bound `nktd1.<clientId>.<hmacHex>` token against masterDockToken
// in constant time and returns the authenticated canonical clientID.
func VerifyClientDockToken(masterDockToken, presented string) (string, bool) {
	master := strings.TrimSpace(masterDockToken)
	tok := strings.TrimSpace(presented)
	if master == "" || !strings.HasPrefix(tok, ClientDockTokenPrefix) {
		return "", false
	}
	rest := strings.TrimPrefix(tok, ClientDockTokenPrefix)
	cid, macHex, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(macHex, ".") {
		return "", false
	}
	normCID := NormalizeDockClientID(cid)
	if normCID == "" || normCID != cid || len(macHex) != sha256.Size*2 {
		return "", false
	}
	gotMAC, err := hex.DecodeString(macHex)
	if err != nil || len(gotMAC) != sha256.Size {
		return "", false
	}
	wantMAC := computeDockClientHMAC(master, normCID)
	if !hmac.Equal(gotMAC, wantMAC[:]) {
		return "", false
	}
	return normCID, true
}

func computeDockClientHMAC(master, canonicalClientID string) [sha256.Size]byte {
	h := hmac.New(sha256.New, []byte(master))
	_, _ = h.Write([]byte(dockClientHMACDomain))
	_, _ = h.Write([]byte(canonicalClientID))
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}
