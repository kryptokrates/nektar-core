package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
	"time"
)

var (
	ErrPoWRequired = errors.New("core: X-Nektar-PoW challenge solution required")
	ErrPoWInvalid  = errors.New("core: invalid or expired X-Nektar-PoW proof of work")
)

const powChallengeWindowSec int64 = 300 // 5-minute validity window

// IssuePoWChallenge issues a stateless HMAC-authenticated Hashcash challenge string:
// `<unixSec>:<bits>:<scope>:<hmacHex16>`.
func IssuePoWChallenge(secret [32]byte, scope string, difficultyBits int, now time.Time) string {
	if difficultyBits < 1 {
		difficultyBits = 1
	}
	if difficultyBits > 30 {
		difficultyBits = 30
	}
	ts := now.UTC().Unix()
	cleanScope := strings.ReplaceAll(strings.TrimSpace(scope), ":", "_")
	tag := computePoWHMAC(secret, ts, difficultyBits, cleanScope)
	return fmt.Sprintf("%d:%d:%s:%s", ts, difficultyBits, cleanScope, tag)
}

func computePoWHMAC(secret [32]byte, ts int64, difficultyBits int, scope string) string {
	mac := hmac.New(sha256.New, secret[:])
	_, _ = fmt.Fprintf(mac, "nektar-pow-v1:%d:%d:%s", ts, difficultyBits, scope)
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// SolvePoW finds a uint64 nonce satisfying leadingZeroBits(SHA256(challenge + ":" + nonceHex)) >= difficultyBits.
// Used by CLI / onboarding / automated test clients responding to HTTP 402/428 PoW challenges.
func SolvePoW(challenge string) (string, error) {
	parts := strings.Split(strings.TrimSpace(challenge), ":")
	if len(parts) != 4 {
		return "", ErrPoWInvalid
	}
	diffBits, err := strconv.Atoi(parts[1])
	if err != nil || diffBits < 1 || diffBits > 30 {
		return "", ErrPoWInvalid
	}
	prefix := []byte(strings.TrimSpace(challenge) + ":")
	var nonceBuf [16]byte
	for nonce := uint64(0); ; nonce++ {
		var raw [8]byte
		binary.BigEndian.PutUint64(raw[:], nonce)
		hex.Encode(nonceBuf[:], raw[:])
		h := sha256.New()
		_, _ = h.Write(prefix)
		_, _ = h.Write(nonceBuf[:])
		var digest [32]byte
		h.Sum(digest[:0])
		if hasLeadingZeroBits(digest[:], diffBits) {
			return string(prefix) + string(nonceBuf[:]), nil
		}
	}
}

// VerifyPoWSolution verifies `<ts>:<bits>:<scope>:<hmacHex>:<nonceHex>` statelessly against secret,
// expectedScope, and minDifficultyBits within the 5-minute replay window.
func VerifyPoWSolution(secret [32]byte, expectedScope string, minDifficultyBits int, headerVal string, now time.Time) error {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "" {
		return ErrPoWRequired
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) != 5 {
		return ErrPoWInvalid
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return ErrPoWInvalid
	}
	nowUnix := now.UTC().Unix()
	if nowUnix-ts > powChallengeWindowSec || ts-nowUnix > 60 {
		return ErrPoWInvalid
	}
	diffBits, err := strconv.Atoi(parts[1])
	if err != nil || diffBits < minDifficultyBits || diffBits > 32 {
		return ErrPoWInvalid
	}
	cleanScope := strings.ReplaceAll(strings.TrimSpace(expectedScope), ":", "_")
	if parts[2] != cleanScope {
		return ErrPoWInvalid
	}
	wantMAC := computePoWHMAC(secret, ts, diffBits, cleanScope)
	if !hmac.Equal([]byte(strings.ToLower(parts[3])), []byte(wantMAC)) {
		return ErrPoWInvalid
	}
	if len(parts[4]) == 0 || len(parts[4]) > 64 {
		return ErrPoWInvalid
	}
	chalPrefix := strings.Join(parts[:4], ":") + ":" + parts[4]
	sum := sha256.Sum256([]byte(chalPrefix))
	if !hasLeadingZeroBits(sum[:], diffBits) {
		return ErrPoWInvalid
	}
	return nil
}

func hasLeadingZeroBits(digest []byte, need int) bool {
	if need <= 0 {
		return true
	}
	fullBytes := need / 8
	remBits := need % 8
	if fullBytes > len(digest) {
		return false
	}
	for i := 0; i < fullBytes; i++ {
		if digest[i] != 0 {
			return false
		}
	}
	if remBits == 0 {
		return true
	}
	return bits.LeadingZeros8(digest[fullBytes]) >= remBits
}
