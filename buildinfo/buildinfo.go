package buildinfo

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// Linker-injectable build metadata (`-ldflags "-X github.com/kryptokrates/nektar/internal/buildinfo.Version=..."`).
// Must remain `var` (never `const`) so the Go linker applies `-X` overrides on release builds.
var (
	Version = "1.0.0"
	Commit  = "dev"
	Date    = "unknown"

	// ReleasePubKeyHex holds the hex-encoded 32-byte Ed25519 public key used by `nektar upgrade`
	// and offline release verification (`SHA256SUMS.ed25519`). Overrideable at link time.
	ReleasePubKeyHex = "7864b0939e60fa6e2c960caa779a1b917dcc362931e00a8e292d1ac8f8aa1bb8"

	// BRC-179 build-pinned SHA-256 capability manifest fingerprints (linker-injectable on release builds).
	PinnedCapabilityManifestStrictReadOnly = "7244ab33b6cb00cdcdfca815c7f30526c6665d265fd3e2a70f5350d75f9db795"
	PinnedCapabilityManifestJudge          = "305c32f6d0e2a02c06751c1ffd0c5fff84659129b9ef671a2f5c586e6037b803"
	PinnedCapabilityManifestOperator       = "b47dedfae1399438c5a0496d554f0cada9ffb56bc412f25d9ae2688708e756d1"
)

const (
	// APIProtocolVersion is the HTTP/CLI/MCP/A2A daemon protocol epoch.
	APIProtocolVersion     = 1
	MinSupportedAPIVersion = 1

	// MarketWireVersion is the canonical CBOR `[v, "nektar"]` market wire version.
	MarketWireVersion       = 1
	MinSupportedWireVersion = 1

	// CapsuleFormatVersion is the Open Memory Archive `.zip` format version (`nektar-archive/v2`).
	CapsuleFormatVersion       = 2
	MinSupportedCapsuleVersion = 2
)

var (
	ErrMissingReleaseSignature = errors.New("buildinfo: missing Ed25519 signature for SHA256SUMS")
	ErrInvalidReleaseSignature = errors.New("buildinfo: SHA256SUMS Ed25519 signature verification failed")
)

// CleanVersion strips any leading "v" prefix while preserving a non-empty semantic version string.
func CleanVersion() string {
	v := strings.TrimPrefix(strings.TrimSpace(Version), "v")
	if v == "" {
		return "1.0.0"
	}
	return v
}

// Summary returns structured build and wire-compatibility metadata for `/v1/health`, `/manifest.json`, and `nektar version --json`.
func Summary() map[string]any {
	return map[string]any{
		"version":             CleanVersion(),
		"commit":              Commit,
		"buildDate":           Date,
		"goVersion":           runtime.Version(),
		"os":                  runtime.GOOS,
		"arch":                runtime.GOARCH,
		"protocolVersion":     APIProtocolVersion,
		"minSupportedVersion": MinSupportedAPIVersion,
		"wireVersion":                   MarketWireVersion,
		"minWireVersion":                MinSupportedWireVersion,
		"capsuleVersion":                CapsuleFormatVersion,
		"capabilityManifestPinJudge":    PinnedCapabilityManifestJudge,
		"capabilityManifestPinReadOnly": PinnedCapabilityManifestStrictReadOnly,
		"capabilityManifestPinOperator": PinnedCapabilityManifestOperator,
	}
}

// EffectiveReleasePubKey returns the active 32-byte Ed25519 release verification public key.
// Test suites may override via `NEKTAR_TEST_RELEASE_PUBKEY_HEX` ONLY when `NEKTAR_ALLOW_TEST_RELEASE_KEY=1`.
func EffectiveReleasePubKey() (ed25519.PublicKey, error) {
	rawHex := strings.TrimSpace(ReleasePubKeyHex)
	if os.Getenv("NEKTAR_ALLOW_TEST_RELEASE_KEY") == "1" {
		if over := strings.TrimSpace(os.Getenv("NEKTAR_TEST_RELEASE_PUBKEY_HEX")); over != "" {
			rawHex = over
		}
	}
	pub, err := hex.DecodeString(rawHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("buildinfo: invalid 32-byte Ed25519 release public key")
	}
	return ed25519.PublicKey(pub), nil
}

// VerifyChecksumsEd25519 verifies a detached hex or raw 64-byte Ed25519 signature over `SHA256SUMS` bytes.
func VerifyChecksumsEd25519(checksumsRaw, sigRaw []byte) error {
	pub, err := EffectiveReleasePubKey()
	if err != nil {
		return err
	}
	return VerifyChecksumsWithKey(pub, checksumsRaw, sigRaw)
}

// VerifyChecksumsWithKey verifies `SHA256SUMS` against an explicit Ed25519 public key.
func VerifyChecksumsWithKey(pub ed25519.PublicKey, checksumsRaw, sigRaw []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("buildinfo: invalid Ed25519 public key length %d", len(pub))
	}
	trimmed := strings.TrimSpace(string(sigRaw))
	if len(sigRaw) == 0 || trimmed == "" {
		return ErrMissingReleaseSignature
	}
	var sig []byte
	if len(sigRaw) == ed25519.SignatureSize {
		sig = sigRaw
	} else {
		fields := strings.Fields(trimmed)
		decoded, err := hex.DecodeString(fields[0])
		if err != nil || len(decoded) != ed25519.SignatureSize {
			return ErrInvalidReleaseSignature
		}
		sig = decoded
	}
	if !ed25519.Verify(pub, checksumsRaw, sig) {
		return ErrInvalidReleaseSignature
	}
	return nil
}
