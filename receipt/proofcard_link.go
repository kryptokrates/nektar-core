package receipt

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// DefaultVerifyPortalURL is empty by default so proof links remain self-contained offline
	// `#archive=` / `#bundle=` fragments (paired with standalone `.proof.html` cards) rather than
	// depending on any hosted verifier website.
	DefaultVerifyPortalURL = ""

	// MaxShareableURLPayloadBytes caps raw `.zip` / deflated `.receipt.json` payloads embedded in `#` URLs
	// so generated links stay comfortably within modern browser URL limits (~64 KiB encoded).
	MaxShareableURLPayloadBytes = 48 * 1024

	// MaxDecompressedBundleBytes bounds raw deflate decompression against zip-bomb inputs.
	MaxDecompressedBundleBytes = 4 << 20
)

var (
	// ErrEmptyProofPayload indicates an empty receipt or archive buffer was passed.
	ErrEmptyProofPayload = errors.New("receipt: empty proof payload")
	// ErrProofLinkTooLarge indicates the compressed proof exceeds browser-safe `#` URL size limits;
	// callers should emit a standalone `.proof.html` or `.zip`/`.receipt.json` file instead.
	ErrProofLinkTooLarge = errors.New("receipt: compressed proof exceeds shareable URL limit; export a standalone file instead")
)

func normalizeVerifyPortalBase(portalURL string) string {
	base := strings.TrimSpace(portalURL)
	if base == "" {
		base = DefaultVerifyPortalURL
	}
	if idx := strings.IndexByte(base, '#'); idx >= 0 {
		base = base[:idx]
	}
	return strings.TrimRight(base, "/")
}

// DeflateRawBase64URL compresses raw bytes with RFC 1951 raw DEFLATE (compatible with browser
// `DecompressionStream('deflate-raw')`) and encodes the result as unpadded base64url.
func DeflateRawBase64URL(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", ErrEmptyProofPayload
	}
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return "", fmt.Errorf("receipt: init deflate writer: %w", err)
	}
	if _, err := zw.Write(raw); err != nil {
		_ = zw.Close()
		return "", fmt.Errorf("receipt: deflate write: %w", err)
	}
	if err := zw.Close(); err != nil {
		return "", fmt.Errorf("receipt: deflate close: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

// InflateRawBase64URL reverses DeflateRawBase64URL with a strict decompression ceiling.
func InflateRawBase64URL(encoded string) ([]byte, error) {
	clean := strings.TrimSpace(strings.TrimRight(encoded, "="))
	if clean == "" {
		return nil, ErrEmptyProofPayload
	}
	compressed, err := base64.RawURLEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("receipt: invalid base64url payload: %w", err)
	}
	zr := flate.NewReader(bytes.NewReader(compressed))
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(io.LimitReader(zr, MaxDecompressedBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("receipt: inflate payload: %w", err)
	}
	if len(out) > MaxDecompressedBundleBytes {
		return nil, errors.New("receipt: decompressed bundle exceeds maximum allowed size")
	}
	return out, nil
}

// EncodeProofCardBundleURL builds a zero-upload `#bundle=<deflate-raw-base64url>` Proof Card link
// for a `.receipt.json` AuditBundle JSON payload.
func EncodeProofCardBundleURL(portalURL string, bundleJSON []byte) (string, error) {
	trimmed := bytes.TrimSpace(bundleJSON)
	if len(trimmed) == 0 {
		return "", ErrEmptyProofPayload
	}
	encoded, err := DeflateRawBase64URL(trimmed)
	if err != nil {
		return "", err
	}
	if len(encoded) > MaxShareableURLPayloadBytes*4/3 {
		return "", ErrProofLinkTooLarge
	}
	return normalizeVerifyPortalBase(portalURL) + "#bundle=" + encoded, nil
}

// DecodeProofCardBundleFragment extracts and inflates a `#bundle=...` URL or fragment back to JSON bytes.
func DecodeProofCardBundleFragment(urlOrFragment string) ([]byte, error) {
	frag := extractFragmentValue(urlOrFragment, "bundle=")
	if frag == "" {
		return nil, errors.New("receipt: missing #bundle= fragment")
	}
	return InflateRawBase64URL(frag)
}

// EncodeProofCardArchiveURL builds a zero-upload `#archive=<base64url>` Proof Card link
// for a compact signed `.zip` Open Memory Archive / Work Capsule.
func EncodeProofCardArchiveURL(portalURL string, zipBytes []byte) (string, error) {
	if len(zipBytes) == 0 {
		return "", ErrEmptyProofPayload
	}
	if len(zipBytes) > MaxShareableURLPayloadBytes {
		return "", ErrProofLinkTooLarge
	}
	encoded := base64.RawURLEncoding.EncodeToString(zipBytes)
	return normalizeVerifyPortalBase(portalURL) + "#archive=" + encoded, nil
}

// DecodeProofCardArchiveFragment extracts and decodes an `#archive=...` URL or fragment back to `.zip` bytes.
func DecodeProofCardArchiveFragment(urlOrFragment string) ([]byte, error) {
	frag := extractFragmentValue(urlOrFragment, "archive=")
	if frag == "" {
		return nil, errors.New("receipt: missing #archive= fragment")
	}
	clean := strings.TrimRight(frag, "=")
	raw, err := base64.RawURLEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("receipt: invalid archive base64url payload: %w", err)
	}
	if len(raw) == 0 {
		return nil, ErrEmptyProofPayload
	}
	return raw, nil
}

func extractFragmentValue(urlOrFragment, prefix string) string {
	s := strings.TrimSpace(urlOrFragment)
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = s[idx+1:]
	}
	s = strings.TrimPrefix(s, "#")
	if !strings.HasPrefix(s, prefix) {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(s, prefix))
}
