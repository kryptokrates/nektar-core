package bstack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/contextkey"
)

// SanitizeSpaceContextSegment maps any Nektar space name deterministically onto a valid
// `bcommon/contextkey` label segment (`a-z0-9._-`, starting and ending with `a-z0-9`, <= 255 bytes).
// Whenever normalization alters raw (e.g. case folding, slashes, spaces, or non-ASCII), an 8-hex
// SHA-256 suffix is appended so distinct space names never collide on the same derived key.
func SanitizeSpaceContextSegment(space string) string {
	trimmed := strings.TrimSpace(space)
	if trimmed == "" {
		trimmed = "default"
	}
	var b strings.Builder
	altered := trimmed != space
	for i := 0; i < len(trimmed) && b.Len() < 200; i++ {
		c := trimmed[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
			altered = true
		case (c == '.' || c == '_' || c == '-') && b.Len() > 0:
			b.WriteByte(c)
		default:
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
			altered = true
		}
	}
	seg := strings.Trim(b.String(), "._-")
	if seg != b.String() || len(trimmed) > 200 {
		altered = true
	}
	if seg == "" {
		seg = "space"
		altered = true
	}
	if altered {
		sum := sha256.Sum256([]byte("nektar:space-context-v1:" + trimmed))
		seg = seg + "-" + hex.EncodeToString(sum[:4])
	}
	return seg
}

// SpaceContextLabel returns the frozen `bcommon/contextkey` label `"nektar/space/<segment>"` for space.
func SpaceContextLabel(space string) (string, error) {
	return contextkey.Label("nektar", "space", SanitizeSpaceContextSegment(space))
}

// DeriveSpaceContextKey derives an unlinkable per-space BRC-100 context key (`[2, "bstack context key"]`)
// so anchoring or licensing fragments from two different spaces cannot be correlated on-chain or across
// overlay hosts without the owner's root wallet.
func DeriveSpaceContextKey(ctx context.Context, w sdkwallet.Interface, space string) (*contextkey.Key, error) {
	if w == nil {
		return nil, errors.New("bstack: BRC-100 wallet required to derive space context key")
	}
	label, err := SpaceContextLabel(space)
	if err != nil {
		return nil, err
	}
	return contextkey.Derive(ctx, w, Originator, label)
}
