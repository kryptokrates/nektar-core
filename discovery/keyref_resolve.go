package discovery

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/lightwebinc/bcommon/keyref"
	"github.com/lightwebinc/bcommon/resolve"
)

// ResolvedKeyRef aliases bstack.ResolvedKeyRef for Layer-3 discovery callers.
type ResolvedKeyRef = bstack.ResolvedKeyRef

// EdgeKeyRefOptions aliases bstack.EdgeKeyRefOptions for Layer-3 discovery callers.
type EdgeKeyRefOptions = bstack.EdgeKeyRefOptions

// DefaultAliasesPaths returns candidate LightBSV/Metanet alias file locations in precedence order.
func DefaultAliasesPaths(dataDir string) []string {
	return bstack.DefaultAliasesPaths(dataDir)
}

// LoadEdgeAliases loads and merges contact aliases via upstream `bcommon/keyref.Aliases`.
func LoadEdgeAliases(paths ...string) (map[string]string, error) {
	return bstack.LoadEdgeAliases(paths...)
}

// ResolveEdgeKeyRef resolves a raw 66-hex pubkey, a local alias, a `nektar://pub/<key>@<host>` URI,
// a TOFU-pinned `handle@domain`, or a live sovereign domain (`bcommon/keyref`) at the client edge.
func ResolveEdgeKeyRef(ctx context.Context, raw string, opts EdgeKeyRefOptions) (*ResolvedKeyRef, error) {
	return bstack.ResolveEdgeKeyRef(ctx, raw, opts)
}

func firstNonEmptyOffice(office string) string {
	if strings.TrimSpace(office) != "" {
		return bstack.NormalizeBboxOffice(office)
	}
	return bstack.NormalizeBboxOffice("default")
}

func (s *Service) tryResolveDirectKeyRefCandidate(ctx context.Context, q, candidate string, aliases map[string]string) (*ResolvedKeyRef, string, error) {
	var usedAlias string
	if !strings.Contains(candidate, "@") && len(candidate) != 66 {
		mapped, ok := aliases[strings.ToLower(candidate)]
		if ok {
			usedAlias = strings.ToLower(candidate)
		}
		if ok && (strings.Contains(mapped, ":") || strings.HasPrefix(strings.ToLower(mapped), "nektar://")) {
			peer, pErr := s.ResolveAgentCtx(ctx, mapped)
			if pErr != nil {
				return nil, usedAlias, pErr
			}
			return &ResolvedKeyRef{
				PubHex: peer.Pub, Input: q, Acct: peer.Handle, Alias: usedAlias,
				HostURL: peer.PublicURL, BboxOffice: firstNonEmptyOffice(peer.BboxOffice), Via: keyref.ViaDomain,
			}, usedAlias, nil
		}
	}
	if !strings.Contains(candidate, "@") || !strings.Contains(candidate, ":") {
		return nil, usedAlias, nil
	}
	if pin, ok := s.GetHandlePin(normalizePortHandleAcct(candidate)); ok {
		return &ResolvedKeyRef{
			PubHex: strings.ToLower(pin.IdentityPubHex), Input: q, Acct: pin.Acct,
			Alias: usedAlias, BboxOffice: firstNonEmptyOffice(pin.Messagebox), Via: keyref.ViaPin,
		}, usedAlias, nil
	}
	peer, pErr := s.ResolveAgentCtx(ctx, candidate)
	if pErr != nil {
		return nil, usedAlias, pErr
	}
	return &ResolvedKeyRef{
		PubHex: peer.Pub, Input: q, Acct: peer.Handle, Alias: usedAlias,
		HostURL: peer.PublicURL, BboxOffice: firstNonEmptyOffice(peer.BboxOffice), Via: keyref.ViaDomain,
	}, usedAlias, nil
}

// ResolveKeyRef resolves a key, contact alias, TOFU-pinned `handle@domain`, or live 3-tier
// sovereign/overlay handle (`bdns` -> BRC-169 well-known -> `ls_finger`) via `bcommon/keyref`.
func (s *Service) ResolveKeyRef(ctx context.Context, raw string) (*ResolvedKeyRef, error) {
	if s == nil {
		return ResolveEdgeKeyRef(ctx, raw, EdgeKeyRefOptions{PinOnDomain: true})
	}
	q := strings.TrimSpace(raw)
	if q == "" {
		return nil, keyref.ErrRef
	}
	if pubHex, hostURL, office, isURI, uErr := ParseAgentURI(q); isURI {
		if uErr != nil {
			return nil, uErr
		}
		peer, err := s.resolveTier3URI(ctx, pubHex, hostURL, office)
		if err != nil {
			return nil, err
		}
		return &ResolvedKeyRef{
			PubHex:     peer.Pub,
			Input:      q,
			HostURL:    peer.PublicURL,
			BboxOffice: firstNonEmptyOffice(peer.BboxOffice),
			Via:        keyref.ViaKey,
		}, nil
	}

	aliases, err := LoadEdgeAliases(DefaultAliasesPaths("")...)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	pins := s.loadKnownKeysLocked()
	handleBoxes := make(map[string]string, len(s.handleBoxes))
	for k, v := range s.handleBoxes {
		handleBoxes[k] = v
	}
	s.mu.RUnlock()

	candidate := strings.TrimPrefix(strings.TrimPrefix(q, "acct:"), "@")
	directHit, usedAlias, err := s.tryResolveDirectKeyRefCandidate(ctx, q, candidate, aliases)
	if err != nil || directHit != nil {
		return directHit, err
	}

	var resolvedPeer PeerInfo
	resolver := &keyref.Resolver{
		Aliases: aliases,
		Pins:    pins,
		Names: func(nCtx context.Context, a resolve.Acct) (*resolve.Handle, error) {
			peer, rErr := s.ResolveAgentCtx(nCtx, a.String())
			if rErr != nil {
				if errors.Is(rErr, ErrHandleKeyChanged) {
					return nil, fmt.Errorf("%w: %w", keyref.ErrPinMismatch, rErr)
				}
				return nil, rErr
			}
			_, pubBytes, pErr := core.ParseStrictCompressedPubKey(peer.Pub)
			if pErr != nil {
				return nil, pErr
			}
			var idKey [33]byte
			copy(idKey[:], pubBytes)
			resolvedPeer = peer
			return &resolve.Handle{
				Acct:        a,
				IdentityKey: idKey,
				Messagebox:  peer.BboxOffice,
				TTL:         300,
			}, nil
		},
	}
	resolved, err := resolver.Resolve(ctx, candidate)
	if err != nil {
		return nil, err
	}
	out := &ResolvedKeyRef{
		PubHex:     strings.ToLower(resolved.Hex()),
		Input:      q,
		Alias:      usedAlias,
		HostURL:    resolvedPeer.PublicURL,
		BboxOffice: firstNonEmptyOffice(resolvedPeer.BboxOffice),
		Via:        resolved.Via,
	}
	if resolved.Ref.Kind == keyref.Alias && out.Alias == "" {
		out.Alias = resolved.Ref.Alias
	}
	if resolved.Acct != nil {
		out.Acct = resolved.Acct.String()
		if out.BboxOffice == bstack.NormalizeBboxOffice("default") {
			if mbox := handleBoxes[out.Acct]; mbox != "" {
				out.BboxOffice = bstack.NormalizeBboxOffice(mbox)
			}
		}
	}
	return out, nil
}

func normalizePortHandleAcct(raw string) string {
	h, rhs, ok := strings.Cut(strings.TrimSpace(raw), "@")
	if !ok {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	orig := normalizeDirectHost(rhs)
	if u, err := url.Parse(orig); err == nil && u.Host != "" {
		return strings.ToLower(strings.TrimSpace(h)) + "@" + strings.ToLower(u.Host)
	}
	return strings.ToLower(strings.TrimSpace(raw))
}
