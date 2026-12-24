package discovery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/lightwebinc/bcommon/knownkeys"
	"github.com/lightwebinc/bcommon/resolve"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	knownKeysStoreKey    = "known_keys_store_v1"
	bfingerStateStoreKey = "bfinger_producer_state_v1"
	bfingerTreesStoreKey = "bfinger_postage_trees_v1"
)

// ErrHandleKeyChanged is returned fail-closed when a previously TOFU-pinned handle resolves
// to a different secp256k1 identity public key without an explicit operator pin reset.
var ErrHandleKeyChanged = errors.New("discovery: handle identity key changed against TOFU pin (refusing silent key swap)")

// HandlePinRecord persists a TOFU handle -> secp256k1 identity key pin backed by bcommon/knownkeys.
type HandlePinRecord struct {
	Acct           string `json:"acct"`
	IdentityPubHex string `json:"identityPubHex"`
	Fingerprint    string `json:"fingerprint,omitempty"`
	Messagebox     string `json:"messagebox,omitempty"`
	PinnedAt       int64  `json:"pinnedAt"`
	UpdatedAt      int64  `json:"updatedAt"`
}

// DomainDocsBundle holds ready-to-serve Tier-2 sovereign domain files for `nektar domain-docs`.
type DomainDocsBundle struct {
	Domain            string          `json:"domain"`
	Handle            string          `json:"handle"`
	Acct              string          `json:"acct"`
	IdentityPubHex    string          `json:"identityPubHex"`
	HubURL            string          `json:"hubUrl"`
	BboxOffice        string          `json:"bboxOffice"`
	ManifestPath      string          `json:"manifestPath"`
	ManifestJSON      json.RawMessage `json:"manifestJson"`
	WellKnownPath     string          `json:"wellKnownPath"`
	WellKnownJSON     json.RawMessage `json:"wellKnownJson"`
	BdnsLookupService string          `json:"bdnsLookupService"`
	SetupInstructions []string        `json:"setupInstructions"`
}

func (s *Service) knownKeysDiskPath() string {
	if env := strings.TrimSpace(os.Getenv("NEKTAR_KNOWN_KEYS_PATH")); env != "" {
		return env
	}
	if s == nil || s.network == "" || s.network == "memory" {
		return ""
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(cfgDir) == "" {
		return ""
	}
	return filepath.Join(cfgDir, "metanet", "known_keys")
}

func loadKnownKeysFile(path string) ([]knownkeys.Record, error) {
	recs, err := knownkeys.Load(path)
	if err != nil && runtime.GOOS == "windows" && errors.Is(err, knownkeys.ErrPermissions) {
		// On Windows, os.Stat reports 0666 for regular writable files regardless of NTFS ACLs.
		f, oErr := os.Open(path)
		if oErr != nil {
			return nil, oErr
		}
		defer f.Close()
		return knownkeys.Parse(f)
	}
	return recs, err
}

func (s *Service) loadKnownKeysLocked() []knownkeys.Record {
	var recs []knownkeys.Record
	if s != nil && s.mem != nil && s.mem.DB() != nil {
		var raw string
		if ok, err := s.mem.DB().GetJSON(knownKeysStoreKey, &raw); err == nil && ok && strings.TrimSpace(raw) != "" {
			if parsed, pErr := knownkeys.Parse(strings.NewReader(raw)); pErr == nil {
				recs = parsed
			}
		}
	}
	if diskPath := s.knownKeysDiskPath(); diskPath != "" {
		if diskRecs, dErr := loadKnownKeysFile(diskPath); dErr == nil && len(diskRecs) > 0 {
			for _, dr := range diskRecs {
				if dr.Kind == knownkeys.Active {
					if _, exists := knownkeys.ActiveFor(recs, dr.Address); !exists {
						recs = append(recs, dr)
					}
				}
			}
		}
	}
	return recs
}

func (s *Service) saveKnownKeysLocked(recs []knownkeys.Record) error {
	if diskPath := s.knownKeysDiskPath(); diskPath != "" {
		if knownkeys.Save(diskPath, "# nektar known_keys v1", recs) == nil {
			_ = sysutil.HardenSecretFileACL(diskPath)
		}
	}
	if s == nil || s.mem == nil || s.mem.DB() == nil {
		return nil
	}
	var buf strings.Builder
	for _, r := range recs {
		buf.WriteString(r.Line())
		buf.WriteByte('\n')
	}
	return s.mem.DB().SetJSON(knownKeysStoreKey, buf.String())
}

// VerifyOrPinHandle enforces TOFU handle -> pubkey pinning purely via Lightweb's github.com/lightwebinc/bcommon/knownkeys.
func (s *Service) VerifyOrPinHandle(acct, pubHex, messagebox string) error {
	acct = strings.ToLower(strings.TrimSpace(acct))
	pubHex = strings.ToLower(strings.TrimSpace(pubHex))
	if acct == "" || pubHex == "" {
		return errors.New("discovery: handle and identity pubkey required")
	}
	_, pubBytes, err := core.ParseStrictCompressedPubKey(pubHex)
	if err != nil {
		return err
	}
	if s == nil || s.mem == nil || s.mem.DB() == nil {
		return nil
	}
	fp := knownkeys.Fingerprint(pubBytes)
	nowTime := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	recs := s.loadKnownKeysLocked()
	var seq uint64
	if active, ok := knownkeys.ActiveFor(recs, acct); ok {
		if !strings.EqualFold(active.KeyHex, pubHex) {
			return fmt.Errorf("%w: %s pinned to %s (fp=%s), got %s (fp=%s)", ErrHandleKeyChanged, acct, active.KeyHex, active.Fingerprint, pubHex, fp)
		}
		seq = active.Seq
	}
	updatedRecs, pErr := knownkeys.Pin(recs, acct, pubHex, seq, fp, nowTime)
	if pErr != nil {
		return pErr
	}
	if messagebox != "" {
		if s.handleBoxes == nil {
			s.handleBoxes = make(map[string]string)
		}
		s.handleBoxes[acct] = messagebox
	}
	return s.saveKnownKeysLocked(updatedRecs)
}

// RotateHandlePin records an operator-approved key rotation for acct using bcommon/knownkeys.Rotate.
func (s *Service) RotateHandlePin(acct, newPubHex, messagebox string) error {
	acct = strings.ToLower(strings.TrimSpace(acct))
	newPubHex = strings.ToLower(strings.TrimSpace(newPubHex))
	_, pubBytes, err := core.ParseStrictCompressedPubKey(newPubHex)
	if err != nil {
		return err
	}
	if s == nil || s.mem == nil || s.mem.DB() == nil {
		return nil
	}
	fp := knownkeys.Fingerprint(pubBytes)
	nowTime := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	recs := s.loadKnownKeysLocked()
	var nextSeq uint64 = 1
	var prevPub string
	if active, ok := knownkeys.ActiveFor(recs, acct); ok {
		nextSeq = active.Seq + 1
		prevPub = strings.ToLower(strings.TrimSpace(active.KeyHex))
	}
	updatedRecs, rErr := knownkeys.Rotate(recs, acct, newPubHex, nextSeq, fp, nowTime)
	if rErr != nil {
		return rErr
	}
	if messagebox != "" {
		if s.handleBoxes == nil {
			s.handleBoxes = make(map[string]string)
		}
		s.handleBoxes[acct] = messagebox
	}
	if err := s.saveKnownKeysLocked(updatedRecs); err != nil {
		return err
	}
	_ = prevPub
	_ = nextSeq
	return nil
}

// GetHandlePin returns the persisted TOFU pin for acct from bcommon/knownkeys.
func (s *Service) GetHandlePin(acct string) (HandlePinRecord, bool) {
	if s == nil || s.mem == nil || s.mem.DB() == nil {
		return HandlePinRecord{}, false
	}
	acct = strings.ToLower(strings.TrimSpace(acct))
	s.mu.RLock()
	recs := s.loadKnownKeysLocked()
	mbox := s.handleBoxes[acct]
	s.mu.RUnlock()
	active, ok := knownkeys.ActiveFor(recs, acct)
	if !ok {
		return HandlePinRecord{}, false
	}
	return HandlePinRecord{
		Acct:           acct,
		IdentityPubHex: active.KeyHex,
		Fingerprint:    active.Fingerprint,
		Messagebox:     mbox,
		PinnedAt:       active.First.Unix(),
		UpdatedAt:      active.Last.Unix(),
	}, true
}

// ResetHandlePin clears a persisted TOFU handle pin via bcommon/knownkeys.Forget.
func (s *Service) ResetHandlePin(acct string) error {
	if s == nil || s.mem == nil || s.mem.DB() == nil {
		return nil
	}
	acct = strings.ToLower(strings.TrimSpace(acct))
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.handleBoxes, acct)
	recs := knownkeys.Forget(s.loadKnownKeysLocked(), acct, true)
	return s.saveKnownKeysLocked(recs)
}

// ParseAgentURI parses Tier-3 direct zero-DNS URIs (`nektar://pub/<66-hex>@<host>[?office=...]` or `<66-hex>@<host>`).
//
//nolint:revive // exported signature preserved for API compatibility
func ParseAgentURI(raw string) (pubHex, hostBaseURL, bboxOffice string, isURI bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(trimmed), "nektar://pub/") {
		return parseNektarPubURI(trimmed[len("nektar://pub/"):])
	}
	// Bare `<66-hex>@<host>` shorthand.
	pubPart, hostPart, ok := strings.Cut(trimmed, "@")
	if ok && len(strings.TrimSpace(pubPart)) == 66 && strings.TrimSpace(hostPart) != "" {
		if _, _, pErr := core.ParseStrictCompressedPubKey(strings.TrimSpace(pubPart)); pErr == nil {
			hostURL := normalizeDirectHost(hostPart)
			if hostURL == "" {
				return "", "", "", true, fmt.Errorf("discovery: invalid host %q", hostPart)
			}
			return strings.ToLower(strings.TrimSpace(pubPart)), hostURL, "", true, nil
		}
	}
	return "", "", "", false, nil
}

//nolint:revive // helper mirrors ParseAgentURI return tuple
func parseNektarPubURI(rest string) (pubHex, hostBaseURL, bboxOffice string, isURI bool, err error) {
	var queryPart string
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		queryPart = rest[qIdx+1:]
		rest = rest[:qIdx]
	}
	pubPart, hostPart, ok := strings.Cut(rest, "@")
	if !ok || strings.TrimSpace(hostPart) == "" {
		return "", "", "", true, errors.New("discovery: nektar://pub URI requires <66-hex-pubkey>@<host>")
	}
	if _, _, pErr := core.ParseStrictCompressedPubKey(strings.TrimSpace(pubPart)); pErr != nil {
		return "", "", "", true, fmt.Errorf("discovery: invalid pubkey in nektar://pub URI: %w", pErr)
	}
	hostURL := normalizeDirectHost(hostPart)
	if hostURL == "" {
		return "", "", "", true, fmt.Errorf("discovery: invalid host %q in nektar://pub URI", hostPart)
	}
	if queryPart != "" {
		if vals, qErr := url.ParseQuery(queryPart); qErr == nil {
			bboxOffice = strings.TrimSpace(vals.Get("office"))
		}
	}
	return strings.ToLower(strings.TrimSpace(pubPart)), hostURL, bboxOffice, true, nil
}

func normalizeDirectHost(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if !strings.HasPrefix(h, "http://") && !strings.HasPrefix(h, "https://") {
		if strings.HasPrefix(h, "127.0.0.1") || strings.HasPrefix(h, "localhost") || strings.HasPrefix(h, "[::1]") {
			h = "http://" + h
		} else {
			h = "https://" + h
		}
	}
	return normalizeHostURL(h)
}

// ResolveAgentCtx resolves any of the 3 LightBSV discovery tiers into a verified PeerInfo:
//   - Tier 3 (`nektar://pub/<pubkey>@<host>` or `<66-hex>@<host>`): zero-DNS direct resolution + `/manifest.json`
//   - Tier 1 (`<handle>@nektar.run` / `<handle>@<hub>`): BRC-169 well-known + `ls_finger` + TOFU pubkey pin
//   - Tier 2 (`<handle>@yourdomain.com`): sovereign domain `/manifest.json` + BRC-169 well-known + TOFU pubkey pin
func (s *Service) ResolveAgentCtx(ctx context.Context, target string) (PeerInfo, error) {
	if s == nil {
		return PeerInfo{}, errors.New("discovery: nil service")
	}
	q := strings.TrimSpace(target)
	if q == "" {
		return PeerInfo{}, errors.New("discovery: empty handle or agent URI")
	}

	// 1. Tier 3: Zero-DNS direct URI (`nektar://pub/<pubkey>@<host>` or `<66-hex>@<host>`).
	if pubHex, hostURL, office, isURI, uErr := ParseAgentURI(q); isURI {
		if uErr != nil {
			return PeerInfo{}, uErr
		}
		return s.resolveTier3URI(ctx, pubHex, hostURL, office)
	}

	// 2. Tier 1 & Tier 2: `<handle>@<domain>` (HTTPS domain via bcommon/resolve, or HTTP loopback on memory/regtest).
	if target, err := s.parseHandleTarget(q); err == nil && target.handle != "" {
		if peer, ok, rErr := s.resolveTier12Handle(ctx, target); rErr != nil {
			return PeerInfo{}, rErr
		} else if ok {
			return peer, nil
		}
	}

	// 3. Cached verified peer handle or compressed pubkey prefix lookup.
	if peer, ok := s.ResolveHandle(q); ok {
		if peer.Handle != "" {
			if pinErr := s.VerifyOrPinHandle(peer.Handle, peer.Pub, peer.BboxOffice); pinErr != nil {
				return PeerInfo{}, pinErr
			}
		}
		return peer, nil
	}
	return PeerInfo{}, fmt.Errorf("discovery: agent %q not found", target)
}

func (s *Service) resolveTier3URI(ctx context.Context, pubHex, hostURL, office string) (PeerInfo, error) {
	if _, vErr := sysutil.ValidateOutboundURL(hostURL, sysutil.SafeHTTPOpts{
		AllowPrivate: sysutil.AllowPrivateOutboundForNetwork(s.network),
		RequireHTTPS: s.network == "main",
	}); vErr != nil {
		return PeerInfo{}, fmt.Errorf("discovery: blocked Tier-3 host: %w", vErr)
	}
	hosts := []string{hostURL}
	if mf, mErr := s.fetchManifestFromBaseURL(ctx, hostURL); mErr == nil && mf != nil {
		if office == "" && mf.Handles != nil && mf.Handles.Messagebox != "" {
			office = mf.Handles.Messagebox
		}
		if lsURL, ok := mf.Overlay(bstack.LookupService); ok {
			if norm := normalizeHostURL(lsURL); norm != "" {
				hosts = appendUnique([]string{norm}, hostURL)
			}
		}
	}
	if office == "" {
		office = bstack.NormalizeBboxOffice("default")
	}
	p := PeerInfo{
		Pub:        pubHex,
		PublicURL:  hostURL,
		BboxOffice: office,
		Hosts:      hosts,
		Exp:        time.Now().Add(24 * time.Hour).UnixMilli(),
	}
	s.UpsertPeer(p)
	return p, nil
}

func (s *Service) resolveTier12Handle(ctx context.Context, target parsedHandleTarget) (PeerInfo, bool, error) {
	// 1. Primary Sovereign Path: owner-published Bitcoin DNS zone (`bdns` `ls_bdns` + RFC 6962 Merkle proof).
	if bdnsPeer, ok, bErr := s.ResolveHandleViaBdns(ctx, target.handle, target.domain); bErr != nil {
		if errors.Is(bErr, ErrHandleKeyChanged) {
			return PeerInfo{}, false, bErr
		}
	} else if ok {
		return bdnsPeer, true, nil
	}

	// 2. BRC-180 /manifest.json + BRC-169 well-known endpoint + TOFU handle pin.
	peer, rErr := s.resolveHandleViaWellKnown(ctx, target)
	if rErr == nil {
		return peer, true, nil
	}
	if errors.Is(rErr, ErrHandleKeyChanged) || errors.Is(rErr, resolve.ErrRevoked) {
		return PeerInfo{}, false, rErr
	}
	// 3. Overlay `ls_finger` (`bfinger`) lookup with TOFU handle pinning!
	if peer, ok := s.lookupFingerOrCachedPeer(ctx, target.acctStr); ok {
		if pinErr := s.VerifyOrPinHandle(target.acctStr, peer.Pub, peer.BboxOffice); pinErr != nil {
			return PeerInfo{}, false, pinErr
		}
		return peer, true, nil
	}
	return PeerInfo{}, false, nil
}

type parsedHandleTarget struct {
	acctStr    string
	handle     string
	domain     string
	httpOrigin string
}

func (s *Service) parseHandleTarget(raw string) (parsedHandleTarget, error) {
	clean := strings.TrimSpace(raw)
	clean = strings.TrimPrefix(clean, "acct:")
	clean = strings.TrimPrefix(clean, "@")
	h, rhs, ok := strings.Cut(clean, "@")
	if !ok || strings.TrimSpace(h) == "" || strings.TrimSpace(rhs) == "" {
		return parsedHandleTarget{}, errors.New("not a handle@domain")
	}
	h = strings.ToLower(strings.TrimSpace(h))
	if idx := strings.IndexByte(h, '+'); idx > 0 {
		h = h[:idx]
	}
	rhs = strings.TrimSpace(rhs)
	// Support local HTTP test/regtest origins such as `alice@http://127.0.0.1:12345` or `alice@127.0.0.1:12345`.
	if strings.HasPrefix(rhs, "http://") || strings.HasPrefix(rhs, "https://") || strings.Contains(rhs, ":") {
		orig := normalizeDirectHost(rhs)
		if orig == "" {
			return parsedHandleTarget{}, errors.New("invalid handle origin")
		}
		u, uErr := url.Parse(orig)
		if uErr != nil || u.Host == "" {
			return parsedHandleTarget{}, errors.New("invalid handle origin")
		}
		dom := strings.ToLower(u.Host)
		return parsedHandleTarget{acctStr: h + "@" + dom, handle: h, domain: dom, httpOrigin: orig}, nil
	}
	acct, pErr := resolve.ParseAcct(h + "@" + rhs)
	if pErr != nil {
		return parsedHandleTarget{}, pErr
	}
	return parsedHandleTarget{acctStr: acct.String(), handle: acct.Handle, domain: acct.Domain, httpOrigin: "https://" + acct.Domain}, nil
}

type resolvedHandleDoc struct {
	mf         *resolve.Manifest
	pubHex     string
	messagebox string
	ttlSec     int
}

func (s *Service) resolveHandleViaWellKnown(ctx context.Context, target parsedHandleTarget) (PeerInfo, error) {
	if _, vErr := sysutil.ValidateOutboundURL(target.httpOrigin, sysutil.SafeHTTPOpts{
		AllowPrivate: sysutil.AllowPrivateOutboundForNetwork(s.network),
		RequireHTTPS: s.network == "main",
	}); vErr != nil {
		return PeerInfo{}, vErr
	}
	u, err := url.Parse(target.httpOrigin)
	if err != nil {
		return PeerInfo{}, err
	}

	var doc resolvedHandleDoc
	if strings.EqualFold(u.Scheme, "https") && !strings.Contains(target.domain, ":") {
		doc, err = s.resolveHandleHTTPS(ctx, target.handle, target.domain)
	} else {
		doc, err = s.resolveHandleHTTP(ctx, target.handle, target.domain, target.httpOrigin)
	}
	if err != nil {
		return PeerInfo{}, err
	}

	messagebox := doc.messagebox
	if messagebox == "" && doc.mf != nil && doc.mf.Handles != nil && doc.mf.Handles.Messagebox != "" {
		messagebox = doc.mf.Handles.Messagebox
	}
	if messagebox == "" {
		messagebox = bstack.NormalizeBboxOffice("default")
	}
	if err := s.VerifyOrPinHandle(target.acctStr, doc.pubHex, messagebox); err != nil {
		return PeerInfo{}, err
	}

	hosts := extractManifestOverlayHosts(doc.mf)
	if len(hosts) == 0 {
		hosts = appendUnique(s.ActiveHosts(), strings.TrimRight(target.httpOrigin, "/"))
	}
	ttlSec := doc.ttlSec
	if ttlSec <= 0 {
		ttlSec = 300
	}
	p := PeerInfo{
		Pub:        doc.pubHex,
		Handle:     target.acctStr,
		PublicURL:  strings.TrimRight(target.httpOrigin, "/"),
		BboxOffice: messagebox,
		Hosts:      hosts,
		Exp:        time.Now().Add(time.Duration(ttlSec) * time.Second).UnixMilli(),
	}
	s.UpsertPeer(p)
	return p, nil
}

func (s *Service) resolveHandleHTTPS(ctx context.Context, handle, domain string) (resolvedHandleDoc, error) {
	acct, aErr := resolve.ParseAcct(handle + "@" + domain)
	if aErr != nil {
		return resolvedHandleDoc{}, aErr
	}
	mf, mfErr := resolve.FetchManifest(ctx, s.httpClient, acct.Domain)
	if mfErr == nil && mf != nil && mf.Handles == nil {
		// BRC-169 §5.1 forbids probing /.well-known/metanet-handles/resolve when the domain's manifest omits metanet.handles.
		return resolvedHandleDoc{}, resolve.ErrNoHandles
	}
	if mf == nil {
		mf = &resolve.Manifest{Handles: &resolve.Handles{Version: "1.0"}}
	}
	res, rErr := resolve.ResolveHandle(ctx, s.httpClient, mf, acct)
	if rErr != nil {
		return resolvedHandleDoc{}, rErr
	}
	if res.Certificate != nil {
		if cErr := resolve.CheckHandleCertificate(ctx, res, mf); cErr != nil {
			if errors.Is(cErr, resolve.ErrCertificate) || errors.Is(cErr, resolve.ErrCertificateRevoked) {
				return resolvedHandleDoc{}, cErr
			}
		}
	}
	return resolvedHandleDoc{
		mf:         mf,
		pubHex:     hex.EncodeToString(res.IdentityKey[:]),
		messagebox: res.Messagebox,
		ttlSec:     res.TTL,
	}, nil
}

func (s *Service) resolveHandleHTTP(ctx context.Context, handle, domain, baseOrigin string) (resolvedHandleDoc, error) {
	// HTTP loopback / port-qualified regtest resolution enforcing identical BRC-169 echo & key rules.
	mf, _ := s.fetchManifestFromBaseURL(ctx, baseOrigin)
	resolveEndpoint := strings.TrimRight(baseOrigin, "/") + "/.well-known/metanet-handles/resolve"
	if mf != nil && mf.Handles != nil && mf.Handles.Resolve != "" {
		resolveEndpoint = mf.Handles.Resolve
	}
	ru, pErr := url.Parse(resolveEndpoint)
	if pErr != nil {
		return resolvedHandleDoc{}, pErr
	}
	q := ru.Query()
	q.Set("handle", handle)
	ru.RawQuery = q.Encode()

	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, ru.String(), nil)
	if reqErr != nil {
		return resolvedHandleDoc{}, reqErr
	}
	resp, doErr := s.httpClient.Do(req)
	if doErr != nil {
		return resolvedHandleDoc{}, doErr
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	resp.Body.Close()

	var doc struct {
		MetanetHandles string `json:"metanetHandles"`
		Handle         string `json:"handle"`
		Domain         string `json:"domain"`
		IdentityKey    string `json:"identityKey"`
		Messagebox     string `json:"messagebox"`
		TTL            int    `json:"ttl"`
		Revoked        bool   `json:"revoked"`
	}
	if resp.StatusCode == http.StatusGone {
		return resolvedHandleDoc{}, resolve.ErrRevoked
	}
	if resp.StatusCode != http.StatusOK {
		return resolvedHandleDoc{}, fmt.Errorf("resolve HTTP %d", resp.StatusCode)
	}
	if uErr := json.Unmarshal(body, &doc); uErr != nil {
		return resolvedHandleDoc{}, uErr
	}
	major, _, _ := strings.Cut(doc.MetanetHandles, ".")
	if major != "1" {
		return resolvedHandleDoc{}, fmt.Errorf("unsupported metanetHandles version %q", doc.MetanetHandles)
	}
	if !strings.EqualFold(doc.Handle, handle) || !strings.EqualFold(doc.Domain, domain) {
		return resolvedHandleDoc{}, fmt.Errorf("BRC-169 echo mismatch: got %s@%s, want %s@%s", doc.Handle, doc.Domain, handle, domain)
	}
	if doc.Revoked {
		return resolvedHandleDoc{}, resolve.ErrRevoked
	}
	if _, _, kErr := core.ParseStrictCompressedPubKey(doc.IdentityKey); kErr != nil {
		return resolvedHandleDoc{}, kErr
	}
	return resolvedHandleDoc{
		mf:         mf,
		pubHex:     strings.ToLower(doc.IdentityKey),
		messagebox: doc.Messagebox,
		ttlSec:     doc.TTL,
	}, nil
}

func extractManifestOverlayHosts(mf *resolve.Manifest) []string {
	if mf == nil {
		return nil
	}
	var hosts []string
	for _, svc := range []string{bstack.LookupService, "ls_bbox"} {
		if ovURL, ok := mf.Overlay(svc); ok {
			if norm := normalizeHostURL(ovURL); norm != "" {
				hosts = appendUnique(hosts, norm)
			}
		}
	}
	return hosts
}
