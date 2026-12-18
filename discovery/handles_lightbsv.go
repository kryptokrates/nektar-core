package discovery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/knownkeys"
	bclookup "github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bcommon/resolve"
	"github.com/lightwebinc/bdns/zonerec"
	fingermod "github.com/lightwebinc/bfinger/module"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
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
			_ = core.HardenSecretFileACL(diskPath)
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
	if _, vErr := core.ValidateOutboundURL(hostURL, core.SafeHTTPOpts{
		AllowPrivate: core.AllowPrivateOutboundForNetwork(s.network),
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
	if _, vErr := core.ValidateOutboundURL(target.httpOrigin, core.SafeHTTPOpts{
		AllowPrivate: core.AllowPrivateOutboundForNetwork(s.network),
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

func (s *Service) lookupFingerOrCachedPeer(ctx context.Context, acctStr string) (PeerInfo, bool) {
	if p, ok := s.ResolveHandle(acctStr); ok {
		s.enrichPeerFromFingerOverlay(ctx, &p)
		return p, true
	}
	if _, err := s.DiscoverPeers(ctx, nil); err == nil {
		if p, ok := s.ResolveHandle(acctStr); ok {
			s.enrichPeerFromFingerOverlay(ctx, &p)
			return p, true
		}
	}
	// If handle was previously TOFU-pinned, verify live `ls_finger` chain state by identityKey across active Hubs.
	if pin, ok := s.GetHandlePin(acctStr); ok && pin.IdentityPubHex != "" {
		p := PeerInfo{
			Pub:        pin.IdentityPubHex,
			Handle:     acctStr,
			BboxOffice: pin.Messagebox,
			Hosts:      s.ActiveHosts(),
			Exp:        time.Now().Add(5 * time.Minute).UnixMilli(),
		}
		if s.enrichPeerFromFingerOverlay(ctx, &p) {
			s.UpsertPeer(p)
			return p, true
		}
	}
	return PeerInfo{}, false
}

// LookupFingerProfileCtx queries `ls_finger` across active Hubs and cryptographically verifies
// the returned `bf\x01` state token, `bfr\x01` carrier record, and witness chain.
func (s *Service) LookupFingerProfileCtx(ctx context.Context, identityPubHex string) (*bstack.BfingerVerifiedProfile, string, error) {
	if s == nil {
		return nil, "", errors.New("discovery: service unavailable")
	}
	return s.LookupFingerProfileOnHostsCtx(ctx, s.ActiveHosts(), identityPubHex)
}

// LookupFingerProfileOnHostsCtx queries `ls_finger` on the specified Hub host URLs and
// cryptographically verifies the returned `bf\x01` state token and `bfr\x01` carrier record.
func (s *Service) LookupFingerProfileOnHostsCtx(ctx context.Context, hosts []string, identityPubHex string) (*bstack.BfingerVerifiedProfile, string, error) {
	if s == nil || len(strings.TrimSpace(identityPubHex)) != 66 {
		return nil, "", errors.New("discovery: valid 66-hex identityPubHex required for ls_finger lookup")
	}
	if len(hosts) == 0 {
		hosts = s.ActiveHosts()
	}
	hs := &hostset.Client{
		HTTP:    s.httpClient,
		Timeout: 2 * time.Second,
		MaxBody: 2 << 20,
	}
	q := bclookup.Question{
		Service: fingermod.LookupName,
		Query:   map[string]string{"identityKey": strings.ToLower(strings.TrimSpace(identityPubHex))},
	}
	var lastErr error
	for _, h := range hosts {
		fCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		answers, err := bclookup.Query(fCtx, hs, h, q)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		for _, ans := range answers {
			if len(ans.Answer.Outputs) == 0 {
				continue
			}
			beefs := make([][]byte, 0, len(ans.Answer.Outputs))
			for _, out := range ans.Answer.Outputs {
				beefs = append(beefs, out.Beef)
			}
			var tracker chaintracker.ChainTracker
			if s.mem != nil && s.mem.Chain() != nil {
				tracker = s.mem.Chain().Tracker()
			}
			ver, vErr := bstack.VerifyBfingerLookupOutputsWithTracker(ctx, identityPubHex, beefs, tracker)
			if vErr != nil {
				lastErr = vErr
				continue
			}
			return ver, h, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("discovery: no verified ls_finger profile found for %s", identityPubHex)
	}
	return nil, "", lastErr
}

// PublishFingerProfileCtx mints and publishes a genuine LightBSV `bfinger` profile transition
// (`bfr\x01` unmined carrier + `bf\x01` mined state token) to `tm_finger` on active Hubs,
// and persists `<dataDir>/handle-recovery.json` (mode 0600) for emergency rotation/retirement.
func (s *Service) PublishFingerProfileCtx(ctx context.Context, fields map[string]string) (*bstack.BfingerPublishResult, error) {
	if s == nil || s.mem == nil || s.mem.Chain() == nil || s.mem.Chain().WalletInterface() == nil {
		return nil, errors.New("discovery: chain wallet required to publish bfinger profile")
	}
	prod, err := s.ensureFingerProducer()
	if err != nil {
		return nil, err
	}
	res, err := prod.PublishProfile(ctx, fields)
	if err != nil {
		return nil, err
	}
	s.persistHandleRecoveryKitBestEffort(prod)
	return res, nil
}

func (s *Service) persistHandleRecoveryKitBestEffort(prod *bstack.BfingerProducer) {
	if s == nil || s.mem == nil || s.mem.Chain() == nil || prod == nil {
		return
	}
	dir := strings.TrimSpace(s.mem.Chain().DataDir())
	if dir == "" {
		return
	}
	kit, err := prod.ExportRecoveryKit()
	if err != nil || kit == nil {
		return
	}
	raw, err := json.MarshalIndent(kit, "", "  ")
	if err != nil {
		return
	}
	p := filepath.Join(dir, "handle-recovery.json")
	if os.WriteFile(p, raw, 0o600) == nil {
		_ = core.HardenSecretFileACL(p)
	}
}

// ExportHandleRecoveryKit returns the emergency `bfinger` witness & state-token recovery bundle.
func (s *Service) ExportHandleRecoveryKit() (*bstack.BfingerRecoveryKit, error) {
	if s == nil || s.mem == nil || s.mem.Chain() == nil {
		return nil, errors.New("discovery: chain port unavailable")
	}
	prod, err := s.ensureFingerProducer()
	if err != nil {
		return nil, err
	}
	kit, err := prod.ExportRecoveryKit()
	if err == nil {
		s.persistHandleRecoveryKitBestEffort(prod)
	}
	return kit, err
}

// RotateHandleIdentityCtx publishes a signed `BfingerKindRotate` (`Kind=3`) transition binding `successorPubHex`
// on `tm_finger` and updates the local `knownkeys` TOFU pin if applicable.
func (s *Service) RotateHandleIdentityCtx(ctx context.Context, successorPubHex string, fields map[string]string) (*bstack.BfingerPublishResult, error) {
	if s == nil || s.mem == nil || s.mem.Chain() == nil {
		return nil, errors.New("discovery: chain port unavailable")
	}
	prod, err := s.ensureFingerProducer()
	if err != nil {
		return nil, err
	}
	res, err := prod.RotateIdentity(ctx, successorPubHex, fields)
	if err != nil {
		return nil, err
	}
	s.persistHandleRecoveryKitBestEffort(prod)
	s.mu.RLock()
	lh := s.localHandle
	loff := s.localBboxOffice
	s.mu.RUnlock()
	if lh != "" {
		_ = s.RotateHandlePin(lh, successorPubHex, loff)
	}
	return res, nil
}

// RetireHandleCtx publishes a terminal `BfingerKindRetire` (`Kind=4`) transition on `tm_finger`.
func (s *Service) RetireHandleCtx(ctx context.Context, reason string) (*bstack.BfingerPublishResult, error) {
	if s == nil || s.mem == nil || s.mem.Chain() == nil {
		return nil, errors.New("discovery: chain port unavailable")
	}
	prod, err := s.ensureFingerProducer()
	if err != nil {
		return nil, err
	}
	res, err := prod.RetireProfile(ctx, reason)
	if err == nil {
		s.persistHandleRecoveryKitBestEffort(prod)
	}
	return res, err
}

// KillHandleCarriersCtx executes the L1 `bf\x02` / `nk\x02` carrier kill-switch by sweeping all unspent
// carrier funding slots back to the wallet's own `FundAddress()`, invalidating unmined carriers on L1.
func (s *Service) KillHandleCarriersCtx(ctx context.Context) (*nwallet.SweepResult, error) {
	if s == nil || s.mem == nil || s.mem.Chain() == nil {
		return nil, errors.New("discovery: chain port unavailable")
	}
	selfAddr, err := s.mem.Chain().FundAddress()
	if err != nil || selfAddr == "" {
		return nil, fmt.Errorf("discovery: resolve self FundAddress: %w", err)
	}
	return s.mem.Chain().Sweep(ctx, nwallet.SweepArgs{
		ToAddress:       selfAddr,
		Description:     "emergency L1 carrier slot revocation (bf\\x02 / nk\\x02 kill-switch)",
		OverrideGuard:   true,
		IncludeCarriers: true,
		RevokeCarriers:  true,
	})
}

// RotateHandlePinVerified verifies on `ls_finger` that `oldPubHex` published a valid `BfingerKindRotate`
// naming `newPubHex` as `Successor` before rotating the `bcommon/knownkeys` TOFU pin.
func (s *Service) RotateHandlePinVerified(ctx context.Context, acct, oldPubHex, newPubHex, messagebox string) error {
	ver, _, err := s.LookupFingerProfileCtx(ctx, oldPubHex)
	if err != nil || ver == nil || ver.Record == nil {
		return fmt.Errorf("discovery: cannot verify bfinger KindRotate for %s: %w", oldPubHex, err)
	}
	if ver.Record.Kind != bstack.BfingerKindRotate || ver.Record.Successor == nil {
		return fmt.Errorf("discovery: bfinger profile for %s is kind=%d, not KindRotate", oldPubHex, ver.Record.Kind)
	}
	gotSucc := strings.ToLower(hex.EncodeToString(ver.Record.Successor[:]))
	if !strings.EqualFold(gotSucc, strings.TrimSpace(newPubHex)) {
		return fmt.Errorf("discovery: bfinger KindRotate successor %s != requested %s", gotSucc, newPubHex)
	}
	return s.RotateHandlePin(acct, newPubHex, messagebox)
}

func (s *Service) ensureFingerProducer() (*bstack.BfingerProducer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fingerProd != nil {
		return s.fingerProd, nil
	}
	port := s.mem.Chain()
	prod, err := bstack.NewBfingerProducer(bstack.BfingerProducerConfig{
		IdentityPubHex: port.IdentityPubHex(),
		Wallet:         port.WalletInterface(),
		FundTree: func(ctx context.Context, fundLock *script.Script, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			if count <= 0 {
				count = bstack.DefaultBfingerTreeWidth
			}
			outs := bstack.BuildCarrierTreeOutputs(fundLock, count, bstack.DefaultBfingerFundSats)
			spec := &nwallet.OutputTagSpec{
				Basket:             nwallet.BasketCarriers,
				Tags:               []string{"bfinger", "slot"},
				CustomInstructions: fmt.Sprintf(`{"v":1,"kind":"bfinger-slot","width":%d}`, count),
				ApplyToAll:         true,
			}
			tx, _, feeSats, spendSats, fErr := port.BuildFundedTxWithBasket(ctx, outs, "nektar bfinger funding tree", []string{"bfinger", "profile"}, spec)
			if fErr != nil {
				return nil, nil, 0, fErr
			}
			if _, fErr = port.Broadcast(ctx, tx, feeSats, spendSats); fErr != nil {
				return nil, nil, 0, fErr
			}
			var height uint32
			if tx.MerklePath != nil {
				height = tx.MerklePath.BlockHeight
			}
			return tx, tx.MerklePath, height, nil
		},
		FundAndSettleToken: func(
			ctx context.Context,
			prevTx *transaction.Transaction,
			prevVout uint32,
			tokenLock *script.Script,
			unlocker transaction.UnlockingScriptTemplate,
		) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
			tokOut := []*transaction.TransactionOutput{{Satoshis: 1, LockingScript: tokenLock}}
			if prevTx == nil {
				tx, _, feeSats, spendSats, bErr := port.BuildFundedTxWithBasket(ctx, tokOut, "nektar bfinger profile token", []string{"bfinger", "profile"}, nil)
				if bErr != nil {
					return nil, nil, 0, bErr
				}
				if _, brErr := port.Broadcast(ctx, tx, feeSats, spendSats); brErr != nil {
					return nil, nil, 0, brErr
				}
				var height uint32
				if tx.MerklePath != nil {
					height = tx.MerklePath.BlockHeight
				}
				return tx, tx.MerklePath, height, nil
			}
			prevBEEF, _ := prevTx.AtomicBEEF(false)
			cRes, cErr := port.BuildCovenantSpendTx(ctx, chain.CovenantSpendRequest{
				InputTx:               prevTx,
				InputBEEF:             prevBEEF,
				InputVout:             prevVout,
				Outputs:               tokOut,
				UnlockingScriptLength: 108,
				FuelFromWallet:        true,
				Description:           "nektar bfinger profile update",
				Labels:                []string{"bfinger", "profile"},
				BuildUnlock: func(tx *transaction.Transaction, _ []byte, _ uint64) (*script.Script, error) {
					return unlocker.Sign(tx, 0)
				},
			})
			if cErr != nil {
				return nil, nil, 0, cErr
			}
			if !cRes.AlreadyBroadcast {
				if _, brErr := port.Broadcast(ctx, cRes.Tx, cRes.FeeSats, cRes.SpendSats); brErr != nil {
					return nil, nil, 0, brErr
				}
			}
			var height uint32
			if cRes.Tx.MerklePath != nil {
				height = cRes.Tx.MerklePath.BlockHeight
			}
			return cRes.Tx, cRes.Tx.MerklePath, height, nil
		},
		SettleToken: func(ctx context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
			var inSats, outSats uint64
			for _, in := range tx.Inputs {
				if src := in.SourceTxOutput(); src != nil {
					inSats += src.Satoshis
				}
			}
			for _, out := range tx.Outputs {
				if out != nil {
					outSats += out.Satoshis
				}
			}
			var feeSats uint64
			if inSats > outSats {
				feeSats = inSats - outSats
			}
			if _, bErr := port.Broadcast(ctx, tx, feeSats, inSats); bErr != nil {
				return nil, 0, bErr
			}
			var height uint32
			if tx.MerklePath != nil {
				height = tx.MerklePath.BlockHeight
			}
			return tx.MerklePath, height, nil
		},
		ResolvePrevTx: func(ctx context.Context, prevTx *transaction.Transaction) error {
			if prevTx == nil {
				return nil
			}
			txid := prevTx.TxID().String()
			if _, _, mp, _, sErr := port.TxBroadcastStatus(ctx, txid); sErr == nil && mp != nil {
				prevTx.MerklePath = mp
				return nil
			}
			if wTx := port.Tx(txid); wTx != nil {
				if wTx.MerklePath != nil {
					prevTx.MerklePath = wTx.MerklePath
					return nil
				}
				for i := range prevTx.Inputs {
					if i < len(wTx.Inputs) && prevTx.Inputs[i].SourceTransaction == nil {
						prevTx.Inputs[i].SourceTransaction = wTx.Inputs[i].SourceTransaction
					}
				}
			}
			return nil
		},
		LookupProof: func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, bool) {
			return port.Proof(ctx, txid)
		},
		VerifyRoot: func(ctx context.Context, root *chainhash.Hash, height uint32) bool {
			if port.Tracker() == nil || root == nil {
				return true
			}
			ok, err := port.Tracker().IsValidRootForHeight(ctx, root, height)
			return err == nil && ok
		},
		PublishTopic: func(ctx context.Context, topic string, rawBEEF []byte) error {
			hosts := s.ActiveHosts()
			if len(hosts) == 0 {
				return nil
			}
			_, err := s.SubmitTopicBEEF(ctx, "bfinger", hosts, rawBEEF, []string{topic})
			return err
		},
		LoadState: func() (bstack.PersistedBfingerState, bool) {
			if s.mem.DB() == nil {
				return bstack.PersistedBfingerState{}, false
			}
			var st bstack.PersistedBfingerState
			ok, err := s.mem.DB().GetJSON(bfingerStateStoreKey, &st)
			return st, err == nil && ok
		},
		SaveState: func(st bstack.PersistedBfingerState) error {
			if s.mem.DB() == nil {
				return nil
			}
			return s.mem.DB().SetJSON(bfingerStateStoreKey, st)
		},
		LoadPostage: func() (bstack.PersistedCarrierTrees, bool) {
			if s.mem.DB() == nil {
				return bstack.PersistedCarrierTrees{}, false
			}
			var pt bstack.PersistedCarrierTrees
			ok, err := s.mem.DB().GetJSON(bfingerTreesStoreKey, &pt)
			return pt, err == nil && ok
		},
		SavePostage: func(pt bstack.PersistedCarrierTrees) error {
			if s.mem.DB() == nil {
				return nil
			}
			return s.mem.DB().SetJSON(bfingerTreesStoreKey, pt)
		},
	})
	if err != nil {
		return nil, err
	}
	s.fingerProd = prod
	return prod, nil
}

// enrichPeerFromFingerOverlay queries Lightweb's `ls_finger` (`{ identityKey: "<66-hex>" }`) via
// bcommon/lookup.Query + bcommon/hostset.Client and verifies the joined `bfinger` state token & carrier.
func (s *Service) enrichPeerFromFingerOverlay(ctx context.Context, p *PeerInfo) bool {
	if s == nil || p == nil || len(strings.TrimSpace(p.Pub)) != 66 {
		return false
	}
	ver, hostURL, err := s.LookupFingerProfileCtx(ctx, p.Pub)
	if err != nil || ver == nil {
		return false
	}
	p.Hosts = appendUnique(p.Hosts, hostURL)
	if p.PublicURL == "" && ver.Fields["publicUrl"] != "" {
		p.PublicURL = ver.Fields["publicUrl"]
	}
	if p.BboxOffice == "" && ver.Fields["messagebox"] != "" {
		p.BboxOffice = ver.Fields["messagebox"]
	}
	if p.ClaimedHandle == "" && ver.Fields["handle"] != "" {
		p.ClaimedHandle = ver.Fields["handle"]
	}
	if p.BstoreBucket == "" && ver.Fields["bstoreBucket"] != "" {
		p.BstoreBucket = ver.Fields["bstoreBucket"]
	}
	if len(p.SellDomains) == 0 && ver.Fields["sellDomains"] != "" {
		for d := range strings.SplitSeq(ver.Fields["sellDomains"], ",") {
			if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
				p.SellDomains = appendUnique(p.SellDomains, d)
				p.Domains = appendUnique(p.Domains, d)
			}
		}
	}
	return true
}

// WellKnownHandleHandler returns a standards-compliant BRC-169 `/.well-known/metanet-handles/resolve`
// HTTP handler serving both this node's local handle and signature-verified `dir` peers.
func (s *Service) WellKnownHandleHandler(defaultDomain, defaultBboxOffice string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		handle := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("handle")))
		if handle == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{"code": "bad_request", "message": "handle query parameter required"},
			})
			return
		}
		domain := strings.ToLower(strings.TrimSpace(defaultDomain))
		if r.Host != "" {
			domain = strings.ToLower(strings.TrimSpace(r.Host))
		}
		if domain == "" {
			domain = "nektar.local"
		}
		fullAcct := handle + "@" + domain

		identityKey, messagebox := s.lookupWellKnownHandle(handle, fullAcct)
		if identityKey == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{"code": "not_found", "message": "handle not found"},
			})
			return
		}
		if messagebox == "" {
			messagebox = defaultBboxOffice
		}
		if messagebox == "" {
			messagebox = bstack.NormalizeBboxOffice("default")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metanetHandles": "1.0",
			"handle":         handle,
			"domain":         domain,
			"identityKey":    strings.ToLower(identityKey),
			"messagebox":     messagebox,
			"ttl":            300,
			"revoked":        false,
		})
	}
}

func (s *Service) lookupWellKnownHandle(handle, fullAcct string) (identityKey, messagebox string) {
	if s == nil {
		return "", ""
	}
	s.mu.RLock()
	lh := strings.ToLower(strings.TrimSpace(s.localHandle))
	loff := s.localBboxOffice
	s.mu.RUnlock()
	if lh != "" {
		localBare, localDom, hasAt := strings.Cut(lh, "@")
		_, reqDom, _ := strings.Cut(strings.ToLower(fullAcct), "@")
		if lh == strings.ToLower(fullAcct) || (!hasAt && localBare == handle) || (localDom == reqDom && localBare == handle) {
			return s.AnnouncePubHex(), loff
		}
	}
	// Check durably registered BRC-169 handles (`POST /.well-known/metanet-handles/register`) for this exact domain.
	if reg, ok := s.LookupRegisteredHandle(strings.ToLower(fullAcct)); ok && reg.IdentityPubHex != "" {
		return reg.IdentityPubHex, reg.Messagebox
	}
	// Only answer for handles explicitly verified/pinned under THIS exact domain (never foreign dir claims).
	if pin, ok := s.GetHandlePin(strings.ToLower(fullAcct)); ok && pin.IdentityPubHex != "" {
		return pin.IdentityPubHex, pin.Messagebox
	}
	return "", ""
}

// GenerateDomainDocs builds ready-to-serve Tier-2 sovereign domain artifacts (`/manifest.json` +
// `/.well-known/metanet-handles/resolve` + `bdns`/`bweb` overlay guidance) for `nektar domain-docs`.
func GenerateDomainDocs(domain, handle, identityPubHex, hubURL, bboxOffice string) (DomainDocsBundle, error) {
	acct, err := resolve.ParseAcct(strings.TrimSpace(handle) + "@" + strings.TrimSpace(domain))
	if err != nil {
		return DomainDocsBundle{}, err
	}
	if _, _, kErr := core.ParseStrictCompressedPubKey(strings.TrimSpace(identityPubHex)); kErr != nil {
		return DomainDocsBundle{}, fmt.Errorf("invalid compressed identityPubHex: %w", kErr)
	}
	pubHex := strings.ToLower(strings.TrimSpace(identityPubHex))
	cleanHub := normalizeHostURL(hubURL)
	if cleanHub == "" {
		cleanHub = "https://overlay." + acct.Domain
	}
	office := bstack.NormalizeBboxOffice(bboxOffice)

	manifestDoc := map[string]any{
		"bsv": "0.1",
		"metanet": map[string]any{
			"overlays": map[string]string{
				bstack.LookupService:  cleanHub,
				fingermod.LookupName:  cleanHub,
				"ls_bbox":             cleanHub,
				"ls_bstore":           cleanHub,
				"ls_bsecret":          cleanHub,
				"ls_borg":             cleanHub,
				"ls_bweb":             cleanHub,
				zonerec.LookupService: cleanHub,
				"tm_finger":           cleanHub,
				"tm_bbox_" + office:   cleanHub,
			},
			"handles": map[string]any{
				"version":    "1.0",
				"resolve":    "https://" + acct.Domain + "/.well-known/metanet-handles/resolve",
				"messagebox": office,
			},
			"trust": map[string]string{
				"name":      "Nektar Sovereign Agent (" + acct.String() + ")",
				"publicKey": pubHex,
			},
		},
	}
	manifestBytes, err := json.MarshalIndent(manifestDoc, "", "  ")
	if err != nil {
		return DomainDocsBundle{}, err
	}
	if _, pErr := resolve.ParseManifest(manifestBytes); pErr != nil {
		return DomainDocsBundle{}, fmt.Errorf("validate generated manifest.json: %w", pErr)
	}

	wellKnownDoc := map[string]any{
		"metanetHandles": "1.0",
		"handle":         acct.Handle,
		"domain":         acct.Domain,
		"identityKey":    pubHex,
		"messagebox":     office,
		"ttl":            300,
		"revoked":        false,
	}
	wellKnownBytes, err := json.MarshalIndent(wellKnownDoc, "", "  ")
	if err != nil {
		return DomainDocsBundle{}, err
	}

	return DomainDocsBundle{
		Domain:            acct.Domain,
		Handle:            acct.Handle,
		Acct:              acct.String(),
		IdentityPubHex:    pubHex,
		HubURL:            cleanHub,
		BboxOffice:        office,
		ManifestPath:      "/manifest.json",
		ManifestJSON:      manifestBytes,
		WellKnownPath:     "/.well-known/metanet-handles/resolve?handle=" + acct.Handle,
		WellKnownJSON:     wellKnownBytes,
		BdnsLookupService: zonerec.LookupService,
		SetupInstructions: []string{
			fmt.Sprintf("1. Publish a sovereign bdns zone (`bdns create -domain %s`) and bind `_handle.%s TXT \"v=nkt1 pub=%s box=%s hub=%s\"`", acct.Domain, acct.Handle, pubHex, office, cleanHub),
			fmt.Sprintf("2. Optional competing web portal: bind `_bweb.%s TXT \"v=bweb1 site=<site-id>\"` via `bdns bind` and guard protected names with `bdns guard set`", acct.Domain),
			fmt.Sprintf("3. Legacy HTTPS bridge: serve manifestJson at https://%s/manifest.json and wellKnownJson at https://%s/.well-known/metanet-handles/resolve?handle=%s", acct.Domain, acct.Domain, acct.Handle),
		},
	}, nil
}
