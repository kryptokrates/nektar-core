package bstack

import (
	"context"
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

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/sysutil"
	"github.com/lightwebinc/bcommon/keyref"
	"github.com/lightwebinc/bcommon/knownkeys"
	"github.com/lightwebinc/bcommon/resolve"
)

// ResolvedKeyRef holds the canonical 66-hex secp256k1 identity key and optional
// handle/office routing resolved at the client edge via `github.com/lightwebinc/bcommon/keyref`.
type ResolvedKeyRef struct {
	PubHex     string `json:"pubHex"`
	Input      string `json:"input"`
	Acct       string `json:"acct,omitempty"`
	Alias      string `json:"alias,omitempty"`
	HostURL    string `json:"hostUrl,omitempty"`
	BboxOffice string `json:"bboxOffice,omitempty"`
	Via        string `json:"via"` // keyref.ViaKey | keyref.ViaPin | keyref.ViaDomain
}

// EdgeKeyRefOptions configures standalone client-edge keyref resolution (CLI / nektar-memory / MCP).
type EdgeKeyRefOptions struct {
	Network       string
	DataDir       string
	AliasesPath   string
	KnownKeysPath string
	AlwaysAsk     bool
	PinOnDomain   bool
	HTTPClient    *http.Client
}

// ParseAgentURI parses Tier-3 direct zero-DNS URIs (`nektar://pub/<66-hex>@<host>[?office=...]` or `<66-hex>@<host>`).
//
//nolint:revive // exported signature preserved for API compatibility
func ParseAgentURI(raw string) (pubHex, hostBaseURL, bboxOffice string, isURI bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(trimmed), "nektar://pub/") {
		return parseNektarPubURI(trimmed[len("nektar://pub/"):])
	}
	pubPart, hostPart, ok := strings.Cut(trimmed, "@")
	if ok && len(strings.TrimSpace(pubPart)) == 66 && strings.TrimSpace(hostPart) != "" {
		if _, _, pErr := core.ParseStrictCompressedPubKey(strings.TrimSpace(pubPart)); pErr == nil {
			hostURL := NormalizeDirectHost(hostPart)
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
	hostURL := NormalizeDirectHost(hostPart)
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

// NormalizeDirectHost canonicalizes a direct host or URL for Tier-3 URI and handle resolution.
func NormalizeDirectHost(rawHost string) string {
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
	u, err := url.Parse(h)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	u.RawQuery, u.Fragment = "", ""
	return strings.TrimRight(u.String(), "/")
}

// DefaultAliasesPaths returns candidate LightBSV/Metanet alias file locations in precedence order.
func DefaultAliasesPaths(dataDir string) []string {
	var out []string
	if env := strings.TrimSpace(os.Getenv("NEKTAR_ALIASES_PATH")); env != "" {
		out = append(out, env)
	}
	if d := strings.TrimSpace(dataDir); d != "" {
		out = append(out, filepath.Join(d, "aliases"))
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		out = append(out, filepath.Join(cfgDir, "metanet", "aliases"))
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		out = append(out, filepath.Join(home, ".config", "metanet", "aliases"))
	}
	return dedupeEdgePaths(out)
}

func defaultKnownKeysPaths(dataDir, network string) []string {
	var out []string
	if env := strings.TrimSpace(os.Getenv("NEKTAR_KNOWN_KEYS_PATH")); env != "" {
		out = append(out, env)
	}
	if d := strings.TrimSpace(dataDir); d != "" {
		out = append(out, filepath.Join(d, "known_keys"))
	}
	if network != "memory" {
		if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
			out = append(out, filepath.Join(cfgDir, "metanet", "known_keys"))
		}
	}
	return dedupeEdgePaths(out)
}

func dedupeEdgePaths(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, p := range in {
		clean := filepath.Clean(strings.TrimSpace(p))
		if clean == "" || clean == "." || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out
}

// LoadKnownKeysFileCompat loads a `bcommon/knownkeys` file, handling Windows NTFS 0666 stat semantics safely.
func LoadKnownKeysFileCompat(path string) ([]knownkeys.Record, error) {
	recs, err := knownkeys.Load(filepath.Clean(path))
	if err != nil && runtime.GOOS == "windows" && errors.Is(err, knownkeys.ErrPermissions) {
		f, oErr := os.Open(filepath.Clean(path))
		if oErr != nil {
			return nil, oErr
		}
		defer func() { _ = f.Close() }()
		return knownkeys.Parse(f)
	}
	return recs, err
}

// LoadEdgeAliases loads and merges contact aliases via upstream `bcommon/keyref.Aliases`.
func LoadEdgeAliases(paths ...string) (map[string]string, error) {
	merged := make(map[string]string)
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		f, err := os.Open(filepath.Clean(p))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		m, parseErr := keyref.Aliases(f)
		_ = f.Close()
		if parseErr != nil {
			return nil, fmt.Errorf("%s: %w", p, parseErr)
		}
		for k, v := range m {
			if _, exists := merged[k]; !exists {
				merged[k] = v
			}
		}
	}
	return merged, nil
}

func loadEdgeKnownKeys(paths ...string) []knownkeys.Record {
	var recs []knownkeys.Record
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		diskRecs, err := LoadKnownKeysFileCompat(p)
		if err != nil || len(diskRecs) == 0 {
			continue
		}
		for _, dr := range diskRecs {
			if _, exists := knownkeys.ActiveFor(recs, dr.Address); !exists {
				recs = append(recs, dr)
			}
		}
	}
	return recs
}

// ResolveEdgeKeyRef resolves a raw 66-hex pubkey, a local alias, a `nektar://pub/<key>@<host>` URI,
// a TOFU-pinned `handle@domain`, or a live sovereign domain (`bcommon/keyref`) at the client edge.
func ResolveEdgeKeyRef(ctx context.Context, raw string, opts EdgeKeyRefOptions) (*ResolvedKeyRef, error) {
	q := strings.TrimSpace(raw)
	if q == "" {
		return nil, keyref.ErrRef
	}
	if pubHex, hostURL, office, isURI, uErr := ParseAgentURI(q); isURI {
		if uErr != nil {
			return nil, uErr
		}
		return &ResolvedKeyRef{
			PubHex: pubHex, Input: q, HostURL: hostURL,
			BboxOffice: firstNonEmptyEdgeOffice(office), Via: keyref.ViaKey,
		}, nil
	}

	aliasPaths := DefaultAliasesPaths(opts.DataDir)
	if strings.TrimSpace(opts.AliasesPath) != "" {
		aliasPaths = append([]string{opts.AliasesPath}, aliasPaths...)
	}
	aliases, err := LoadEdgeAliases(aliasPaths...)
	if err != nil {
		return nil, err
	}
	kkPaths := defaultKnownKeysPaths(opts.DataDir, opts.Network)
	if strings.TrimSpace(opts.KnownKeysPath) != "" {
		kkPaths = append([]string{opts.KnownKeysPath}, kkPaths...)
	}
	pins := loadEdgeKnownKeys(kkPaths...)

	candidate := strings.TrimPrefix(strings.TrimPrefix(q, "acct:"), "@")
	directRef, usedAlias, nextCandidate := tryResolveAliasShortcut(q, candidate, aliases)
	if directRef != nil {
		return directRef, nil
	}
	candidate = nextCandidate
	firstPinPath := ""
	if len(kkPaths) > 0 {
		firstPinPath = kkPaths[0]
	}
	if strings.Contains(candidate, "@") && strings.Contains(candidate, ":") {
		return resolveLoopbackPortHandle(ctx, loopbackHandleQuery{
			origInput: q, usedAlias: usedAlias, candidate: candidate, pinPath: firstPinPath,
		}, pins, opts)
	}

	hc := opts.HTTPClient
	if hc == nil && sysutil.AllowPrivateOutboundForNetwork(opts.Network) {
		hc = &http.Client{Timeout: 8 * time.Second}
	}
	var lastMessagebox, lastHost string
	baseDomain := keyref.Domain(hc)
	res := &keyref.Resolver{
		Aliases:   aliases,
		Pins:      pins,
		AlwaysAsk: opts.AlwaysAsk,
		Names: func(nCtx context.Context, a resolve.Acct) (*resolve.Handle, error) {
			h, dErr := baseDomain(nCtx, a)
			if dErr != nil {
				return nil, dErr
			}
			if h != nil {
				lastMessagebox = h.Messagebox
				lastHost = "https://" + a.Domain
			}
			return h, nil
		},
	}
	resolved, err := res.Resolve(ctx, candidate)
	if err != nil {
		return nil, err
	}
	out := &ResolvedKeyRef{
		PubHex:     strings.ToLower(resolved.Hex()),
		Input:      q,
		Alias:      usedAlias,
		HostURL:    lastHost,
		BboxOffice: firstNonEmptyEdgeOffice(lastMessagebox),
		Via:        resolved.Via,
	}
	if resolved.Ref.Kind == keyref.Alias && out.Alias == "" {
		out.Alias = resolved.Ref.Alias
	}
	if resolved.Acct != nil {
		out.Acct = resolved.Acct.String()
		if opts.PinOnDomain && resolved.Via == keyref.ViaDomain && len(kkPaths) > 0 {
			_ = persistEdgePin(kkPaths[0], pins, out.Acct, out.PubHex)
		}
	}
	return out, nil
}

type loopbackHandleQuery struct {
	origInput string
	usedAlias string
	candidate string
	pinPath   string
}

func tryResolveAliasShortcut(origInput, candidate string, aliases map[string]string) (*ResolvedKeyRef, string, string) {
	if strings.Contains(candidate, "@") || len(candidate) == 66 {
		return nil, "", candidate
	}
	mapped, ok := aliases[strings.ToLower(candidate)]
	if !ok {
		return nil, "", candidate
	}
	usedAlias := strings.ToLower(candidate)
	if pubHex, hostURL, office, isURI, uErr := ParseAgentURI(mapped); isURI && uErr == nil {
		return &ResolvedKeyRef{
			PubHex: pubHex, Input: origInput, Alias: usedAlias, HostURL: hostURL,
			BboxOffice: firstNonEmptyEdgeOffice(office), Via: keyref.ViaKey,
		}, usedAlias, candidate
	}
	if strings.Contains(mapped, ":") && strings.Contains(mapped, "@") {
		return nil, usedAlias, mapped
	}
	return nil, usedAlias, candidate
}

func resolveLoopbackPortHandle(
	ctx context.Context,
	q loopbackHandleQuery,
	pins []knownkeys.Record,
	opts EdgeKeyRefOptions,
) (*ResolvedKeyRef, error) {
	h, rhs, ok := strings.Cut(q.candidate, "@")
	if !ok || strings.TrimSpace(h) == "" || strings.TrimSpace(rhs) == "" {
		return nil, keyref.ErrRef
	}
	h = strings.ToLower(strings.TrimSpace(h))
	orig := NormalizeDirectHost(rhs)
	if orig == "" {
		return nil, keyref.ErrRef
	}
	u, err := url.Parse(orig)
	if err != nil || u.Host == "" {
		return nil, keyref.ErrRef
	}
	acctStr := h + "@" + strings.ToLower(u.Host)
	if active, pinned := knownkeys.ActiveFor(pins, acctStr); pinned && !opts.AlwaysAsk {
		return &ResolvedKeyRef{
			PubHex: strings.ToLower(active.KeyHex), Input: q.origInput, Acct: acctStr,
			Alias: q.usedAlias, HostURL: orig, BboxOffice: firstNonEmptyEdgeOffice(""), Via: keyref.ViaPin,
		}, nil
	}
	if _, vErr := sysutil.ValidateOutboundURL(orig, sysutil.SafeHTTPOpts{
		AllowPrivate: sysutil.AllowPrivateOutboundForNetwork(opts.Network),
		RequireHTTPS: opts.Network == "main",
	}); vErr != nil {
		return nil, vErr
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 6 * time.Second}
	}
	reqURL := strings.TrimRight(orig, "/") + "/.well-known/metanet-handles/resolve?handle=" + url.QueryEscape(h)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req) //nolint:gosec // G704: validated by ValidateOutboundURL above
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("keyref: resolve %s HTTP %d", acctStr, resp.StatusCode)
	}
	var doc struct {
		Handle      string `json:"handle"`
		Domain      string `json:"domain"`
		IdentityKey string `json:"identityKey"`
		Messagebox  string `json:"messagebox"`
		Revoked     bool   `json:"revoked"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if doc.Revoked {
		return nil, resolve.ErrRevoked
	}
	if !strings.EqualFold(doc.Handle, h) || !strings.EqualFold(doc.Domain, u.Host) {
		return nil, fmt.Errorf("keyref: BRC-169 echo mismatch for %s", acctStr)
	}
	if _, _, kErr := core.ParseStrictCompressedPubKey(doc.IdentityKey); kErr != nil {
		return nil, kErr
	}
	pubHex := strings.ToLower(strings.TrimSpace(doc.IdentityKey))
	if active, pinned := knownkeys.ActiveFor(pins, acctStr); pinned && !strings.EqualFold(active.KeyHex, pubHex) {
		return nil, fmt.Errorf("%w: %s", keyref.ErrPinMismatch, acctStr)
	}
	if opts.PinOnDomain && q.pinPath != "" {
		_ = persistEdgePin(q.pinPath, pins, acctStr, pubHex)
	}
	return &ResolvedKeyRef{
		PubHex: pubHex, Input: q.origInput, Acct: acctStr, Alias: q.usedAlias,
		HostURL: orig, BboxOffice: firstNonEmptyEdgeOffice(doc.Messagebox), Via: keyref.ViaDomain,
	}, nil
}

func persistEdgePin(path string, recs []knownkeys.Record, acct, pubHex string) error {
	_, pubBytes, err := core.ParseStrictCompressedPubKey(pubHex)
	if err != nil {
		return err
	}
	var seq uint64
	if active, ok := knownkeys.ActiveFor(recs, acct); ok {
		seq = active.Seq
	}
	updated, err := knownkeys.Pin(recs, acct, pubHex, seq, knownkeys.Fingerprint(pubBytes), time.Now().UTC())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := knownkeys.Save(path, "# nektar known_keys v1", updated); err != nil {
		return err
	}
	return sysutil.HardenSecretFileACL(path)
}

func firstNonEmptyEdgeOffice(office string) string {
	if strings.TrimSpace(office) != "" {
		return NormalizeBboxOffice(office)
	}
	return NormalizeBboxOffice("default")
}
