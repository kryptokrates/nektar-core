package guard

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	bdenylist "github.com/lightwebinc/bcommon/denylist"
	bguard "github.com/lightwebinc/bcommon/guard"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	DefaultTakedownPolicyURL = "https://nektar.run/legal/takedown"
	DefaultAbuseContact      = "abuse@nektar.run"
)

// DenyKind enumerates canonical operator denylist / tombstone target namespaces
// aligned with LightBSV `bweb` (`site:`, `root:`, `sha256:`, `owner:`/`pubkey:`, `host:`, `h:`)
// plus Nektar overlay & handle namespaces (`txid:`, `handle:`).
const (
	DenyKindTxID   = "txid"
	DenyKindSHA256 = "sha256"
	DenyKindRoot   = "root"
	DenyKindSite   = "site"
	DenyKindPubKey = "pubkey"
	DenyKindOrigin = "origin"
	DenyKindDomain = "domain"
	DenyKindHandle = "handle"
	DenyKindHost   = "host"
	DenyKindBlind  = "h"
)

// DenyRule represents one parsed line in an operator `deny.txt` file.
type DenyRule struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// DenyList is a hot-reloading, mtime-cached local operator denylist & tombstoning guard
// for EU DSA / DMCA / illegal-content takedowns across Hub, ls_nektar, bstore, bweb, and daemon packs.
type DenyList struct {
	mu          sync.RWMutex
	path        string
	policyURL   string
	contact     string
	lastModNano int64
	lastSize    int64
	lastCheck   time.Time
	exact       map[string]string // canonical "kind:val" -> reason
	blind       map[string]string // sha256("kind:val") hex -> reason
}

// NewDenyList creates a DenyList backed by optional file path (hot-reloaded on mtime/size changes).
func NewDenyList(path, policyURL, contact string) *DenyList {
	pURL := strings.TrimSpace(policyURL)
	if pURL == "" {
		pURL = strings.TrimSpace(os.Getenv("NEKTAR_TAKEDOWN_POLICY_URL"))
	}
	if pURL == "" {
		pURL = DefaultTakedownPolicyURL
	}
	ab := strings.TrimSpace(contact)
	if ab == "" {
		ab = strings.TrimSpace(os.Getenv("NEKTAR_ABUSE_CONTACT"))
	}
	if ab == "" {
		ab = DefaultAbuseContact
	}
	dl := &DenyList{
		path:      strings.TrimSpace(path),
		policyURL: pURL,
		contact:   ab,
		exact:     make(map[string]string),
		blind:     make(map[string]string),
	}
	_ = dl.ReloadForce()
	return dl
}

// NewDenyListFromEnv constructs a DenyList using NEKTAR_DENY_FILE (or `<defaultDir>/deny.txt` when defaultDir != "").
func NewDenyListFromEnv(defaultDir string) *DenyList {
	p := strings.TrimSpace(os.Getenv("NEKTAR_DENY_FILE"))
	if p == "" && strings.TrimSpace(defaultDir) != "" {
		p = filepath.Join(defaultDir, "deny.txt")
	}
	return NewDenyList(p, "", "")
}

// Path returns the backing deny file path (if configured).
func (d *DenyList) Path() string {
	if d == nil {
		return ""
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.path
}

// PolicyURL returns the RFC 7725 takedown policy URL.
func (d *DenyList) PolicyURL() string {
	if d == nil || d.policyURL == "" {
		return DefaultTakedownPolicyURL
	}
	return d.policyURL
}

// Contact returns the operator abuse desk contact string.
func (d *DenyList) Contact() string {
	if d == nil || d.contact == "" {
		return DefaultAbuseContact
	}
	return d.contact
}

// NormalizeDenyEntry canonicalizes `kind:value` (mapping `owner:` -> `pubkey:`, lowercasing hex/hosts/handles).
func NormalizeDenyEntry(raw string) (kind, val, canonical string, err error) {
	s := strings.TrimSpace(raw)
	k, v, ok := strings.Cut(s, ":")
	if !ok {
		return "", "", "", errors.New("denylist: entry must have format <kind>:<value>")
	}
	k = strings.ToLower(strings.TrimSpace(k))
	v = strings.ToLower(strings.TrimSpace(v))
	if k == "owner" || k == "key" {
		k = DenyKindPubKey
	}
	switch k {
	case DenyKindTxID, DenyKindSHA256, DenyKindRoot, DenyKindSite, DenyKindOrigin, DenyKindBlind:
		if len(v) != 64 {
			return "", "", "", fmt.Errorf("denylist: %s requires 64-char hex value", k)
		}
		if _, dErr := hex.DecodeString(v); dErr != nil {
			return "", "", "", fmt.Errorf("denylist: invalid hex for %s: %w", k, dErr)
		}
	case DenyKindPubKey:
		if len(v) != 66 {
			return "", "", "", errors.New("denylist: pubkey requires 66-char compressed pubkey hex")
		}
		if _, pErr := bguard.ParsePubKeyHex(v); pErr != nil {
			return "", "", "", fmt.Errorf("denylist: invalid secp256k1 compressed pubkey: %w", pErr)
		}
	case DenyKindDomain:
		_, normVal, pErr := bdenylist.Parse("domain:" + v)
		if pErr != nil || normVal == "" {
			return "", "", "", fmt.Errorf("denylist: invalid domain %q: %w", v, pErr)
		}
		v = normVal
	case DenyKindHandle, DenyKindHost:
		v = strings.TrimPrefix(v, "@")
		if v == "" {
			return "", "", "", fmt.Errorf("denylist: empty %s value", k)
		}
	default:
		return "", "", "", fmt.Errorf("denylist: unsupported kind %q (supported: txid, sha256, root, site, origin, domain, pubkey, handle, host, h)", k)
	}
	return k, v, k + ":" + v, nil
}

// BlindDenyEntry hashes a canonical `kind:value` entry into `h:<sha256>` so operators can share/store
// takedown lists without distributing plaintext identifiers.
func BlindDenyEntry(raw string) (string, error) {
	k, _, canon, err := NormalizeDenyEntry(raw)
	if err != nil {
		return "", err
	}
	if k == DenyKindBlind {
		return canon, nil
	}
	sum := sha256.Sum256([]byte(canon))
	return DenyKindBlind + ":" + hex.EncodeToString(sum[:]), nil
}

func (d *DenyList) maybeReload() {
	if d == nil || d.path == "" {
		return
	}
	now := time.Now()
	d.mu.RLock()
	recent := now.Sub(d.lastCheck) < 500*time.Millisecond
	p := d.path
	prevMod := d.lastModNano
	prevSize := d.lastSize
	d.mu.RUnlock()
	if recent {
		return
	}
	fi, err := os.Stat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			d.mu.Lock()
			d.lastCheck = now
			if prevMod != 0 || prevSize != 0 {
				clear(d.exact)
				clear(d.blind)
				d.lastModNano = 0
				d.lastSize = 0
			}
			d.mu.Unlock()
		}
		return
	}
	if fi.ModTime().UnixNano() == prevMod && fi.Size() == prevSize {
		d.mu.Lock()
		d.lastCheck = now
		d.mu.Unlock()
		return
	}
	if err := d.ReloadForce(); err != nil {
		// Advance lastCheck on parse/scanner failure so malformed files do not trigger a Stat+Read storm on every request.
		d.mu.Lock()
		d.lastCheck = now
		d.mu.Unlock()
	}
}

// ReloadForce immediately re-parses the backing deny file from disk.
func (d *DenyList) ReloadForce() error {
	if d == nil || d.path == "" {
		return nil
	}
	fi, err := os.Stat(d.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			d.mu.Lock()
			clear(d.exact)
			clear(d.blind)
			d.lastModNano = 0
			d.lastSize = 0
			d.lastCheck = time.Now()
			d.mu.Unlock()
			return nil
		}
		return err
	}
	f, err := os.Open(d.path)
	if err != nil {
		return err
	}
	defer f.Close()

	exact := make(map[string]string)
	blind := make(map[string]string)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entryPart := line
		reason := "unavailable for legal or operator policy reasons"
		if fields := strings.SplitN(line, "\t", 2); len(fields) == 2 {
			entryPart = strings.TrimSpace(fields[0])
			if r := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(fields[1]), "#")); r != "" {
				reason = r
			}
		} else if spIdx := strings.IndexByte(line, ' '); spIdx > 0 {
			entryPart = strings.TrimSpace(line[:spIdx])
			if r := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[spIdx+1:]), "#")); r != "" {
				reason = r
			}
		} else if left, right, hasComment := strings.Cut(line, "#"); hasComment {
			entryPart = strings.TrimSpace(left)
			if r := strings.TrimSpace(right); r != "" {
				reason = r
			}
		}
		k, v, canon, nErr := NormalizeDenyEntry(entryPart)
		if nErr != nil {
			continue
		}
		if k == DenyKindBlind {
			blind[v] = reason
		} else {
			exact[canon] = reason
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	d.exact = exact
	d.blind = blind
	d.lastModNano = fi.ModTime().UnixNano()
	d.lastSize = fi.Size()
	d.lastCheck = time.Now()
	d.mu.Unlock()
	return nil
}

// Check tests whether `(kind, value)` is blocked either directly or via a blinded `h:<sha256>` entry.
func (d *DenyList) Check(kind, value string) (string, bool) {
	if d == nil {
		return "", false
	}
	d.maybeReload()
	k, _, canon, err := NormalizeDenyEntry(kind + ":" + value)
	if err != nil || k == DenyKindBlind {
		return "", false
	}
	var sumHex string
	d.mu.RLock()
	if len(d.exact) == 0 && len(d.blind) == 0 {
		d.mu.RUnlock()
		return "", false
	}
	if reason, ok := d.exact[canon]; ok {
		d.mu.RUnlock()
		return reason, true
	}
	if len(d.blind) > 0 {
		sum := sha256.Sum256([]byte(canon))
		sumHex = hex.EncodeToString(sum[:])
		if reason, ok := d.blind[sumHex]; ok {
			d.mu.RUnlock()
			return reason, true
		}
	}
	// For handles like "alice@nektar.run", also check bare local-part "handle:alice".
	if k == DenyKindHandle {
		if localPart, _, hasAt := strings.Cut(strings.ToLower(strings.TrimSpace(value)), "@"); hasAt && localPart != "" {
			bareCanon := DenyKindHandle + ":" + localPart
			if reason, ok := d.exact[bareCanon]; ok {
				d.mu.RUnlock()
				return reason, true
			}
			if len(d.blind) > 0 {
				bSum := sha256.Sum256([]byte(bareCanon))
				if reason, ok := d.blind[hex.EncodeToString(bSum[:])]; ok {
					d.mu.RUnlock()
					return reason, true
				}
			}
		}
	}
	d.mu.RUnlock()
	return "", false
}

// AddRule appends or updates a rule in memory and atomically persists it to disk (when path != "").
func (d *DenyList) AddRule(rawEntry, reason string, blind bool) (string, error) {
	if d == nil {
		return "", errors.New("denylist: nil instance")
	}
	var stored string
	var err error
	if blind {
		stored, err = BlindDenyEntry(rawEntry)
	} else {
		_, _, stored, err = NormalizeDenyEntry(rawEntry)
	}
	if err != nil {
		return "", err
	}
	cleanReason := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(reason, "\n", " "), "\r", " "))
	if cleanReason == "" {
		cleanReason = "unavailable for legal or operator policy reasons"
	}
	d.mu.Lock()
	if after, ok := strings.CutPrefix(stored, "h:"); ok {
		d.blind[after] = cleanReason
	} else {
		d.exact[stored] = cleanReason
	}
	err = d.persistLocked()
	d.mu.Unlock()
	return stored, err
}

// RemoveRule removes a rule (and its blinded counterpart) in memory and on disk.
func (d *DenyList) RemoveRule(rawEntry string) error {
	if d == nil {
		return nil
	}
	k, v, canon, err := NormalizeDenyEntry(rawEntry)
	if err != nil {
		return err
	}
	d.mu.Lock()
	if k == DenyKindBlind {
		delete(d.blind, v)
	} else {
		delete(d.exact, canon)
		sum := sha256.Sum256([]byte(canon))
		delete(d.blind, hex.EncodeToString(sum[:]))
	}
	pErr := d.persistLocked()
	d.mu.Unlock()
	return pErr
}

func (d *DenyList) persistLocked() error {
	if d.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return err
	}
	var lines []string
	for k, r := range d.exact {
		lines = append(lines, fmt.Sprintf("%s\t%s", k, r))
	}
	for h, r := range d.blind {
		lines = append(lines, fmt.Sprintf("h:%s\t%s", h, r))
	}
	sort.Strings(lines)
	body := "# Nektar operator takedown & tombstone denylist (HTTP 451)\n" + strings.Join(lines, "\n")
	if len(lines) > 0 {
		body += "\n"
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = sysutil.HardenSecretFileACL(tmp)
	if err := os.Rename(tmp, d.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if fi, stErr := os.Stat(d.path); stErr == nil {
		d.lastModNano = fi.ModTime().UnixNano()
		d.lastSize = fi.Size()
		d.lastCheck = time.Now()
	}
	return nil
}

// Rules returns a deterministic sorted snapshot of active denylist rules.
func (d *DenyList) Rules() []DenyRule {
	if d == nil {
		return nil
	}
	d.maybeReload()
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]DenyRule, 0, len(d.exact)+len(d.blind))
	for k, r := range d.exact {
		out = append(out, DenyRule{Entry: k, Reason: r})
	}
	for h, r := range d.blind {
		out = append(out, DenyRule{Entry: "h:" + h, Reason: r})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry < out[j].Entry })
	return out
}

// SnapshotFlatMap projects legacy bare-hex keys (`site`, `root`, `sha256`) alongside prefixed keys for `ServeBwebHostHTTP`.
func (d *DenyList) SnapshotFlatMap() map[string]string {
	if d == nil {
		return nil
	}
	d.maybeReload()
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.exact) == 0 && len(d.blind) == 0 {
		return nil
	}
	out := make(map[string]string, len(d.exact)*2+len(d.blind))
	for k, r := range d.exact {
		out[k] = r
		if _, bare, ok := strings.Cut(k, ":"); ok {
			out[bare] = r
		}
	}
	for h, r := range d.blind {
		out["h:"+h] = r
	}
	return out
}

// WriteHTTP451 writes a compliant RFC 7725 HTTP 451 Unavailable For Legal Reasons JSON response.
func (d *DenyList) WriteHTTP451(w http.ResponseWriter, reason string) {
	pol := d.PolicyURL()
	w.Header().Set("Link", fmt.Sprintf("<%s>; rel=\"blocked-by\"", pol))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if strings.TrimSpace(reason) == "" {
		reason = "unavailable for legal or operator policy reasons"
	}
	w.WriteHeader(http.StatusUnavailableForLegalReasons)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":   "unavailable_for_legal_reasons",
		"status":  http.StatusUnavailableForLegalReasons,
		"reason":  reason,
		"policy":  pol,
		"contact": d.Contact(),
	})
}

// ServeOperatorInfo writes EU DSA / operator takedown desk metadata (`GET /.well-known/nektar/operator`).
func (d *DenyList) ServeOperatorInfo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"takedownPolicyUrl": d.PolicyURL(),
		"abuseContact":      d.Contact(),
		"httpStatus":        http.StatusUnavailableForLegalReasons,
	})
}
