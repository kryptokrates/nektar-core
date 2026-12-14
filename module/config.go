// Package module is the Nektar overlay module in Go: tm_nektar_<net>_<a..p>
// (and any configured tm_nektar_<name>_<10letters> market halls) plus ls_nektar,
// written strictly to bcommon's engine-neutral contract (github.com/lightwebinc/bcommon/module)
// and bcommon/termsroute so that any Go overlay host (including upstream lightwebinc/overlay-engine
// with OVERLAY_MODULES=...,nektar) mounts it with zero engine imports.
package module

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/termsroute"

	"github.com/kryptokrates/nektar-core/bstack"
)

const (
	// Name is the module's name as OVERLAY_MODULES names it.
	Name = "nektar"

	DefaultRetentionDays = 7
	MinRetentionDays     = 1
	DefaultJournalSyncMs = 100
	MaxJournalSyncMs     = 60_000
)

// Classes are the lookup classes as bcommon/termsroute prices them (`live` is always free).
var Classes = []termsroute.PricedClass{
	{Name: bstack.LookupClassLive, Free: true},
	{Name: bstack.LookupClassHistory, Free: false},
	{Name: bstack.LookupClassExport, Free: false},
	{Name: bstack.LookupClassSearch, Free: false},
}

// Config is the module's configuration parsed from NEKTAR_* environment settings.
type Config struct {
	Network       string
	Shards        []string
	Halls         []string
	DynamicTopics []string
	StateDir      string
	RetentionDays int
	MaxBEEF       int
	JournalSync   time.Duration
	Listen        string
	Prices        map[string]uint64
	PayeeKey      *ec.PrivateKey
	HeadersURL    string
	Sessions      termsroute.SessionBound
	Budget        termsroute.BudgetConfig
	Response      termsroute.ResponseBudgetConfig
	Accept        termsroute.AcceptConfig
}

var (
	digitsRE = regexp.MustCompile(`^[0-9]+$`)
	rateRE   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
	payeeRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func integer(name, raw string, def, minVal int) (int, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if !digitsRE.MatchString(v) || err != nil || n > termsroute.MaxSafe || n < int64(minVal) {
		return 0, fmt.Errorf("%s: %q is not an integer of at least %d", name, raw, minVal)
	}
	return int(n), nil
}

func rate(name, raw string, def float64) (float64, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return def, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if !rateRE.MatchString(v) || err != nil || !(f > 0) || f > 1e6 {
		return 0, fmt.Errorf("%s: %q is not a positive number of at most 1000000", name, raw)
	}
	return f, nil
}

// ParseHalls parses NEKTAR_HALLS: optional `<name>_<10letters>` market hall identifiers, once each.
func ParseHalls(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []string
	seen := map[string]bool{}
	for entry := range strings.SplitSeq(raw, ",") {
		hall := strings.TrimSpace(entry)
		if hall == "" {
			continue
		}
		if err := bstack.CheckMarketHall(hall); err != nil {
			return nil, fmt.Errorf("NEKTAR_HALLS: %q is not a valid hall identifier <name>_<10letters>", hall)
		}
		if seen[hall] {
			return nil, fmt.Errorf("NEKTAR_HALLS names %s twice", hall)
		}
		seen[hall] = true
		out = append(out, hall)
	}
	return out, nil
}

// ParseShards parses NEKTAR_LANES: optional BRC-87 shard letters "a".."p", once each (empty => all a..p).
func ParseShards(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return bstack.ParseLaneNibbles(nil), nil
	}
	var out []string
	seen := map[string]bool{}
	for entry := range strings.SplitSeq(raw, ",") {
		s := strings.ToLower(strings.TrimSpace(entry))
		if idx := strings.LastIndex(s, "_"); idx >= 0 && idx+1 < len(s) {
			s = s[idx+1:]
		}
		if len(s) != 1 || s[0] < 'a' || s[0] > 'p' {
			return nil, fmt.Errorf("NEKTAR_LANES: %q is not a BRC-87 shard letter a..p", entry)
		}
		if seen[s] {
			return nil, fmt.Errorf("NEKTAR_LANES names %s twice", s)
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return bstack.ParseLaneNibbles(nil), nil
	}
	return out, nil
}

func resolvePayeeKey(getenv func(string) string) (*ec.PrivateKey, error) {
	k := strings.TrimSpace(getenv("NEKTAR_PAYEE_KEY"))
	if k == "" {
		if path := strings.TrimSpace(getenv("NEKTAR_PAYEE_KEY_FILE")); path != "" {
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("NEKTAR_PAYEE_KEY_FILE: %w", err)
			}
			k = strings.TrimSpace(string(raw))
		}
	}
	if k == "" {
		return nil, nil
	}
	if !payeeRE.MatchString(k) {
		return nil, errors.New("NEKTAR_PAYEE_KEY is not 64 lowercase hex characters")
	}
	b, _ := hex.DecodeString(k)
	priv, _ := ec.PrivateKeyFromBytes(b)
	if priv == nil {
		return nil, errors.New("NEKTAR_PAYEE_KEY is not a valid private key")
	}
	return priv, nil
}

// ParseConfig reads the complete Nektar module configuration through getenv, matching LightBSV's
// fail-closed startup contract (every misconfiguration returns an error and halts host startup).
func ParseConfig(getenv func(string) string) (*Config, error) {
	if getenv == nil {
		return nil, errors.New("nektar: nil getenv")
	}
	rawNet := strings.TrimSpace(getenv("NEKTAR_NETWORK"))
	if rawNet == "" {
		rawNet = strings.TrimSpace(getenv("OVERLAY_NETWORK"))
	}
	netName := bstack.NormalizeMarketNet(rawNet)

	shards, err := ParseShards(getenv("NEKTAR_LANES"))
	if err != nil {
		return nil, err
	}
	halls, err := ParseHalls(getenv("NEKTAR_HALLS"))
	if err != nil {
		return nil, err
	}

	c := &Config{
		Network:  netName,
		Shards:   shards,
		Halls:    halls,
		StateDir: strings.TrimSpace(getenv("NEKTAR_STATE_DIR")),
	}
	if c.StateDir == "" || !filepath.IsAbs(c.StateDir) {
		return nil, errors.New("NEKTAR_STATE_DIR is required: an absolute directory kept for the host's life")
	}
	if c.RetentionDays, err = integer("NEKTAR_RETENTION_DAYS", getenv("NEKTAR_RETENTION_DAYS"), DefaultRetentionDays, MinRetentionDays); err != nil {
		return nil, err
	}
	if c.MaxBEEF, err = integer("NEKTAR_MAX_BEEF", getenv("NEKTAR_MAX_BEEF"), guard.DefaultBound, 64<<10); err != nil {
		return nil, err
	}
	syncMs, err := integer("NEKTAR_JOURNAL_SYNC_MS", getenv("NEKTAR_JOURNAL_SYNC_MS"), DefaultJournalSyncMs, 0)
	if err != nil {
		return nil, err
	}
	if syncMs > MaxJournalSyncMs {
		return nil, fmt.Errorf("NEKTAR_JOURNAL_SYNC_MS: %d is over %d", syncMs, MaxJournalSyncMs)
	}
	c.JournalSync = time.Duration(syncMs) * time.Millisecond

	if c.Prices, err = termsroute.ParsePrices(getenv("NEKTAR_PRICES"), Classes, "NEKTAR_PRICES"); err != nil {
		return nil, err
	}
	maxSessions, err := integer("NEKTAR_SESSIONS", getenv("NEKTAR_SESSIONS"), termsroute.DefaultMaxSessions, 1)
	if err != nil {
		return nil, err
	}
	ttl, err := integer("NEKTAR_SESSION_TTL", getenv("NEKTAR_SESSION_TTL"), termsroute.DefaultSessionTTL, 1)
	if err != nil {
		return nil, err
	}
	c.Sessions = termsroute.SessionBound{Max: maxSessions, TTL: time.Duration(ttl) * time.Second}
	c.Budget = termsroute.DefaultBudget
	if c.Budget.PerSec, err = rate("NEKTAR_HANDSHAKES_PER_SEC", getenv("NEKTAR_HANDSHAKES_PER_SEC"), termsroute.DefaultBudget.PerSec); err != nil {
		return nil, err
	}
	if c.Budget.Burst, err = integer("NEKTAR_HANDSHAKE_BURST", getenv("NEKTAR_HANDSHAKE_BURST"), termsroute.DefaultBudget.Burst, 1); err != nil {
		return nil, err
	}
	if c.Budget.PerAddressPerSec, err = rate("NEKTAR_HANDSHAKES_PER_ADDR_PER_SEC", getenv("NEKTAR_HANDSHAKES_PER_ADDR_PER_SEC"), termsroute.DefaultBudget.PerAddressPerSec); err != nil {
		return nil, err
	}
	if c.Budget.AddressBurst, err = integer("NEKTAR_HANDSHAKE_ADDR_BURST", getenv("NEKTAR_HANDSHAKE_ADDR_BURST"), termsroute.DefaultBudget.AddressBurst, 1); err != nil {
		return nil, err
	}
	c.Response = termsroute.DefaultResponseBudget
	if c.Response.PerSec, err = rate("NEKTAR_RESPONSES_PER_SEC", getenv("NEKTAR_RESPONSES_PER_SEC"), termsroute.DefaultResponseBudget.PerSec); err != nil {
		return nil, err
	}
	if c.Response.Burst, err = integer("NEKTAR_RESPONSE_BURST", getenv("NEKTAR_RESPONSE_BURST"), termsroute.DefaultResponseBudget.Burst, 1); err != nil {
		return nil, err
	}
	if c.Accept, err = termsroute.ParseAcceptConfig("NEKTAR", getenv); err != nil {
		return nil, err
	}
	if listen := strings.TrimSpace(getenv("NEKTAR_LISTEN")); listen != "" {
		h, p, lErr := net.SplitHostPort(listen)
		port, pErr := strconv.Atoi(p)
		if lErr != nil || h == "" || pErr != nil || !digitsRE.MatchString(p) || port < 1 || port > 65535 {
			return nil, fmt.Errorf("NEKTAR_LISTEN: %q is not host:port", listen)
		}
		c.Listen = listen
	}
	if c.PayeeKey, err = resolvePayeeKey(getenv); err != nil {
		return nil, err
	}
	headers := strings.TrimSpace(getenv("NEKTAR_HEADERS_URL"))
	if headers == "" {
		headers = strings.TrimSpace(getenv("OVERLAY_CHAIN_TRACKER_URL"))
	}
	c.HeadersURL = headers

	charged := false
	for _, p := range c.Prices {
		charged = charged || p > 0
	}
	if charged && (c.Listen == "" || c.PayeeKey == nil || c.HeadersURL == "") {
		return nil, errors.New("NEKTAR_PRICES prices a class: NEKTAR_LISTEN, NEKTAR_PAYEE_KEY (or NEKTAR_PAYEE_KEY_FILE), and a header source (NEKTAR_HEADERS_URL or OVERLAY_CHAIN_TRACKER_URL) are required")
	}
	if len(c.Prices) > 0 && c.Listen == "" {
		return nil, errors.New("NEKTAR_PRICES needs NEKTAR_LISTEN, where the terms document is served")
	}
	return c, nil
}
