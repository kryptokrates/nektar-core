package module

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/headers"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/termsroute"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/buildinfo"
	"github.com/kryptokrates/nektar-core/core"
)

const (
	// PruneEvery is how often expired market carrier eviction runs; TickEvery is the payment-watch tick.
	PruneEvery = 5 * time.Minute
	TickEvery  = 30 * time.Second
)

// Build is the version string logged when the module mounts.
var Build = buildinfo.CleanVersion()

// Front pairs a bcommon/termsroute.Front with its configured listen address.
type Front struct {
	*termsroute.Front
	Addr string
}

// Mounted is a constructed Nektar overlay module instance ready for engine registration and Start.
type Mounted struct {
	Module  bmodule.Module
	LS      *bstack.MarketLookupService
	Front   *Front
	config  *Config
	host    bmodule.Host
	ledger  *termsroute.Ledger
	journal Journal
}

// Mount builds the Nektar module for c, checking configured topics against overlayTopics (when non-empty)
// so no tm_nektar_* topic is ever accidentally handled by an unvalidated default manager.
func Mount(host bmodule.Host, c *Config, overlayTopics []string, journal Journal, hdrs chaintracker.ChainTracker, now func() time.Time) (*Mounted, error) {
	if c == nil {
		return nil, errors.New("nektar: nil Config")
	}
	if now == nil {
		now = time.Now
	}

	topics := map[string]bmodule.TopicManager{}
	netTok := bstack.NetTopicToken(c.Network)
	for _, shard := range c.Shards {
		tp := fmt.Sprintf("tm_nektar_%s_%s", netTok, shard)
		if err := bstack.CheckBRC87Topic(tp); err != nil {
			return nil, err
		}
		topics[tp] = &bstack.MarketTopicManager{
			Net:    c.Network,
			Topic:  tp,
			Nibble: shard,
			Now:    now,
		}
	}
	for _, hall := range c.Halls {
		tp, err := bstack.HallTopic(hall)
		if err != nil {
			return nil, err
		}
		topics[tp] = &bstack.MarketTopicManager{
			Net:   c.Network,
			Topic: tp,
			Now:   now,
		}
	}
	for _, dyn := range c.DynamicTopics {
		if !bstack.IsValidDynamicMarketTopic(c.Network, dyn) {
			return nil, fmt.Errorf("nektar: invalid dynamic topic %q", dyn)
		}
		topics[dyn] = &bstack.MarketTopicManager{
			Net:   c.Network,
			Topic: dyn,
			Now:   now,
		}
	}

	// If OVERLAY_TOPICS names a dynamic tm_nektar_<net>_dom_* or tm_nektar_<net>_ont_* topic, mount its
	// validated MarketTopicManager; if it names an unknown/unconfigured tm_nektar_* topic, fail closed
	// just like bbox/borg/bsecret/bstore!
	for _, t := range overlayTopics {
		if !strings.HasPrefix(t, bstack.TopicPrefix) {
			continue
		}
		if _, ok := topics[t]; ok {
			continue
		}
		if bstack.IsValidDynamicMarketTopic(c.Network, t) && !isUnconfiguredHallTopic(t, c.Halls) {
			topics[t] = &bstack.MarketTopicManager{
				Net:   c.Network,
				Topic: t,
				Now:   now,
			}
			continue
		}
		return nil, fmt.Errorf("OVERLAY_TOPICS names %s but NEKTAR_LANES / NEKTAR_HALLS does not configure it", t)
	}

	if host != nil {
		presetMetrics(host, c)
	}

	priced := map[string]bool{}
	for name, p := range c.Prices {
		if p > 0 {
			priced[name] = true
		}
	}

	if journal == nil {
		fj, err := NewFileJournal(c.StateDir, c.JournalSync, journalSyncs(host))
		if err != nil {
			return nil, err
		}
		journal = fj
	}

	ls := bstack.NewMarketLookupService(host, nil)
	ls.SetJournalHooks(journal.RecordAdmit, journal.RecordSpend)
	for _, tm := range topics {
		if mtm, ok := tm.(*bstack.MarketTopicManager); ok {
			mtm.Outpoints = ls
		}
	}
	if len(priced) > 0 {
		routeHint := bstack.HostTermsRoute
		if c.Listen != "" {
			routeHint = "http://" + c.Listen + bstack.HostTermsRoute
		}
		ls.SetPricedClasses(priced, routeHint)
	}

	if host != nil {
		m := host.Metrics()
		m.Gauge("nektar_topics", func() float64 { return float64(len(topics)) })
		m.Gauge("nektar_records", func() float64 {
			tot, _, _, _ := ls.Counts()
			return float64(tot)
		})
		m.Gauge("nektar_journal_lines", func() float64 { return float64(journal.Lines()) })
	}

	out := &Mounted{
		Module: bmodule.Module{
			Topics:  topics,
			Lookups: map[string]bmodule.LookupService{bstack.LookupService: ls},
		},
		LS:      ls,
		config:  c,
		host:    host,
		journal: journal,
	}

	var payHeaders chaintracker.ChainTracker
	switch {
	case hdrs != nil:
		payHeaders = hdrs
	case c.HeadersURL != "":
		hdrClient := headers.New(c.HeadersURL)
		hdrClient.HTTP = core.SafeHTTPClientForNetwork(c.Network, 10*time.Second)
		payHeaders = hdrClient
	}

	if c.Listen != "" {
		var receiver termsroute.Receiver
		var gate *termsroute.Gate
		if len(priced) > 0 {
			ledger, err := termsroute.OpenLedger(c.StateDir, termsroute.LayoutSpread, now)
			if err != nil {
				_ = journal.Close()
				return nil, err
			}
			out.ledger = ledger
			receiver = ledger
			if payHeaders != nil && host != nil {
				gate = termsroute.GateFor(Name, host, payHeaders, c.Accept, c.StateDir)
			}
		}
		f, err := termsroute.New(termsroute.Options{
			App:             Name,
			Service:         bstack.LookupService,
			Classes:         Classes,
			PaymentProtocol: bstack.PaymentProtocol,
			LS:              RouteAnswerer{LS: ls},
			Host:            host,
			Prices:          c.Prices,
			Payee:           c.PayeeKey,
			Receiver:        receiver,
			Headers:         payHeaders,
			Gate:            gate,
			Sessions:        c.Sessions,
			Budget:          c.Budget,
			Responses:       c.Response,
			Now:             now,
		})
		if err != nil {
			if out.ledger != nil {
				_ = out.ledger.Close()
			}
			_ = journal.Close()
			return nil, err
		}
		if out.ledger != nil {
			f.RestoreFast(out.ledger.Fast)
		}
		out.Front = &Front{Front: f, Addr: c.Listen}
	}

	if host != nil {
		logMounted(host, c, topics, priced, out)
	}
	return out, nil
}

func isUnconfiguredHallTopic(topic string, configuredHalls []string) bool {
	hall, ok := strings.CutPrefix(topic, bstack.TopicPrefix)
	if !ok || bstack.CheckMarketHall(hall) != nil {
		return false
	}
	for _, h := range configuredHalls {
		if h == hall {
			return false
		}
	}
	return true
}

func presetMetrics(host bmodule.Host, _ *Config) {
	m := host.Metrics()
	for _, kind := range []string{
		string(bstack.KindWant),
		string(bstack.KindOffer),
		string(bstack.KindAttestation),
		string(bstack.KindRetirement),
	} {
		m.Preset("nektar_market_admitted_total", map[string]string{"kind": kind})
	}
	for _, why := range []string{"cap", "idle"} {
		m.Preset("nektar_sessions_evicted_total", map[string]string{"why": why})
	}
	for _, result := range []string{"ok", "error"} {
		m.Preset("nektar_journal_syncs_total", map[string]string{"result": result})
	}
	m.Preset("nektar_journal_sync_seconds_total", nil)
}

func logMounted(host bmodule.Host, c *Config, topics map[string]bmodule.TopicManager, priced map[string]bool, out *Mounted) {
	terms, sessions, handshakes, responses, payments := "none", "none", "none", "none", "none"
	if c.Listen != "" {
		terms = c.Listen
		sessions = fmt.Sprintf("%d, idle %ds", c.Sessions.Max, int(c.Sessions.TTL/time.Second))
		handshakes = fmt.Sprintf("%s/s burst %d, per address %s/s burst %d", num(c.Budget.PerSec), c.Budget.Burst, num(c.Budget.PerAddressPerSec), c.Budget.AddressBurst)
		responses = fmt.Sprintf("%s/s burst %d a session", num(c.Response.PerSec), c.Response.Burst)
	}
	if out.Front != nil && out.Front.Gate != nil {
		if out.Front.Gate.Networked() {
			payments = fmt.Sprintf("fast to %d sat, payer %d, total %d", c.Accept.Policy.ThresholdSats, c.Accept.Policy.PayerLimit, c.Accept.Policy.TotalLimit)
		} else {
			payments = "held until mined (no arcade, or no asset URL or chain)"
		}
	}
	pricedNames := make([]string, 0, len(priced))
	for n := range priced {
		pricedNames = append(pricedNames, n)
	}
	sort.Strings(pricedNames)
	topicNames := make([]string, 0, len(topics))
	for t := range topics {
		topicNames = append(topicNames, t)
	}
	sort.Strings(topicNames)
	host.Log("nektar module mounted", map[string]any{
		"topics":     strings.Join(topicNames, ","),
		"lookup":     bstack.LookupService,
		"terms":      terms,
		"priced":     orNone(pricedNames),
		"sessions":   sessions,
		"handshakes": handshakes,
		"responses":  responses,
		"payments":   payments,
		"build":      Build,
	})
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func orNone(a []string) string {
	if len(a) == 0 {
		return "none"
	}
	return strings.Join(a, ",")
}

func journalSyncs(host bmodule.Host) func(lines int, took time.Duration, err error) {
	var mu sync.Mutex
	failing := false
	return func(lines int, took time.Duration, err error) {
		if host == nil {
			return
		}
		m := host.Metrics()
		m.Inc("nektar_journal_sync_seconds_total", nil, took.Seconds())
		result := "ok"
		if err != nil {
			result = "error"
		}
		m.Inc("nektar_journal_syncs_total", map[string]string{"result": result}, 1)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case err != nil && !failing:
			failing = true
			host.Log("ls_nektar could not sync the journal; its lines stay pending and the sync is tried again", map[string]any{"lines": lines, "err": err.Error()})
		case err == nil && failing:
			failing = false
			host.Log("ls_nektar journal synced again", map[string]any{"lines": lines})
		}
	}
}

// New is the factory an overlay host calls: reads NEKTAR_* configuration from getenv and validates against OVERLAY_TOPICS.
func New(host bmodule.Host, getenv func(string) string) (*Mounted, error) {
	if getenv == nil {
		return nil, errors.New("nektar: no environment")
	}
	var topics []string
	for t := range strings.SplitSeq(getenv("OVERLAY_TOPICS"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			topics = append(topics, t)
		}
	}
	c, err := ParseConfig(getenv)
	if err != nil {
		return nil, err
	}
	return Mount(host, c, topics, nil, nil, nil)
}

// Close flushes and closes the payment ledger and rows journal.
func (m *Mounted) Close() error {
	if m == nil {
		return nil
	}
	var firstErr error
	if m.ledger != nil {
		if err := m.ledger.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if m.journal != nil {
		if err := m.journal.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Start serves the terms route (when configured) until ctx ends, running the 30s payment-watch tick
// and hourly expired-carrier eviction in the background.
func (m *Mounted) Start(ctx context.Context) error {
	defer func() { _ = m.Close() }()
	go func() {
		pruned := time.Now()
		t := time.NewTicker(TickEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if m.Front != nil {
				m.Front.Tick(ctx)
			}
			if !m.LS.Restored() || time.Since(pruned) < PruneEvery {
				continue
			}
			pruned = time.Now()
			m.LS.PruneExpired(time.Now().UnixMilli())
		}
	}()
	if m.Front == nil {
		<-ctx.Done()
		return nil
	}
	return m.Front.Listen(ctx, m.Front.Addr)
}

// RouteAnswerer adapts bstack.MarketLookupService to bcommon/termsroute.Answerer.
type RouteAnswerer struct {
	LS *bstack.MarketLookupService
}

var _ termsroute.Answerer = RouteAnswerer{}

// Restored implements termsroute.Answerer.
func (r RouteAnswerer) Restored() bool {
	return r.LS != nil && r.LS.Restored()
}

// Classify implements termsroute.Answerer.
func (r RouteAnswerer) Classify(_ context.Context, q termsroute.Question) (string, error) {
	if q.Service != "" && q.Service != bstack.LookupService {
		return "", fmt.Errorf("ls_nektar: unexpected service %q", q.Service)
	}
	cls, _, err := bstack.ClassifyMarketQuery(q.Query)
	return cls, err
}

// Answer implements termsroute.Answerer: priced classes reach here only once BRC-104/105 payment is accepted.
func (r RouteAnswerer) Answer(ctx context.Context, q termsroute.Question) (any, error) {
	return r.LS.LookupAuthorized(ctx, &lookup.LookupQuestion{
		Service: bstack.LookupService,
		Query:   q.Query,
	})
}
