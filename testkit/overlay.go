// Package testkit provides a pure-Go, cross-platform (Windows + Linux) LightBSV
// bare-origin overlay test harness mounting unmodified upstream Lightweb Go modules
// (`module/`, `bfinger`, `bbox`, `bstore`, `bweb`, `bdns`) over real HTTP `/submit`,
// `/lookup`, `/manifest.json`, and `/.well-known/metanet-handles/resolve`.
package testkit

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	bboxmod "github.com/lightwebinc/bbox/module"
	bdnsmod "github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
	bfingermod "github.com/lightwebinc/bfinger/module"
	bmodule "github.com/lightwebinc/bcommon/module"
	bstoremod "github.com/lightwebinc/bstore/module"
	"github.com/lightwebinc/bstore/storerec"
	bwebmod "github.com/lightwebinc/bweb/module"
	"github.com/lightwebinc/bweb/siterec"

	"github.com/kryptokrates/nektar-core/bstack"
	nektarmod "github.com/kryptokrates/nektar-core/module"
)

type noopMetrics struct{}

func (noopMetrics) Preset(string, map[string]string)        {}
func (noopMetrics) Inc(string, map[string]string, float64)  {}
func (noopMetrics) Observe(string, map[string]string, float64) {}
func (noopMetrics) Gauge(string, func() float64)            {}

type memHost struct {
	mu      sync.RWMutex
	outputs map[transaction.Outpoint][]byte
}

func (h *memHost) Metrics() bmodule.Metrics { return noopMetrics{} }
func (h *memHost) Log(string, map[string]any) {}
func (h *memHost) OutputBytes(_ context.Context, op transaction.Outpoint) ([]byte, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.outputs[op], nil
}

type memRestoreSeam struct {
	host *memHost
}

func (s memRestoreSeam) FindOutput(_ context.Context, op *transaction.Outpoint, topic string) (*bmodule.Output, error) {
	if s.host == nil || op == nil {
		return nil, nil
	}
	s.host.mu.RLock()
	beef, ok := s.host.outputs[*op]
	s.host.mu.RUnlock()
	if !ok {
		return nil, nil
	}
	return &bmodule.Output{Outpoint: *op, Topic: topic, Beef: beef}, nil
}
func (memRestoreSeam) DeleteOutput(context.Context, *transaction.Outpoint, string) error { return nil }
func (memRestoreSeam) DoesAppliedTransactionExist(context.Context, *chainhash.Hash, string) (bool, error) {
	return false, nil
}
func (memRestoreSeam) DeleteAppliedTransaction(context.Context, *chainhash.Hash, string) error {
	return nil
}

type storedOutput struct {
	op   transaction.Outpoint
	beef []byte
}

// OverlayOptions configures a pure-Go LightBSVOverlay test server.
type OverlayOptions struct {
	Network    string // default "memory"
	BboxOffice string // default bstack.NewBboxOffice("nektar")
}

// LightBSVOverlay runs unmodified upstream LightBSV modules (`module/`, `bfinger`,
// `bbox`, `bstore`, `bweb`, `bdns`) over bare-origin HTTP on both Windows and Linux.
type LightBSVOverlay struct {
	tb         testing.TB
	tracker    chaintracker.ChainTracker
	host       *memHost
	dir        string
	network    string
	bboxOffice string

	mu            sync.Mutex
	nektarMod     *nektarmod.Mounted
	fingerMod     *bfingermod.Mounted
	bboxMod       *bboxmod.Mounted
	bstoreBuckets []string
	bstoreServed  []string
	bstoreMod     *bstoremod.Mounted
	bwebSites     [][32]byte
	bwebMod       *bwebmod.Mounted
	bdnsZones     [][32]byte
	bdnsMod       *bdnsmod.Mounted

	topicOutputs   map[string]map[transaction.Outpoint][]byte
	topicOrder     map[string][]storedOutput
	handleResolver http.HandlerFunc
	objects        bstack.ObjectStore
	srv            *httptest.Server
}

// NewLightBSVOverlay starts a pure-Go LightBSV overlay HTTP server backed by real
// TopicManagers and LookupServices, registered with tb.Cleanup.
func NewLightBSVOverlay(tb testing.TB, tracker chaintracker.ChainTracker, opts ...OverlayOptions) *LightBSVOverlay {
	tb.Helper()
	var opt OverlayOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if strings.TrimSpace(opt.Network) == "" {
		opt.Network = "memory"
	}
	if strings.TrimSpace(opt.BboxOffice) == "" {
		opt.BboxOffice = bstack.NewBboxOffice("nektar")
	}
	ov := &LightBSVOverlay{
		tb:           tb,
		tracker:      tracker,
		host:         &memHost{outputs: make(map[transaction.Outpoint][]byte)},
		dir:          tb.TempDir(),
		network:      opt.Network,
		bboxOffice:   opt.BboxOffice,
		topicOutputs: make(map[string]map[transaction.Outpoint][]byte),
		topicOrder:   make(map[string][]storedOutput),
		objects:      bstack.NewMemoryObjectStore(),
	}

	nmCfg, err := nektarmod.ParseConfig(func(k string) string {
		switch k {
		case "NEKTAR_NETWORK":
			return ov.network
		case "NEKTAR_STATE_DIR":
			return ov.dir + "/nektar"
		case "NEKTAR_SHARDS":
			return "a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p"
		default:
			return ""
		}
	})
	if err != nil {
		tb.Fatalf("testkit: nektar ParseConfig: %v", err)
	}
	nm, err := nektarmod.Mount(ov.host, nmCfg, nil, nil, tracker, nil)
	if err != nil {
		tb.Fatalf("testkit: nektar Mount: %v", err)
	}
	nm.LS.SetBEEFLoader(func(ctx context.Context, op transaction.Outpoint, _ string) ([]byte, error) {
		return ov.host.OutputBytes(ctx, op)
	})
	ov.nektarMod = nm

	fm, err := bfingermod.Mount(ov.host, nil)
	if err != nil {
		tb.Fatalf("testkit: bfinger Mount: %v", err)
	}
	ov.fingerMod = fm

	bxCfg, err := bboxmod.ParseConfig(func(k string) string {
		switch k {
		case "BBOX_OFFICES":
			return ov.bboxOffice
		case "BBOX_STATE_DIR":
			return ov.dir + "/bbox"
		default:
			return ""
		}
	})
	if err != nil {
		tb.Fatalf("testkit: bbox ParseConfig: %v", err)
	}
	bm, err := bboxmod.Mount(ov.host, bxCfg, nil, nil, tracker, nil)
	if err != nil {
		tb.Fatalf("testkit: bbox Mount: %v", err)
	}
	if r, ok := any(bm.LS).(bmodule.Restorer); ok {
		if _, rErr := r.Restore(context.Background(), nil, memRestoreSeam{host: ov.host}); rErr != nil {
			tb.Fatalf("testkit: bbox Restore: %v", rErr)
		}
	}
	ov.bboxMod = bm

	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ready":true,"ok":true}`))
	})
	mux.HandleFunc("GET /manifest.json", ov.handleManifest)
	mux.HandleFunc("GET /listTopicManagers", ov.handleListTopics)
	mux.HandleFunc("GET /.well-known/metanet-handles/resolve", ov.handleResolveHandle)
	mux.HandleFunc("/chirp/v1/", bstack.ServeChirpObjectsHandler(ov.objects, nil))
	mux.HandleFunc("POST /submit", ov.handleSubmit)
	mux.HandleFunc("POST /lookup", ov.handleLookup)
	ov.srv = httptest.NewServer(mux)
	tb.Cleanup(func() {
		ov.srv.CloseClientConnections()
		ov.srv.Close()
		ov.mu.Lock()
		if ov.bstoreMod != nil {
			_ = ov.bstoreMod.Close()
		}
		if ov.bboxMod != nil {
			_ = ov.bboxMod.Close()
		}
		if ov.nektarMod != nil {
			_ = ov.nektarMod.Close()
		}
		ov.mu.Unlock()
	})
	return ov
}

// URL returns the bare-origin HTTP URL of this test overlay.
func (ov *LightBSVOverlay) URL() string { return ov.srv.URL }

// BboxOffice returns the configured bbox office name.
func (ov *LightBSVOverlay) BboxOffice() string { return ov.bboxOffice }

// Client returns an HTTP client configured for this test server.
func (ov *LightBSVOverlay) Client() *http.Client { return ov.srv.Client() }

// Objects returns the overlay's shared CHIRP object store (served at /chirp/v1/objects/{hash}).
func (ov *LightBSVOverlay) Objects() bstack.ObjectStore { return ov.objects }

// SetHandleResolver configures a BRC-169 /.well-known/metanet-handles/resolve handler.
func (ov *LightBSVOverlay) SetHandleResolver(fn http.HandlerFunc) {
	ov.mu.Lock()
	ov.handleResolver = fn
	ov.mu.Unlock()
}

func (ov *LightBSVOverlay) allTopicsLocked() []string {
	var topics []string
	if ov.nektarMod != nil {
		for t := range ov.nektarMod.Module.Topics {
			topics = append(topics, t)
		}
	}
	if ov.fingerMod != nil {
		for t := range ov.fingerMod.Module.Topics {
			topics = append(topics, t)
		}
	}
	if ov.bboxMod != nil {
		for t := range ov.bboxMod.Module.Topics {
			topics = append(topics, t)
		}
	}
	if ov.bstoreMod != nil {
		for t := range ov.bstoreMod.Module.Topics {
			topics = append(topics, t)
		}
	}
	if ov.bwebMod != nil {
		for t := range ov.bwebMod.Module.Topics {
			topics = append(topics, t)
		}
	}
	if ov.bdnsMod != nil {
		for t := range ov.bdnsMod.Module.Topics {
			topics = append(topics, t)
		}
	}
	return topics
}

func (ov *LightBSVOverlay) handleManifest(w http.ResponseWriter, r *http.Request) {
	ov.mu.Lock()
	topics := ov.allTopicsLocked()
	ov.mu.Unlock()
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	origin := scheme + "://" + r.Host
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"schema":         "brc-180",
		"origin":         origin,
		"network":        ov.network,
		"topics":         topics,
		"lookupServices": []string{bstack.LookupService, "ls_finger", "ls_bbox", storerec.LookupService, siterec.LookupService, "ls_bdns"},
		"capabilities":   []string{"nektar", "bfinger", "bbox", "bstore", "bweb", "bdns"},
	})
}

func (ov *LightBSVOverlay) handleListTopics(w http.ResponseWriter, _ *http.Request) {
	ov.mu.Lock()
	topics := ov.allTopicsLocked()
	ov.mu.Unlock()
	out := make(map[string]any, len(topics))
	for _, tp := range topics {
		out[tp] = map[string]string{"name": tp}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (ov *LightBSVOverlay) handleResolveHandle(w http.ResponseWriter, r *http.Request) {
	ov.mu.Lock()
	custom := ov.handleResolver
	ov.mu.Unlock()
	if custom != nil {
		custom(w, r)
		return
	}
	handle := strings.TrimSpace(r.URL.Query().Get("handle"))
	if handle == "" {
		http.Error(w, "missing handle", http.StatusBadRequest)
		return
	}
	qBytes, _ := json.Marshal(map[string]string{"handle": handle})
	ans, err := ov.fingerMod.LS.Lookup(r.Context(), &lookup.LookupQuestion{
		Service: "ls_finger",
		Query:   qBytes,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var outputs []map[string]any
	for _, f := range ans.Formulas {
		if f.Outpoint == nil {
			continue
		}
		ov.host.mu.RLock()
		beef := ov.host.outputs[*f.Outpoint]
		ov.host.mu.RUnlock()
		if len(beef) > 0 {
			outputs = append(outputs, map[string]any{
				"beef":        beef,
				"outputIndex": f.Outpoint.Index,
			})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"handle":  handle,
		"outputs": outputs,
	})
}

func (ov *LightBSVOverlay) ensureDynamicNektarTopicLocked(topic string) bmodule.TopicManager {
	if tm := ov.nektarMod.Module.Topics[topic]; tm != nil {
		return tm
	}
	if bstack.IsValidDynamicMarketTopic(ov.network, topic) {
		tm := &bstack.MarketTopicManager{
			Net:   ov.network,
			Topic: topic,
		}
		ov.nektarMod.Module.Topics[topic] = tm
		return tm
	}
	return nil
}

func (ov *LightBSVOverlay) ensureBstoreTopicLocked(ctx context.Context, topic string, beef []byte) error {
	bucket, ok := strings.CutPrefix(topic, storerec.RecordsPrefix)
	if !ok {
		return nil
	}
	var servedEntry string
	if tx, err := transaction.NewTransactionFromBEEF(beef); err == nil {
		if tok, rErr := storerec.ReadToken(tx); rErr == nil && tok != nil {
			servedEntry = tok.Bucket.Bucket + "|" + hex.EncodeToString(tok.Bucket.Owner) + "|" + hex.EncodeToString(tok.Bucket.ID[:])
		}
	}
	hasBucket := false
	for _, b := range ov.bstoreBuckets {
		if b == bucket {
			hasBucket = true
			break
		}
	}
	hasServed := servedEntry == ""
	for _, s := range ov.bstoreServed {
		if s == servedEntry {
			hasServed = true
			break
		}
	}
	if hasBucket && hasServed && ov.bstoreMod != nil {
		return nil
	}
	if !hasBucket {
		ov.bstoreBuckets = append(ov.bstoreBuckets, bucket)
	}
	if !hasServed {
		ov.bstoreServed = append(ov.bstoreServed, servedEntry)
	}
	if ov.bstoreMod != nil {
		_ = ov.bstoreMod.Close()
	}
	cfg := &bstoremod.Config{
		Buckets:        append([]string(nil), ov.bstoreBuckets...),
		Served:         append([]string(nil), ov.bstoreServed...),
		StateDir:       ov.dir,
		KeepDays:       bstoremod.FloorKeepDays,
		PendingDays:    bstoremod.FloorPendingDays,
		OtherHours:     bstoremod.FloorOtherHours,
		MaxBEEF:        storerec.DefaultMaxBEEF,
		MaxSweepInputs: storerec.DefaultMaxSweepInputs,
		JournalSync:    0,
	}
	m, err := bstoremod.Mount(ov.host, cfg, nil, nil, ov.tracker, nil)
	if err != nil {
		return err
	}
	var rows []bmodule.Output
	for tp, list := range ov.topicOrder {
		if !strings.HasPrefix(tp, storerec.RecordsPrefix) {
			continue
		}
		for _, item := range list {
			rows = append(rows, bmodule.Output{
				Outpoint: item.op,
				Topic:    tp,
				Beef:     item.beef,
			})
		}
	}
	if r, ok := any(m.LS).(bmodule.Restorer); ok {
		if _, rErr := r.Restore(ctx, rows, memRestoreSeam{host: ov.host}); rErr != nil {
			return rErr
		}
	}
	ov.bstoreMod = m
	return nil
}

func (ov *LightBSVOverlay) ensureBwebTopicLocked(ctx context.Context, topic string, beef []byte) error {
	if !strings.HasPrefix(topic, siterec.TopicPrefix) {
		return nil
	}
	if ov.bwebMod != nil {
		if _, exists := ov.bwebMod.Module.Topics[topic]; exists {
			return nil
		}
	}
	tx, err := transaction.NewTransactionFromBEEF(beef)
	if err != nil {
		return err
	}
	siteRec, _, err := siterec.ReadSite(tx)
	if err != nil {
		return err
	}
	ov.bwebSites = append(ov.bwebSites, siteRec.Site)
	m, err := bwebmod.Mount(ov.host, &bwebmod.Config{
		Sites:   append([][32]byte(nil), ov.bwebSites...),
		MaxBEEF: siterec.DefaultMaxBEEF,
	}, ov.tracker, nil)
	if err != nil {
		return err
	}
	m.LS.Tip = ov.tracker.CurrentHeight
	var rows []bmodule.Output
	for tp, list := range ov.topicOrder {
		if !strings.HasPrefix(tp, siterec.TopicPrefix) {
			continue
		}
		for _, item := range list {
			rows = append(rows, bmodule.Output{
				Outpoint: item.op,
				Topic:    tp,
				Beef:     item.beef,
			})
		}
	}
	if r, ok := any(m.LS).(bmodule.Restorer); ok {
		if _, rErr := r.Restore(ctx, rows, memRestoreSeam{host: ov.host}); rErr != nil {
			return rErr
		}
	}
	ov.bwebMod = m
	return nil
}

func (ov *LightBSVOverlay) ensureBdnsTopicLocked(ctx context.Context, topic string) error {
	hexZone, ok := strings.CutPrefix(topic, zonerec.TopicPrefix)
	if !ok {
		return nil
	}
	if ov.bdnsMod != nil {
		if _, exists := ov.bdnsMod.Module.Topics[topic]; exists {
			return nil
		}
	}
	z, ok := bdnsmod.ParseZone(strings.ToLower(hexZone))
	if !ok {
		return nil
	}
	ov.bdnsZones = append(ov.bdnsZones, z)
	m, err := bdnsmod.Mount(ov.host, &bdnsmod.Config{
		Zones:   append([][32]byte(nil), ov.bdnsZones...),
		MaxBEEF: zonerec.DefaultMaxBEEF,
	}, ov.tracker, nil)
	if err != nil {
		return err
	}
	var rows []bmodule.Output
	for tp, list := range ov.topicOrder {
		if !strings.HasPrefix(tp, zonerec.TopicPrefix) {
			continue
		}
		for _, item := range list {
			rows = append(rows, bmodule.Output{
				Outpoint: item.op,
				Topic:    tp,
				Beef:     item.beef,
			})
		}
	}
	if r, ok := any(m.LS).(bmodule.Restorer); ok {
		if _, rErr := r.Restore(ctx, rows, memRestoreSeam{host: ov.host}); rErr != nil {
			return rErr
		}
	}
	ov.bdnsMod = m
	return nil
}

func (ov *LightBSVOverlay) handleSubmit(w http.ResponseWriter, r *http.Request) {
	beef, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var topics []string
	if err := json.Unmarshal([]byte(r.Header.Get("X-Topics")), &topics); err != nil || len(topics) == 0 {
		http.Error(w, "invalid X-Topics", http.StatusBadRequest)
		return
	}
	beefObj, err := transaction.NewBeefFromBytes(beef)
	if err != nil {
		http.Error(w, "invalid BEEF: "+err.Error(), http.StatusBadRequest)
		return
	}
	tx, err := transaction.NewTransactionFromBEEF(beef)
	if err != nil {
		http.Error(w, "invalid BEEF tx: "+err.Error(), http.StatusBadRequest)
		return
	}
	txid := *tx.TxID()

	ov.mu.Lock()
	defer ov.mu.Unlock()

	steak := make(map[string]any)
	for _, tp := range topics {
		var tm bmodule.TopicManager
		var ls bmodule.LookupService
		switch {
		case strings.HasPrefix(tp, storerec.BlobPrefix):
			steak[tp] = map[string]any{"outputsToAdmit": []uint32{0}}
			continue
		case strings.HasPrefix(tp, storerec.RecordsPrefix):
			if err := ov.ensureBstoreTopicLocked(r.Context(), tp, beef); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if ov.bstoreMod != nil {
				tm = ov.bstoreMod.Module.Topics[tp]
				ls = ov.bstoreMod.LS
			}
		case strings.HasPrefix(tp, siterec.TopicPrefix):
			if err := ov.ensureBwebTopicLocked(r.Context(), tp, beef); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if ov.bwebMod != nil {
				tm = ov.bwebMod.Module.Topics[tp]
				ls = ov.bwebMod.LS
			}
		case strings.HasPrefix(tp, zonerec.TopicPrefix):
			if err := ov.ensureBdnsTopicLocked(r.Context(), tp); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if ov.bdnsMod != nil {
				tm = ov.bdnsMod.Module.Topics[tp]
				ls = ov.bdnsMod.LS
			}
		case tp == "tm_finger":
			tm = ov.fingerMod.Module.Topics[tp]
			ls = ov.fingerMod.LS
		case strings.HasPrefix(tp, "tm_bbox_"):
			tm = ov.bboxMod.Module.Topics[tp]
			ls = ov.bboxMod.LS
		case strings.HasPrefix(tp, bstack.TopicPrefix):
			tm = ov.ensureDynamicNektarTopicLocked(tp)
			ls = ov.nektarMod.LS
		}
		if tm == nil {
			http.Error(w, "unsupported test topic "+tp, http.StatusBadRequest)
			return
		}
		held := ov.findHeldInputsLocked(tp, tx)
		admCtx := bmodule.WithSubmission(r.Context(), beef)
		inst, aErr := tm.IdentifyAdmissibleOutputs(admCtx, beefObj, &txid, held)
		if aErr != nil {
			http.Error(w, aErr.Error(), http.StatusBadRequest)
			return
		}
		ov.recordAdmittedLocked(r.Context(), tp, tx, txid, beef, inst.OutputsToAdmit, ls)
		steak[tp] = inst
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(steak)
}

func (ov *LightBSVOverlay) findHeldInputsLocked(topic string, tx *transaction.Transaction) []uint32 {
	ops := ov.topicOutputs[topic]
	var held []uint32
	for i, in := range tx.Inputs {
		if in.SourceTXID == nil {
			continue
		}
		op := transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}
		if _, ok := ops[op]; ok {
			held = append(held, uint32(i))
		}
	}
	return held
}

func (ov *LightBSVOverlay) recordAdmittedLocked(
	ctx context.Context,
	topic string,
	tx *transaction.Transaction,
	txid chainhash.Hash,
	subBEEF []byte,
	admit []uint32,
	ls bmodule.LookupService,
) {
	if ov.topicOutputs[topic] == nil {
		ov.topicOutputs[topic] = make(map[transaction.Outpoint][]byte)
	}
	if sl, ok := ls.(bmodule.SpendListener); ok {
		for _, in := range tx.Inputs {
			if in.SourceTXID == nil {
				continue
			}
			op := transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}
			if _, exists := ov.topicOutputs[topic][op]; exists {
				_ = sl.OutputSpent(ctx, &bmodule.OutputSpent{
					Outpoint:     op,
					Topic:        topic,
					SpendingTxid: &txid,
				})
			}
		}
	}
	storedBEEF := subBEEF
	if tx.MerklePath != nil {
		if alone, err := tx.BEEF(); err == nil {
			storedBEEF = alone
		}
	}
	for _, vout := range admit {
		op := transaction.Outpoint{Txid: txid, Index: vout}
		if _, exists := ov.topicOutputs[topic][op]; !exists {
			ov.topicOrder[topic] = append(ov.topicOrder[topic], storedOutput{op: op, beef: storedBEEF})
		}
		ov.topicOutputs[topic][op] = storedBEEF
		ov.host.mu.Lock()
		ov.host.outputs[op] = storedBEEF
		ov.host.mu.Unlock()
		if ls != nil {
			_ = ls.OutputAdmittedByTopic(ctx, &bmodule.OutputAdmittedByTopic{
				Mode:       bmodule.AdmitWholeTx,
				Topic:      topic,
				Outpoint:   op,
				AtomicBEEF: storedBEEF,
			})
		}
	}
}

func (ov *LightBSVOverlay) handleLookup(w http.ResponseWriter, r *http.Request) {
	var q lookup.LookupQuestion
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ov.mu.Lock()
	var ls bmodule.LookupService
	switch q.Service {
	case bstack.LookupService:
		if ov.nektarMod != nil {
			ls = ov.nektarMod.LS
		}
	case "ls_finger":
		if ov.fingerMod != nil {
			ls = ov.fingerMod.LS
		}
	case "ls_bbox":
		if ov.bboxMod != nil {
			ls = ov.bboxMod.LS
		}
	case storerec.LookupService:
		if ov.bstoreMod != nil {
			ls = ov.bstoreMod.LS
		}
	case siterec.LookupService:
		if ov.bwebMod != nil {
			ls = ov.bwebMod.LS
		}
	case "ls_bdns":
		if ov.bdnsMod != nil {
			ls = ov.bdnsMod.LS
		}
	}
	ov.mu.Unlock()
	if ls == nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "output-list", "outputs": []any{}})
		return
	}
	ans, err := ls.Lookup(r.Context(), &q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if ans == nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&lookup.LookupAnswer{Type: lookup.AnswerTypeOutputList})
		return
	}
	type outItem struct {
		Beef        []byte `json:"beef"`
		OutputIndex uint32 `json:"outputIndex"`
		Context     []byte `json:"context,omitempty"`
	}
	if ans.Type == lookup.AnswerTypeOutputList || ans.Type == lookup.AnswerTypeFormula {
		if hydrated, ok := ans.Result.([]bmodule.HydratedOutput); ok {
			outs := make([]outItem, 0, len(hydrated))
			for _, h := range hydrated {
				outs = append(outs, outItem{
					Beef:        h.Beef,
					OutputIndex: h.OutputIndex,
					Context:     h.Context,
				})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":    lookup.AnswerTypeOutputList,
				"outputs": outs,
			})
			return
		}
		if len(ans.Outputs) == 0 {
			outs := make([]outItem, 0, len(ans.Formulas))
			ov.host.mu.RLock()
			for _, f := range ans.Formulas {
				if f.Outpoint == nil {
					continue
				}
				if beef, ok := ov.host.outputs[*f.Outpoint]; ok {
					outs = append(outs, outItem{
						Beef:        beef,
						OutputIndex: f.Outpoint.Index,
					})
				}
			}
			ov.host.mu.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":    lookup.AnswerTypeOutputList,
				"outputs": outs,
			})
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ans)
}
