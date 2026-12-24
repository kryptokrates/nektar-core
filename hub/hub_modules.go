package hub

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/contracts"
	nektarmod "github.com/kryptokrates/nektar-core/module"
	bboxmod "github.com/lightwebinc/bbox/module"
	"github.com/lightwebinc/bcommon/guard"
	bmodule "github.com/lightwebinc/bcommon/module"
	bdnsmod "github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
	bfingermod "github.com/lightwebinc/bfinger/module"
	blogsmod "github.com/lightwebinc/blogs/module"
	borgmod "github.com/lightwebinc/borg/module"
	bsecretmod "github.com/lightwebinc/bsecret/module"
	bstoremod "github.com/lightwebinc/bstore/module"
	bwebmod "github.com/lightwebinc/bweb/module"
	"github.com/lightwebinc/bweb/siterec"
	oespv "github.com/lightwebinc/overlay-bridge/pkg/spv"
	oemodule "github.com/lightwebinc/overlay-engine/pkg/module"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
)

func resolveNodeDataDir(cfg Config) (string, string, error) {
	if d := strings.TrimSpace(cfg.DataDir); d != "" && d != ":memory:" {
		abs, err := filepath.Abs(d)
		if err != nil {
			return "", "", err
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", "", err
		}
		return abs, "", nil
	}
	if dbp := strings.TrimSpace(cfg.DBPath); dbp != "" && dbp != ":memory:" {
		abs, err := filepath.Abs(filepath.Join(filepath.Dir(dbp), strings.TrimSuffix(filepath.Base(dbp), filepath.Ext(dbp))+"_host"))
		if err != nil {
			return "", "", err
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", "", err
		}
		return abs, "", nil
	}
	tmp, err := os.MkdirTemp("", "nektar-hub-*")
	if err != nil {
		return "", "", err
	}
	return tmp, tmp, nil
}

func loadOrInitDefaultTopics(path string) (persistedDefaultTopics, error) {
	var defs persistedDefaultTopics
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &defs)
	}
	changed := false
	if bstack.CheckBRC87Topic("tm_bbox_"+defs.BboxOffice) != nil || len(defs.BboxOffice) < 12 {
		defs.BboxOffice = bstack.NewBboxOffice("nektar")
		changed = true
	}
	if bstack.CheckBRC87Topic("tm_bstore_"+defs.BstoreBucket) != nil || len(defs.BstoreBucket) < 12 {
		defs.BstoreBucket = bstack.NewBstoreBucket("nektar")
		changed = true
	}
	if bstack.CheckBRC87Topic("tm_borg_"+defs.BorgHall) != nil || len(defs.BorgHall) < 12 {
		defs.BorgHall = bstack.NewBorgHall("nektar")
		changed = true
	}
	if bstack.CheckBRC87Topic("tm_bsecret_"+defs.BsecretCrypt) != nil || len(defs.BsecretCrypt) < 12 {
		defs.BsecretCrypt = bstack.NewBsecretCrypt("nektar")
		changed = true
	}
	if bstack.CheckBRC87Topic("tm_log_"+defs.BlogsStream) != nil || len(defs.BlogsStream) < 12 {
		defs.BlogsStream = bstack.NewBlogsStream("nektar")
		changed = true
	}
	if changed {
		raw, err := json.MarshalIndent(defs, "", "  ")
		if err != nil {
			return defs, err
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return defs, err
		}
	}
	return defs, nil
}

func withModuleDefaults(base func(string) string, defaults map[string]string) func(string) string {
	return func(k string) string {
		if v := strings.TrimSpace(base(k)); v != "" {
			return v
		}
		return defaults[k]
	}
}

// resolveModuleHeadersURL selects the headers URL passed to mounted LightBSV modules (DEV-09, Paper 008 §4):
//  1. Explicit NEKTAR_LOCAL_HEADERS_URL (sovereign local header bridge / lane server)
//  2. First `lane:<url>` or `anchor:<url>` entry in NEKTAR_HEADERS_SOURCE
//  3. Fallback per network (loopback on local/regtest, Arcade only when no sovereign source is configured)
func resolveModuleHeadersURL(network string, getenv func(string) string) string {
	if u := lookupEnvModuleHeadersURL(getenv); u != "" {
		return u
	}
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "main", "mainnet":
		return "https://arcade-v2-us-1.bsvblockchain.tech"
	case "testnet", "test":
		return "https://arcade-testnet-us-1.bsvblockchain.tech"
	default:
		return "http://127.0.0.1:8080"
	}
}

func lookupEnvModuleHeadersURL(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	if u := strings.TrimRight(strings.TrimSpace(getenv("NEKTAR_LOCAL_HEADERS_URL")), "/"); u != "" {
		return u
	}
	spec := strings.TrimSpace(getenv("NEKTAR_HEADERS_SOURCE"))
	if spec == "" {
		return ""
	}
	var fallbackAnchor string
	for part := range strings.SplitSeq(spec, ",") {
		p := strings.TrimSpace(part)
		if u, ok := strings.CutPrefix(p, "lane:"); ok {
			if u = strings.TrimRight(strings.TrimSpace(u), "/"); u != "" {
				return u
			}
		}
		if u, ok := strings.CutPrefix(p, "anchor:"); ok && fallbackAnchor == "" {
			fallbackAnchor = strings.TrimRight(strings.TrimSpace(u), "/")
		}
	}
	return fallbackAnchor
}

func (n *Node) mountAllModules(cfg Config, getenv func(string) string, stateBase string, defs persistedDefaultTopics) error {
	// 1. Nektar market module (top-level `module/` package — exact bcommon/module + bcommon/termsroute contract).
	nektarStateDir := filepath.Join(stateBase, "nektar")
	_ = os.MkdirAll(nektarStateDir, 0o700)
	lanesCSV := strings.Join(cfg.Lanes, ",")
	hallsCSV := strings.Join(cfg.Halls, ",")
	nmEnv := withModuleDefaults(getenv, map[string]string{
		"NEKTAR_NETWORK":   n.net,
		"NEKTAR_LANES":     lanesCSV,
		"NEKTAR_HALLS":     hallsCSV,
		"NEKTAR_STATE_DIR": nektarStateDir,
	})
	nmCfg, err := nektarmod.ParseConfig(nmEnv)
	if err != nil {
		return fmt.Errorf("hub: nektar module config: %w", err)
	}
	if len(cfg.DynamicTopics) > 0 {
		nmCfg.DynamicTopics = append(nmCfg.DynamicTopics, cfg.DynamicTopics...)
	}
	nmMounted, err := nektarmod.Mount(n.host, nmCfg, nil, nil, n.tracker, nil)
	if err != nil {
		return fmt.Errorf("hub: mount nektar module: %w", err)
	}
	n.nektarMounted = nmMounted
	n.marketLS = nmMounted.LS
	n.marketLS.SetBEEFLoader(n.loadMarketRecordBEEF)
	n.marketLS.SetDenyList(n.denyList)
	for _, tm := range nmMounted.Module.Topics {
		if mtm, ok := tm.(*bstack.MarketTopicManager); ok {
			mtm.Deny = n.denyList
			mtm.VerifyAnchorHead = func(vCtx context.Context, ad bstack.AnchorHeadAd, net string) error {
				return verifyHubAnchorHeadAd(vCtx, ad, net, n.tracker)
			}
		}
	}
	n.marketLS.SetStorageEvictor(func(eCtx context.Context, op transaction.Outpoint, topic string) {
		if n.oeStore != nil {
			_ = n.oeStore.DeleteOutput(eCtx, &op, topic)
			if d, ok := any(n.oeStore).(interface {
				DeleteAppliedTransaction(context.Context, *chainhash.Hash, string) error
			}); ok {
				_ = d.DeleteAppliedTransaction(eCtx, &op.Txid, topic)
			}
		}
	})
	n.mountModule(nmMounted.Module)
	n.modClosers = append(n.modClosers, nmMounted)
	n.startModuleBackground(nmMounted)

	// 2. bfinger (tm_finger, ls_finger).
	if cfg.EnableFinger || strings.TrimSpace(getenv("BFINGER_ENABLE")) == "1" {
		m, fErr := bfingermod.Mount(n.host, nil)
		if fErr != nil {
			return fmt.Errorf("hub: mount bfinger: %w", fErr)
		}
		n.fingerLS = m.LS
		n.mountModule(m.Module)
		n.startModuleBackground(m)
	}

	modHdrURL := resolveModuleHeadersURL(cfg.Network, getenv)

	// 3. bbox (tm_bbox_<office>, ls_bbox + BBOX_LISTEN termsroute).
	if cfg.EnableBbox || strings.TrimSpace(getenv("BBOX_OFFICES")) != "" {
		stDir := filepath.Join(stateBase, "bbox")
		_ = os.MkdirAll(stDir, 0o700)
		bCfg, bErr := bboxmod.ParseConfig(withModuleDefaults(getenv, map[string]string{
			"BBOX_OFFICES":     defs.BboxOffice,
			"BBOX_STATE_DIR":   stDir,
			"BBOX_HEADERS_URL": modHdrURL,
		}))
		if bErr != nil {
			return fmt.Errorf("hub: bbox config: %w", bErr)
		}
		m, mErr := bboxmod.Mount(n.host, bCfg, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount bbox: %w", mErr)
		}
		n.mountModule(m.Module)
		n.modClosers = append(n.modClosers, m)
		n.startModuleBackground(m)
		if len(bCfg.Offices) > 0 {
			n.defaultBboxOffice = bCfg.Offices[0]
		}
		n.bboxFastlane = newHubBboxFastlane()
	}

	// 4. blogs (tm_log_<stream>, ls_log).
	if cfg.EnableBlogs || strings.TrimSpace(getenv("BLOGS_STREAMS")) != "" {
		stDir := filepath.Join(stateBase, "blogs")
		_ = os.MkdirAll(stDir, 0o700)
		blEnv := withModuleDefaults(getenv, map[string]string{
			"BLOGS_STREAMS":   defs.BlogsStream + "=open",
			"BLOGS_STATE_DIR": stDir,
			"BLOGS_KEEP_DAYS": "30",
		})
		streams, sErr := blogsmod.ParseStreams(blEnv("BLOGS_STREAMS"))
		if sErr != nil {
			return fmt.Errorf("hub: parse BLOGS_STREAMS: %w", sErr)
		}
		ret, rErr := blogsmod.ParseRetention(blEnv)
		if rErr != nil {
			return fmt.Errorf("hub: parse blogs retention: %w", rErr)
		}
		m, mErr := blogsmod.Mount(n.host, &blogsmod.Config{Streams: streams, Retention: ret}, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount blogs: %w", mErr)
		}
		n.mountModule(m.Module)
		if cl, ok := any(m).(io.Closer); ok {
			n.modClosers = append(n.modClosers, cl)
		}
		n.startModuleBackground(m)
		if len(streams) > 0 {
			n.defaultBlogsStream = streams[0].Stream
		}
	}

	// 5. borg (tm_borg_<hall>, ls_borg + BORG_LISTEN termsroute + Replayer).
	if cfg.EnableBorg || strings.TrimSpace(getenv("BORG_HALLS")) != "" {
		stDir := filepath.Join(stateBase, "borg")
		_ = os.MkdirAll(stDir, 0o700)
		oCfg, oErr := borgmod.ParseConfig(withModuleDefaults(getenv, map[string]string{
			"BORG_HALLS":       defs.BorgHall,
			"BORG_STATE_DIR":   stDir,
			"BORG_HEADERS_URL": modHdrURL,
		}))
		if oErr != nil {
			return fmt.Errorf("hub: borg config: %w", oErr)
		}
		m, mErr := borgmod.Mount(n.host, oCfg, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount borg: %w", mErr)
		}
		n.mountModule(m.Module)
		n.modClosers = append(n.modClosers, m)
		n.startModuleBackground(m)
		if len(oCfg.Halls) > 0 {
			n.defaultBorgHall = oCfg.Halls[0]
		}
	}

	// 6. bsecret (tm_bsecret_<crypt>, ls_bsecret + BSECRET_LISTEN termsroute + Replayer).
	if cfg.EnableBsecret || strings.TrimSpace(getenv("BSECRET_CRYPTS")) != "" {
		stDir := filepath.Join(stateBase, "bsecret")
		_ = os.MkdirAll(stDir, 0o700)
		sCfg, sErr := bsecretmod.ParseConfig(withModuleDefaults(getenv, map[string]string{
			"BSECRET_CRYPTS":      defs.BsecretCrypt,
			"BSECRET_STATE_DIR":   stDir,
			"BSECRET_HEADERS_URL": modHdrURL,
		}))
		if sErr != nil {
			return fmt.Errorf("hub: bsecret config: %w", sErr)
		}
		m, mErr := bsecretmod.Mount(n.host, sCfg, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount bsecret: %w", mErr)
		}
		n.mountModule(m.Module)
		n.modClosers = append(n.modClosers, m)
		n.startModuleBackground(m)
		if len(sCfg.Crypts) > 0 {
			n.defaultBsecretCrypt = sCfg.Crypts[0]
		}
	}

	// 7. bstore (tm_bstore_<bucket>, ls_bstore + BSTORE_LISTEN termsroute + Replayer; never admits tm_bstoreblob_*).
	if cfg.EnableBstore || strings.TrimSpace(getenv("BSTORE_BUCKETS")) != "" {
		stDir := filepath.Join(stateBase, "bstore")
		_ = os.MkdirAll(stDir, 0o700)
		bsCfg, bsErr := bstoremod.ParseConfig(withModuleDefaults(getenv, map[string]string{
			"BSTORE_BUCKETS":     defs.BstoreBucket,
			"BSTORE_STATE_DIR":   stDir,
			"BSTORE_HEADERS_URL": modHdrURL,
		}))
		if bsErr != nil {
			return fmt.Errorf("hub: bstore config: %w", bsErr)
		}
		m, mErr := bstoremod.Mount(n.host, bsCfg, nil, nil, n.tracker, nil)
		if mErr != nil {
			return fmt.Errorf("hub: mount bstore: %w", mErr)
		}
		n.bstoreMounted = m
		n.bstoreStateDir = stDir
		n.bstoreBuckets = append([]string(nil), bsCfg.Buckets...)
		n.bstoreServed = append([]string(nil), bsCfg.Served...)
		n.mountModule(m.Module)
		n.modClosers = append(n.modClosers, m)
		n.startModuleBackground(m)
		if len(bsCfg.Buckets) > 0 {
			n.defaultBstoreBucket = bsCfg.Buckets[0]
		}
		var chirpDir string
		if strings.TrimSpace(n.dataDir) != "" {
			chirpDir = filepath.Join(n.dataDir, "bstore_chirp")
		}
		chHost, chErr := bstack.NewChirpHost(context.Background(), chirpDir, "", n.hostWallet)
		if chErr != nil {
			return fmt.Errorf("hub: init bstore chirp host: %w", chErr)
		}
		chHost.SetAuth104(n.auth104)
		chHost.SetDenyList(n.denyList)
		n.chirpHost = chHost
		n.configureChirpPayments(cfg, getenv)
		n.modClosers = append(n.modClosers, chHost)
	}

	// 8. bdns & bweb.
	if cfg.EnableBdns || strings.TrimSpace(getenv("BDNS_ZONES")) != "" {
		if err := n.mountBdnsModule(getenv); err != nil {
			return err
		}
	}
	if cfg.EnableBweb || strings.TrimSpace(getenv("BWEB_SITES")) != "" {
		if err := n.mountBwebModule(getenv); err != nil {
			return err
		}
	}
	return nil
}

func (n *Node) mountBdnsModule(getenv func(string) string) error {
	var zones [][32]byte
	seen := make(map[[32]byte]bool)
	for entry := range strings.SplitSeq(getenv("BDNS_ZONES"), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		z, ok := bdnsmod.ParseZone(strings.ToLower(entry))
		if !ok {
			return fmt.Errorf("hub: BDNS_ZONES: %q is not 64 lower-case hex digits", entry)
		}
		if !seen[z] {
			seen[z] = true
			zones = append(zones, z)
		}
	}
	m, err := bdnsmod.Mount(n.host, &bdnsmod.Config{Zones: zones, MaxBEEF: zonerec.DefaultMaxBEEF}, n.tracker, nil)
	if err != nil {
		return fmt.Errorf("hub: mount bdns: %w", err)
	}
	n.bdnsMounted = m
	n.mountModule(m.Module)
	n.startModuleBackground(m)
	return nil
}

func (n *Node) mountBwebModule(getenv func(string) string) error {
	if err := bwebmod.CheckNoSync(getenv("OVERLAY_SYNC_PEERS")); err != nil {
		return fmt.Errorf("hub: %w", err)
	}
	var sites [][32]byte
	seen := make(map[[32]byte]bool)
	for entry := range strings.SplitSeq(getenv("BWEB_SITES"), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		site, ok := siterec.ParseSiteID(strings.ToLower(entry))
		if !ok {
			return fmt.Errorf("hub: BWEB_SITES: %q is not 64 lower-case hex digits", entry)
		}
		if !seen[site] {
			seen[site] = true
			sites = append(sites, site)
		}
	}
	m, err := bwebmod.Mount(n.host, &bwebmod.Config{Sites: sites, MaxBEEF: siterec.DefaultMaxBEEF}, n.tracker, nil)
	if err != nil {
		return fmt.Errorf("hub: mount bweb: %w", err)
	}
	if m.LS != nil && n.tracker != nil {
		m.LS.Tip = n.tracker.CurrentHeight
	}
	n.bwebMounted = m
	n.bwebSites = sites
	n.mountModule(m.Module)
	n.startModuleBackground(m)
	return nil
}

func (n *Node) mountModule(m bmodule.Module) {
	var modTopics []string
	for t, tm := range m.Topics {
		n.topics[t] = tm
		if pc, ok := any(tm).(oemodule.Prechecker); ok {
			n.prechecks[t] = pc
		}
		modTopics = append(modTopics, t)
	}
	for name, ls := range m.Lookups {
		n.lookups[name] = ls
		n.restoreTopics[name] = append(n.restoreTopics[name], modTopics...)
		if rep, ok := ls.(bmodule.Replayer); ok {
			for _, t := range modTopics {
				n.replayers[t] = rep
			}
		}
	}
}

func (n *Node) startModuleBackground(m any) {
	if s, ok := m.(interface{ Start(context.Context) error }); ok {
		n.wg.Go(func() {
			if err := s.Start(n.modCtx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("hub: module background exited: %v", err)
			}
		})
	}
}

func (n *Node) buildEngineAndAssert() error {
	mgrs := make(map[string]engine.TopicManager, len(n.topics))
	syncCfg := make(map[string]engine.SyncConfiguration, len(n.topics))
	for t, tm := range n.topics {
		mgrs[t] = oemodule.TopicManager(tm)
		syncCfg[t] = engine.SyncConfiguration{Type: engine.SyncConfigurationNone}
	}
	lsvcs := make(map[string]engine.LookupService, len(n.lookups))
	for name, ls := range n.lookups {
		lsvcs[name] = wrapTopicScopedLookup(name, oemodule.LookupService(ls))
	}
	eng := engine.NewEngine(&engine.Config{
		Managers:          mgrs,
		LookupServices:    lsvcs,
		Storage:           n.oeStore,
		ChainTracker:      n.tracker,
		SHIPTrackers:      []string{},
		SLAPTrackers:      []string{},
		SyncConfiguration: syncCfg,
	})
	eng.Verifier = n.engineVerifier

	// LightBSV Ruling #55 & Ruling R-h startup assertions (overlay-engine/internal/host/host.go:212-220).
	switch {
	case eng.ChainTracker == nil:
		return errors.New("hub startup assertion failed: engine has no chain tracker")
	case eng.Verifier == nil:
		return errors.New("hub startup assertion failed: engine has no verifier")
	case engine.GetAdmissionStorage(eng.Storage) != nil:
		return errors.New("hub startup assertion failed: storage advertises overlay-admission-v1; must run engine ordinary path")
	case eng.Advertiser != nil || eng.Broadcaster != nil:
		return errors.New("hub startup assertion failed: advertiser or broadcaster configured; overlay host never propagates")
	}
	n.oeEngine = eng
	return nil
}

func (n *Node) engineVerifier(ctx context.Context, tx *transaction.Transaction, txid *chainhash.Hash) error {
	if b, ok := ctx.Value(verifiedBeefKey{}).(*transaction.Beef); ok && b != nil && txid != nil {
		if _, in := b.Transactions[*txid]; in {
			return nil
		}
	}
	if n.spvVerifier == nil || tx == nil {
		return nil
	}
	raw, err := tx.BEEF()
	if err != nil {
		return fmt.Errorf("%w: rebuild BEEF: %w", ErrHubRefused, err)
	}
	vd := n.spvVerifier.Verify(ctx, raw)
	switch vd.Result {
	case oespv.ResultOK:
		n.Telemetry().IncSPVVerification("valid")
		return nil
	case oespv.ResultError:
		n.Telemetry().IncSPVVerification("timeout")
		return fmt.Errorf("%w (%s): %w", ErrHubTransient, vd.Reason, vd.Err)
	default:
		n.Telemetry().IncSPVVerification("invalid")
		return fmt.Errorf("%w (%s): %w", ErrHubRefused, vd.Reason, vd.Err)
	}
}

type oeRestoreSeam struct {
	st engine.Storage
}

func (s *oeRestoreSeam) FindOutput(ctx context.Context, outpoint *transaction.Outpoint, topic string) (*bmodule.Output, error) {
	if s.st == nil || outpoint == nil {
		return nil, nil
	}
	var tp *string
	if topic != "" {
		tp = &topic
	}
	o, err := s.st.FindOutput(ctx, outpoint, tp, nil, true)
	if err != nil || o == nil {
		return nil, err
	}
	return oemodule.Output(o)
}

func (s *oeRestoreSeam) DeleteOutput(ctx context.Context, outpoint *transaction.Outpoint, topic string) error {
	if s.st == nil || outpoint == nil {
		return nil
	}
	return s.st.DeleteOutput(ctx, outpoint, topic)
}

func (s *oeRestoreSeam) DoesAppliedTransactionExist(ctx context.Context, txid *chainhash.Hash, topic string) (bool, error) {
	if s.st == nil || txid == nil {
		return false, nil
	}
	return s.st.DoesAppliedTransactionExist(ctx, &overlay.AppliedTransaction{Txid: txid, Topic: topic})
}

func (s *oeRestoreSeam) DeleteAppliedTransaction(ctx context.Context, txid *chainhash.Hash, topic string) error {
	if s.st == nil || txid == nil {
		return nil
	}
	if d, ok := s.st.(interface {
		DeleteAppliedTransaction(context.Context, *chainhash.Hash, string) error
	}); ok {
		return d.DeleteAppliedTransaction(ctx, txid, topic)
	}
	return oemodule.ErrCannotEvict
}

func (n *Node) restoreOverlayModules(ctx context.Context) error {
	if n.oeStore == nil {
		return nil
	}
	seam := &oeRestoreSeam{st: n.oeStore}
	for name, ls := range n.lookups {
		r, ok := ls.(bmodule.Restorer)
		if !ok {
			continue
		}
		ownTopics := n.restoreTopics[name]
		if len(ownTopics) == 0 {
			continue
		}
		// Stream per-topic batches and release each module's rows immediately after Restore
		// instead of caching all historical BEEF bytes across every lookup simultaneously in RAM.
		for _, topic := range ownTopics {
			var since float64
			for {
				outs, err := n.oeStore.FindUTXOsForTopic(ctx, topic, since, 512, true)
				if err != nil {
					return fmt.Errorf("hub: restore topic %s: %w", topic, err)
				}
				if len(outs) == 0 {
					break
				}
				batch := make([]bmodule.Output, 0, len(outs))
				for _, o := range outs {
					row, cErr := oemodule.Output(o)
					if cErr != nil {
						return cErr
					}
					batch = append(batch, *row)
					if o.Score+1 > since {
						since = o.Score + 1
					}
				}
				if _, err := r.Restore(ctx, batch, seam); err != nil {
					return fmt.Errorf("hub: restore lookup %s topic %s: %w", name, topic, err)
				}
				if len(outs) < 512 {
					break
				}
			}
		}
	}
	return nil
}

func verifyHubAnchorHeadAd(ctx context.Context, ad bstack.AnchorHeadAd, net string, tracker chaintracker.ChainTracker) error {
	if len(ad.AnchorBEEF) == 0 {
		return errors.New("hub: anchor_head missing anchorBeef")
	}
	netTok := bstack.NetTopicToken(net)
	checkHeaders := netTok == "main" || netTok == "test"
	if checkHeaders && tracker == nil {
		return errors.New("hub: anchor_head chain tracker unavailable")
	}
	_, anchorTx, _, pErr := guard.ParseBEEF(ad.AnchorBEEF, guard.DefaultBound)
	if pErr != nil {
		return fmt.Errorf("hub: anchor_head invalid anchorBeef: %w", pErr)
	}
	if anchorTx == nil {
		return errors.New("hub: anchor_head invalid anchorBeef: missing transaction")
	}
	if !strings.EqualFold(anchorTx.TxID().String(), strings.TrimSpace(ad.AnchorTxID)) {
		return errors.New("hub: anchor_head anchorTxid mismatch against anchorBeef")
	}
	st, vr := contracts.VerifyAnchorTxBEEF(ctx, ad.AnchorBEEF, tracker, checkHeaders, 1)
	if !vr.OK || st == nil {
		return fmt.Errorf("hub: anchor_head SPV verification failed (%s): %s", vr.Reason, vr.Detail)
	}
	if st.N != ad.BatchN {
		return fmt.Errorf("hub: anchor_head batchN %d != anchor state %d", ad.BatchN, st.N)
	}
	if !strings.EqualFold(hex.EncodeToString(st.StateHash), strings.TrimSpace(ad.StateHash)) {
		return errors.New("hub: anchor_head stateHash mismatch against anchor state")
	}
	if !strings.EqualFold(hex.EncodeToString(st.MmrRoot), strings.TrimSpace(ad.MmrRoot)) {
		return errors.New("hub: anchor_head mmrRoot mismatch against anchor state")
	}
	return nil
}

func (n *Node) loadOverlayTopicRows(ctx context.Context, topic string) ([]bmodule.Output, error) {
	var rows []bmodule.Output
	var since float64
	for {
		outs, err := n.oeStore.FindUTXOsForTopic(ctx, topic, since, 1000, true)
		if err != nil {
			return nil, fmt.Errorf("hub: restore topic %s: %w", topic, err)
		}
		for _, o := range outs {
			r, cErr := oemodule.Output(o)
			if cErr != nil {
				return nil, cErr
			}
			rows = append(rows, *r)
			if o.Score+1 > since {
				since = o.Score + 1
			}
		}
		if len(outs) < 1000 {
			break
		}
	}
	return rows, nil
}

func (n *Node) loadMarketRecordBEEF(ctx context.Context, op transaction.Outpoint, topic string) ([]byte, error) {
	if n.oeStore == nil {
		return nil, nil
	}
	if n.oeStore.Blobs != nil {
		if raw, err := n.oeStore.Blobs.Get(ctx, op.Txid); err == nil && len(raw) > 0 {
			return raw, nil
		}
	}
	var tp *string
	if topic != "" {
		tp = &topic
	}
	o, err := n.oeStore.FindOutput(ctx, &op, tp, nil, true)
	if err != nil || o == nil || o.Beef == nil {
		return nil, err
	}
	return o.Beef.AtomicBytes(&o.Outpoint.Txid)
}

func (n *Node) lockTopics(topics []string) func() {
	sorted := append([]string(nil), topics...)
	sort.Strings(sorted)
	held := make([]*sync.Mutex, 0, len(sorted))
	for i, t := range sorted {
		if i > 0 && sorted[i-1] == t {
			continue
		}
		v, _ := n.topicLocks.LoadOrStore(t, &sync.Mutex{})
		mu := v.(*sync.Mutex)
		mu.Lock()
		held = append(held, mu)
	}
	return func() {
		for _, h := range slices.Backward(held) {
			h.Unlock()
		}
	}
}
