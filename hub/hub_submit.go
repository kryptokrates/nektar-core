package hub

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/fabric"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/lightwebinc/bcommon/guard"
	bmodule "github.com/lightwebinc/bcommon/module"
	bdnsmod "github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
	bstoremod "github.com/lightwebinc/bstore/module"
	"github.com/lightwebinc/bstore/storerec"
	bwebmod "github.com/lightwebinc/bweb/module"
	"github.com/lightwebinc/bweb/siterec"
	oespv "github.com/lightwebinc/overlay-bridge/pkg/spv"
	oemodule "github.com/lightwebinc/overlay-engine/pkg/module"
	"github.com/lightwebinc/shard-common/interest"
	"github.com/lightwebinc/teranode-bridge/registry"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-core/sysutil"
)

func isAtomicBEEF(raw []byte) bool {
	return len(raw) >= 4 && raw[0] == 0x01 && raw[1] == 0x01 && raw[2] == 0x01 && raw[3] == 0x01
}

// Submit runs one BRC-22 submission through LightBSV's exact pipeline:
// single-pass ParseBeef -> overlay-bridge/pkg/spv (FinalityIgnore) -> MinFeeSatPerKB -> bmodule.WithSubmission ->
// Precheck (outside topic lock) -> sorted per-topic locks -> oestore.WithAppliedMemo -> Engine.SubmitParsedBeef.
func (n *Node) Submit(ctx context.Context, rawBEEF []byte, topics []string) (overlay.Steak, error) {
	return n.submit(ctx, rawBEEF, topics, false)
}

// SubmitBridgeVerified is Submit for a loopback submission whose X-Overlay-Bridge-Verified HMAC
// passed bridgeTrust.Verify: runs every SPV check except re-executing scripts (SkipScripts: true).
func (n *Node) SubmitBridgeVerified(ctx context.Context, rawBEEF []byte, topics []string) (overlay.Steak, error) {
	return n.submit(ctx, rawBEEF, topics, true)
}

func (n *Node) submit(ctx context.Context, rawBEEF []byte, topics []string, skipScripts bool) (overlay.Steak, error) {
	cleanTopics, err := n.normalizeAndResolveTopics(topics)
	if err != nil {
		return nil, err
	}
	if len(rawBEEF) == 0 {
		return nil, fmt.Errorf("%w: empty BEEF", ErrHubRefused)
	}
	if n.dataDir != "" {
		if dErr := sysutil.CheckDiskCircuitBreaker(n.dataDir, 256<<20, 0.02); dErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrHubTransient, dErr)
		}
	}
	beef, tx, txid, err := guard.ParseBEEF(rawBEEF, guard.DefaultBound)
	if err != nil || tx == nil || txid == nil {
		return nil, fmt.Errorf("%w: malformed BEEF: %w", ErrHubRefused, err)
	}
	if n.denyList != nil {
		if reason, blocked := n.denyList.Check(policy.DenyKindTxID, txid.String()); blocked {
			return nil, fmt.Errorf("%w: %s", ErrHubTakedown, reason)
		}
	}
	linked := beef.FindAtomicTransactionByHash(txid)
	if linked == nil {
		linked = tx
	}

	verifier := n.spvVerifier
	if skipScripts && n.spvSkipScripts != nil {
		verifier = n.spvSkipScripts
	}
	if verifier != nil && n.tracker != nil {
		vd := verifier.Verify(ctx, rawBEEF)
		switch vd.Result {
		case oespv.ResultOK:
			n.Telemetry().IncSPVVerification("valid")
		case oespv.ResultError:
			n.Telemetry().IncSPVVerification("timeout")
			return nil, fmt.Errorf("%w: SPV reached no verdict (%s): %w", ErrHubTransient, vd.Reason, vd.Err)
		default:
			n.Telemetry().IncSPVVerification("invalid")
			return nil, fmt.Errorf("%w: SPV refused (%s): %w", ErrHubRefused, vd.Reason, vd.Err)
		}
	}

	if n.minFeeSatPerKB > 0 {
		fee, fErr := linked.GetFee()
		if fErr != nil {
			return nil, fmt.Errorf("%w: fee: %w", ErrHubRefused, fErr)
		}
		sz := uint64(linked.Size())
		if fee*1000 < n.minFeeSatPerKB*sz {
			return nil, fmt.Errorf("%w: fee %d sat for %d bytes is below %d sat/kB", ErrHubRefused, fee, sz, n.minFeeSatPerKB)
		}
	}

	admittedRcpt, forwardRelayHdr, relayErr := n.inspectAndGateBboxRelayBounty(ctx, linked, cleanTopics, skipScripts)
	if relayErr != nil {
		return nil, relayErr
	}

	ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	ectx = context.WithValue(ectx, verifiedBeefKey{}, beef)
	ectx = bmodule.WithSubmission(ectx, rawBEEF)
	ectx = bstack.WithParsedMarketTx(ectx, linked, txid)

	var pcs [4]oemodule.Prechecker
	pcSlice := pcs[:0]
	n.mu.RLock()
	for _, t := range cleanTopics {
		if pc := n.prechecks[t]; pc != nil {
			pcSlice = append(pcSlice, pc)
		}
	}
	n.mu.RUnlock()
	for _, pc := range pcSlice {
		ectx = pc.Precheck(ectx)
	}

	atomicBytes := rawBEEF
	if !isAtomicBEEF(rawBEEF) {
		atomicBytes, err = beef.AtomicBytes(txid)
		if err != nil {
			return nil, fmt.Errorf("%w: atomic BEEF: %w", ErrHubRefused, err)
		}
	}

	n.holdGate.RLock()
	defer n.holdGate.RUnlock()

	if n.oeStore != nil {
		if preCtx, pErr := n.oeStore.PrestageBlob(ectx, *txid, atomicBytes); pErr == nil {
			ectx = preCtx
		}
	}

	dir := registry.Submitted
	if skipScripts {
		dir = registry.Delivered
	}
	unseenBytes := make(map[string]bool, len(cleanTopics))
	for _, t := range cleanTopics {
		unseenBytes[t] = n.guard == nil || !n.guard.Seen(atomicBytes, t)
	}

	unlock := n.lockTopics(cleanTopics)
	defer unlock()

	ectx = n.oeStore.WithAppliedMemo(ectx)
	applied := make(map[string]bool, len(cleanTopics))
	anyAppliedBefore := false
	for _, t := range cleanTopics {
		ok, aErr := n.oeStore.DoesAppliedTransactionExist(ectx, &overlay.AppliedTransaction{Txid: txid, Topic: t})
		if aErr == nil {
			applied[t] = ok
			if ok {
				anyAppliedBefore = true
			}
			n.oeStore.RememberApplied(ectx, *txid, t, ok)
		}
	}

	steak, err := n.oeEngine.SubmitParsedBeef(ectx, beef, txid, cleanTopics, atomicBytes, nil, engine.SubmitModeCurrent, nil)
	if err != nil {
		if !anyAppliedBefore && n.oeStore != nil && n.oeStore.Blobs != nil {
			if existing, fErr := n.oeStore.FindOutputsForTransaction(ectx, txid, false); fErr == nil && len(existing) == 0 {
				_ = n.oeStore.Blobs.Delete(ectx, *txid)
			}
		}
		if errors.Is(err, bstack.ErrMarketTakedown) {
			return nil, fmt.Errorf("%w: %w", ErrHubTakedown, err)
		}
		var rf oemodule.Refusal
		switch {
		case errors.Is(err, engine.ErrUnknownTopic):
			return nil, fmt.Errorf("%w: %w", ErrHubRefused, err)
		case errors.Is(err, context.DeadlineExceeded):
			return nil, fmt.Errorf("%w: %w", ErrHubTransient, err)
		case errors.As(err, &rf) && rf.Refused():
			return nil, fmt.Errorf("%w: %w", ErrHubRefused, err)
		default:
			return nil, fmt.Errorf("%w: %w", ErrHubRefused, err)
		}
	}
	// If zero outputs were admitted across all topics, unlink the prestaged blob only when no other topic holds txid.
	admittedAny := false
	for _, instr := range steak {
		if instr != nil && len(instr.OutputsToAdmit) > 0 {
			admittedAny = true
			break
		}
	}
	if !admittedAny && !anyAppliedBefore && n.oeStore != nil && n.oeStore.Blobs != nil {
		if existing, fErr := n.oeStore.FindOutputsForTransaction(ectx, txid, false); fErr == nil && len(existing) == 0 {
			_ = n.oeStore.Blobs.Delete(ectx, *txid)
		}
	}

	// DEV-04 & DEV-10 (Paper 006 §4.1, Paper 008 §3):
	//  - Suppress byte-identical echo loops via overlay-bridge/guard (keyed on SHA-256d(atomicBytes), TopicID).
	//  - Accept and fan out proof-refreshed BEEFs (same txid, new atomicBytes carrying a verified mined MerklePath).
	hasMinedProof := linked.MerklePath != nil
	var admittedTopics []string
	for _, t := range cleanTopics {
		ai := steak[t]
		firstSight := ai != nil && len(ai.OutputsToAdmit) > 0 && !applied[t]
		proofUpgrade := applied[t] && unseenBytes[t] && hasMinedProof
		if proofUpgrade && n.oeStore != nil {
			_ = n.oeStore.PutRawBlob(ectx, *txid, atomicBytes)
			if n.marketLS != nil {
				for vout := range linked.Outputs {
					_ = n.marketLS.RefreshProof(transaction.Outpoint{Txid: *txid, Index: uint32(vout)}, t, atomicBytes)
				}
			}
		}
		if (firstSight || proofUpgrade) && (n.guard == nil || n.guard.MarkIfUnseen(atomicBytes, t, dir)) {
			admittedTopics = append(admittedTopics, t)
		}
	}
	if admittedRcpt != nil {
		n.sweepRelayBountiesForReceipt(ectx, admittedRcpt)
	}
	if len(admittedTopics) > 0 {
		n.notifyLocalAdmissions(admittedTopics, atomicBytes)
		if n.peerPusher != nil {
			if nextTTL, visited, excludePeer, ok := resolveForwardPushHop(ctx, n.nodePushID, n.maxPushHops); ok {
				n.peerPusher.OfferWithHopAndRelay(admittedTopics, atomicBytes, nextTTL, visited, excludePeer, forwardRelayHdr)
			}
		}
	}
	return steak, nil
}

func (n *Node) notifyLocalAdmissions(admittedTopics []string, atomicBytes []byte) {
	if n.fabricSrv != nil {
		n.fabricSrv.Fanout(admittedTopics, atomicBytes, netip.Addr{})
	}
	if n.sseTopics != nil {
		n.sseTopics.Publish(admittedTopics, atomicBytes)
		n.sseTopics.PublishCarrierWakeups(admittedTopics, atomicBytes)
	}
	now := time.Now()
	n.mu.Lock()
	for _, t := range admittedTopics {
		if isDynamicEphemeralMarketTopic(n.net, t) {
			n.dynTopicSeen[t] = now
		}
	}
	bus := n.eventBus
	n.mu.Unlock()
	if bus != nil {
		for _, t := range admittedTopics {
			bus.Publish("hub:admit", t, nil)
		}
	}
}

func (n *Node) normalizeAndResolveTopics(topics []string) ([]string, error) {
	clean := make([]string, 0, len(topics))
	seen := make(map[string]bool, len(topics))
	for _, t := range topics {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		if _, ok := n.resolveTopicManager(t); !ok {
			if err := bstack.CheckBRC87Topic(t); err != nil {
				return nil, fmt.Errorf("%w: %q: %w", ErrHubRefused, t, err)
			}
			return nil, fmt.Errorf("%w: topic %q is not carried on this host", ErrHubRefused, t)
		}
		seen[t] = true
		clean = append(clean, t)
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("%w: X-Topics header with 1..15 topics is required", ErrHubRefused)
	}
	if len(clean) > 15 {
		return nil, fmt.Errorf("%w: X-Topics exceeds BRC-149 maximum of 15 topics", ErrHubRefused)
	}
	return clean, nil
}

func (n *Node) resolveTopicManager(topic string) (bmodule.TopicManager, bool) {
	n.mu.RLock()
	if tm, ok := n.topics[topic]; ok {
		n.mu.RUnlock()
		return tm, true
	}
	netTok := bstack.NetTopicToken(n.net)
	feedPrefix := "tm_nektar_" + netTok + "_feed_"
	var ownerLane string
	if after, ok := strings.CutPrefix(topic, feedPrefix); ok && len(after) > 0 {
		ownerLane = "tm_nektar_" + netTok + "_" + after[:1]
	} else if hall, ok := strings.CutPrefix(topic, bstack.TopicPrefix); ok && bstack.CheckMarketHall(hall) == nil {
		ownerLane = bstack.LaneOf(n.net, hall)
	} else {
		n.mu.RUnlock()
		return nil, false
	}
	if ownerLane != "" {
		if _, owns := n.topics[ownerLane]; !owns {
			n.mu.RUnlock()
			return nil, false
		}
	}
	n.mu.RUnlock()

	dyn := bstack.DynamicTopicForMarket(n.net, topic)
	if dyn == nil {
		return nil, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if existing, exists := n.topics[topic]; exists {
		return existing, true
	}
	if ownerLane != "" {
		if _, owns := n.topics[ownerLane]; !owns {
			return nil, false
		}
	}
	dyn.Outpoints = n.marketLS
	dyn.Deny = n.denyList
	if len(n.topics) < maxDynamicMarketTopics {
		n.topics[topic] = dyn
		n.prechecks[topic] = dyn
		if n.dynTopicSeen != nil {
			n.dynTopicSeen[topic] = time.Now()
		}
		if n.oeEngine != nil {
			n.oeEngine.RegisterTopicManager(topic, oemodule.TopicManager(dyn))
		}
	}
	return dyn, true
}

// Lookup delegates BRC-24 lookup questions directly to go-overlay-services Engine.Lookup (single execution).
func (n *Node) Lookup(ctx context.Context, question *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	if question == nil || strings.TrimSpace(question.Service) == "" {
		return nil, errors.New("hub: lookup service is required")
	}
	return n.oeEngine.Lookup(ctx, question)
}

// Hold pauses admissions at the engine door while a consistent store + state-dir checkpoint runs.
func (n *Node) Hold() func() {
	n.holdGate.Lock()
	var once sync.Once
	return func() { once.Do(n.holdGate.Unlock) }
}

// Checkpoint writes an atomic snapshot of the overlay-engine index and optionally BEEF blobs into destDir.
func (n *Node) Checkpoint(ctx context.Context, destDir string, includeBlobs bool) error {
	release := n.Hold()
	defer release()
	if n.oeStore == nil {
		return nil
	}
	return n.oeStore.CheckpointTo(ctx, destDir, includeBlobs)
}

// RegisterBdnsZone dynamically mounts a 32-byte bdns zone onto ls_bdns and Engine.
func (n *Node) RegisterBdnsZone(ctx context.Context, zone [32]byte) (string, error) {
	if n == nil {
		return "", errors.New("hub: nil node")
	}
	topic := zonerec.Topic(zone)
	n.mu.Lock()
	if _, exists := n.topics[topic]; exists {
		n.mu.Unlock()
		return topic, nil
	}
	if n.bdnsMounted == nil {
		m, err := bdnsmod.Mount(n.host, &bdnsmod.Config{MaxBEEF: zonerec.DefaultMaxBEEF}, n.tracker, nil)
		if err != nil {
			n.mu.Unlock()
			return "", err
		}
		n.bdnsMounted = m
		n.mountModule(m.Module)
		n.startModuleBackground(m)
	}
	tm, err := bdnsmod.NewTopicManager(n.host, zonerec.Admitter{
		Zone:    zone,
		Headers: n.tracker,
		MaxBEEF: zonerec.DefaultMaxBEEF,
		View:    n.bdnsMounted.LS.Carry(zone),
	})
	if err != nil {
		n.mu.Unlock()
		return "", err
	}
	n.topics[topic] = tm
	n.restoreTopics[zonerec.LookupService] = append(n.restoreTopics[zonerec.LookupService], topic)
	n.oeEngine.RegisterTopicManager(topic, oemodule.TopicManager(tm))
	ls := n.bdnsMounted.LS
	n.mu.Unlock()

	if rows, rErr := n.loadOverlayTopicRows(ctx, topic); rErr == nil && len(rows) > 0 {
		_, _ = ls.Restore(ctx, rows, &oeRestoreSeam{st: n.oeStore})
	}
	return topic, nil
}

// RegisterBwebSite dynamically mounts a 32-byte bweb site ID onto ls_bweb and Engine.
func (n *Node) RegisterBwebSite(ctx context.Context, site [32]byte) (string, error) {
	if n == nil {
		return "", errors.New("hub: nil node")
	}
	topic := siterec.Topic(site)
	n.mu.Lock()
	if _, exists := n.topics[topic]; exists {
		n.mu.Unlock()
		return topic, nil
	}
	nextSites := append(append([][32]byte(nil), n.bwebSites...), site)
	m, err := bwebmod.Mount(n.host, &bwebmod.Config{Sites: nextSites, MaxBEEF: siterec.DefaultMaxBEEF}, n.tracker, nil)
	if err != nil {
		n.mu.Unlock()
		return "", err
	}
	n.bwebMounted = m
	if m.LS != nil && n.tracker != nil {
		m.LS.Tip = n.tracker.CurrentHeight
	}
	n.bwebSites = nextSites
	n.mountModule(m.Module)
	for t, tm := range m.Module.Topics {
		n.oeEngine.RegisterTopicManager(t, oemodule.TopicManager(tm))
	}
	for name, ls := range m.Module.Lookups {
		n.oeEngine.RegisterLookupService(name, wrapTopicScopedLookup(name, oemodule.LookupService(ls)))
	}
	topicsToRestore := append([]string(nil), n.restoreTopics[siterec.LookupService]...)
	ls := m.LS
	n.mu.Unlock()

	var rows []bmodule.Output
	for _, tp := range topicsToRestore {
		if tpRows, rErr := n.loadOverlayTopicRows(ctx, tp); rErr == nil {
			rows = append(rows, tpRows...)
		}
	}
	if ls != nil {
		if _, rErr := ls.Restore(ctx, rows, &oeRestoreSeam{st: n.oeStore}); rErr != nil {
			log.Printf("hub: restore ls_bweb after RegisterBwebSite: %v", rErr)
		}
	}
	return topic, nil
}

// RegisterBstoreBucket dynamically mounts a bstore bucket and served chain (<bucket>|<owner>|<id>)
// onto tm_bstore_<bucket>, ls_bstore, and Engine so object/list queries return verifiable proofs.
func (n *Node) RegisterBstoreBucket(ctx context.Context, bucket string, ownerPub []byte, bucketID [32]byte) error {
	if n == nil {
		return errors.New("hub: nil node")
	}
	bucket = strings.TrimSpace(bucket)
	if err := storerec.CheckBucket(bucket); err != nil {
		return fmt.Errorf("hub: invalid bstore bucket %q: %w", bucket, err)
	}
	if len(ownerPub) != 33 {
		return errors.New("hub: RegisterBstoreBucket requires 33-byte compressed owner pubkey")
	}
	servedKey := bucket + "|" + hex.EncodeToString(ownerPub) + "|" + hex.EncodeToString(bucketID[:])

	n.mu.Lock()
	hasBucket := slices.Contains(n.bstoreBuckets, bucket)
	hasServed := slices.Contains(n.bstoreServed, servedKey)
	if hasBucket && hasServed {
		n.mu.Unlock()
		return nil
	}
	nextBuckets := append([]string(nil), n.bstoreBuckets...)
	if !hasBucket {
		nextBuckets = append(nextBuckets, bucket)
	}
	nextServed := append([]string(nil), n.bstoreServed...)
	if !hasServed {
		nextServed = append(nextServed, servedKey)
	}
	stDir := n.bstoreStateDir
	if stDir == "" {
		stDir = filepath.Join(n.dataDir, "state", "bstore")
		_ = os.MkdirAll(stDir, 0o700)
		n.bstoreStateDir = stDir
	}
	oldMod := n.bstoreMounted
	if oldMod != nil {
		_ = oldMod.Close()
	}
	bsCfg := &bstoremod.Config{
		Buckets:        nextBuckets,
		Served:         nextServed,
		StateDir:       stDir,
		KeepDays:       bstoremod.FloorKeepDays,
		PendingDays:    bstoremod.FloorPendingDays,
		OtherHours:     bstoremod.FloorOtherHours,
		MaxBEEF:        storerec.DefaultMaxBEEF,
		MaxSweepInputs: storerec.DefaultMaxSweepInputs,
		JournalSync:    bstoremod.DefaultJournalSyncMs * time.Millisecond,
	}
	m, err := bstoremod.Mount(n.host, bsCfg, nil, nil, n.tracker, nil)
	if err != nil {
		n.mu.Unlock()
		return fmt.Errorf("hub: remount bstore for %s: %w", bucket, err)
	}
	n.bstoreMounted = m
	n.bstoreBuckets = nextBuckets
	n.bstoreServed = nextServed
	n.mountModule(m.Module)
	n.modClosers = append(n.modClosers, m)
	for t, tm := range m.Module.Topics {
		n.oeEngine.RegisterTopicManager(t, oemodule.TopicManager(tm))
	}
	for name, ls := range m.Module.Lookups {
		n.oeEngine.RegisterLookupService(name, wrapTopicScopedLookup(name, oemodule.LookupService(ls)))
	}
	topicsToRestore := append([]string(nil), n.restoreTopics[storerec.LookupService]...)
	ls := m.LS
	n.mu.Unlock()

	var rows []bmodule.Output
	for _, tp := range topicsToRestore {
		if tpRows, rErr := n.loadOverlayTopicRows(ctx, tp); rErr == nil {
			rows = append(rows, tpRows...)
		}
	}
	if ls != nil {
		if _, rErr := ls.Restore(ctx, rows, &oeRestoreSeam{st: n.oeStore}); rErr != nil {
			log.Printf("hub: restore ls_bstore after RegisterBstoreBucket(%s): %v", bucket, rErr)
		}
	}
	return nil
}

func (n *Node) initFabricServer(cfg Config, getenv func(string) string) error {
	allowCIDRs := cfg.FabricAllowCIDRs
	if len(allowCIDRs) == 0 {
		if raw := strings.TrimSpace(getenv("NEKTAR_FABRIC_ALLOW_CIDRS")); raw != "" {
			parsed, err := fabric.ParseAllowPrefixes(raw)
			if err != nil {
				return fmt.Errorf("hub: NEKTAR_FABRIC_ALLOW_CIDRS: %w", err)
			}
			allowCIDRs = parsed
		}
	}
	if cfg.LanRelayConfig != nil {
		lrCfg := *cfg.LanRelayConfig
		if len(lrCfg.AllowPrefixes) == 0 && len(allowCIDRs) > 0 {
			lrCfg.AllowPrefixes = allowCIDRs
		}
		lr, err := fabric.StartLanRelayServer(context.Background(), lrCfg)
		if err != nil {
			return fmt.Errorf("hub: start lan-relay: %w", err)
		}
		n.lanRelay = lr
	}
	udpListen := strings.TrimSpace(cfg.FabricUDPListen)
	if udpListen == "" {
		udpListen = strings.TrimSpace(getenv("NEKTAR_HUB_BRC223_UDP"))
	}
	if !cfg.EnableFabric && udpListen == "" {
		return nil
	}
	fSrv, fErr := fabric.StartHubInterestServer(context.Background(), fabric.HubConfig{
		UDPListen:       udpListen,
		AllowPrefixes:   allowCIDRs,
		OnTopicInterest: func(_ interest.TopicID, _ bool) {},
	})
	if fErr != nil {
		return fmt.Errorf("hub: start BRC-223 fabric: %w", fErr)
	}
	n.fabricSrv = fSrv
	return nil
}
