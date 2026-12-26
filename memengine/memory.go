package memengine

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/eventbus"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/merkle"
)

type cachedGoGitProjection struct {
	proj    *memrepo.GoGitProjection
	commits []memrepo.CommitObject
	trees   map[string]memrepo.TreeObject
	blobs   map[string]memrepo.BlobObject
}

const (
	ReceiptsShard    = verifycore.ReceiptsShard
	DealsShard       = verifycore.DealsShard
	PoliciesShard    = verifycore.PoliciesShard
	OntologyShard    = verifycore.OntologyShard
	RevocationsShard = verifycore.RevocationsShard
	IdentityShard    = verifycore.IdentityShard
	AccessLogShard   = verifycore.AccessLogShard
	DecisionsShard   = verifycore.DecisionsShard
)

// IsSystemShard reports whether shard is a reserved internal Memory-as-Law shard anchored by NektarAnchor.
func IsSystemShard(shard string) bool { return verifycore.IsSystemShard(shard) }

func isValidShardRune(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '.' || c == '_' || c == '/' || c == '-'
}

// IsPrivilegedSchemaShard reports whether shard lives in the legacy reserved `ont-*` / `bridge-*` namespaces.
func IsPrivilegedSchemaShard(shard string) bool {
	s := strings.ToLower(strings.TrimSpace(shard))
	return strings.HasPrefix(s, "ont-") || strings.HasPrefix(s, "bridge-")
}

// ValidateExternalImportShardName enforces safe shard names for untrusted external
// capsule and peer-pack imports, blocking both reserved system shards and privileged
// `ont-*` / `bridge-*` rule namespaces.
func ValidateExternalImportShardName(shard string) error {
	if err := ValidateShardName(shard, false); err != nil {
		return err
	}
	if IsPrivilegedSchemaShard(shard) {
		return fmt.Errorf("memory: untrusted external import cannot target privileged ontology/bridge shard %q", shard)
	}
	return nil
}

// ValidateShardName enforces safe, bounded shard names and blocks external access to reserved system shards.
func ValidateShardName(shard string, allowSystem bool) error {
	s := strings.TrimSpace(shard)
	if s == "" {
		return errors.New("memory: shard name is required")
	}
	if len(s) > 128 {
		return errors.New("memory: shard name exceeds 128 characters")
	}
	if IsSystemShard(s) {
		if allowSystem {
			return nil
		}
		return errors.New("memory: reserved system shard cannot be targeted directly")
	}
	if strings.Contains(s, "..") || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") {
		return fmt.Errorf("memory: invalid shard name %q", shard)
	}
	for _, c := range s {
		if !isValidShardRune(c) {
			return fmt.Errorf("memory: invalid character in shard name %q", shard)
		}
	}
	return nil
}

// SupersessionEvent notifies subscribers (Grade S live SSE feeds) when a new fragment supersedes an older one.
type SupersessionEvent struct {
	Shard         string `json:"shard"`
	NewSeq        int64  `json:"newSeq"`
	NewLeaf       string `json:"newLeaf"`
	NewHDP        string `json:"newHdp"`
	SupersededSeq int64  `json:"supersededSeq"`
	OntologyID    string `json:"ontologyId,omitempty"`
	EdgesRoot     string `json:"edgesRoot,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Timestamp     int64  `json:"timestamp"`
}

// Config configures a core verifiable memory Service instance.
type Config struct {
	PolicyText     string
	PolicyDAGRules []string
	DatalogRules   []string
	VerifyBaseURL  string
	ModelID        reasoning.ModelIdentity
	EventBus       *eventbus.Bus
	UnattendedMode bool
	Hooks          Hooks
}

// OntologyCommitResult summarizes a batch of DL-Lite / OWL 2 RL / deontic axioms committed to __ontology__.
type OntologyCommitResult struct {
	OntologyHead string                    `json:"ontologyHead"`
	Axioms       []reasoning.OntologyAxiom `json:"axioms"`
	RuleRefs     []reasoning.FragmentRef   `json:"ruleRefs"`
	AnchorTxID   string                    `json:"anchorTxid,omitempty"`
}

// Service is the shared pure-Go verifiable memory engine composing SQLite WAL persistence,
// BSV chain custody, Rúnar NektarAnchor SPV/MMR verification, CLKA v3 lattice encryption,
// LightBSV Borg/CHIRP storage, Git-compatible memrepo DAGs, 0x02 execution traces, and
// proof-carrying nektarr1.* receipts.
type Service struct {
	mu                  sync.RWMutex
	keyMu               sync.Mutex
	hookWG              sync.WaitGroup
	shardLocks          [64]sync.Mutex
	anchorLocks         [64]sync.Mutex
	writeCoalescer      [64]shardCoalesceSlot
	publicChirpMu       sync.RWMutex
	publicChirps        map[[32]byte]struct{}
	projCacheMu         sync.RWMutex
	projCache           map[string]*cachedGoGitProjection
	mergedCapMu         sync.RWMutex
	mergedCapsules      map[string]string
	db                  *store.DB
	port                *chain.Port
	groups              *bstack.GroupRegistry
	lattice             *lattice.Manager
	objects             bstack.ObjectStore
	policyText          string
	policyCommit        *policy.PolicyCommitment
	policyRef           *reasoning.FragmentRef
	rules               []string
	committedRules      []reasoning.CommittedRule
	ontologyHead        string
	verifyBaseURL       string
	modelID             reasoning.ModelIdentity
	bus                 *eventbus.Bus
	hooks               Hooks
	onRemember          func(shard string)
	onSupersede         func(ev SupersessionEvent)
	anchorHoldMu        sync.RWMutex
	anchorHoldFn        func(space string, seq int64) bool
	sponsorMu           sync.RWMutex
	sponsorNotarizeURLs []string
	sponsorHTTP         *http.Client
	revMu               sync.RWMutex
	revocationSMT       *merkle.SparseMerkleTree
	auditMu             sync.RWMutex
	auditStreamName     string
	auditStream         *bstack.BlogsStreamProducer
	auditPublish        func(ctx context.Context, topic string, beef []byte) error
	spvBatchCacheMu     sync.RWMutex
	spvBatchCache       map[string]*cachedVerifiedRecallBatch
	spvBatchSF          singleflight.Group
	anchorRootsMu       sync.Mutex
	anchorRoots         any
	unattendedMode      bool
	custodyMode         CustodyMode
	activeKeyRing       *lattice.KeyRing
	remoteSigner        RemoteSigner
}

func loadPublicChirpAllowlist(db *store.DB) map[[32]byte]struct{} {
	pubChirps := make(map[[32]byte]struct{})
	if dbHashes, hErr := db.ListPublicChirpHashes(); hErr == nil {
		for _, hx := range dbHashes {
			if b, err := hex.DecodeString(strings.TrimSpace(hx)); err == nil && len(b) == 32 {
				var arr [32]byte
				copy(arr[:], b)
				pubChirps[arr] = struct{}{}
			}
		}
	}
	return pubChirps
}

// DefaultUniversalVerifyBaseURL is the local node verification route for `nektarr1.*` receipt tokens
// (zero dependency on any hosted verifier portal).
const DefaultUniversalVerifyBaseURL = "/v1/verify/"

// New constructs a core verifiable memory Service.
func New(db *store.DB, port *chain.Port, groups *bstack.GroupRegistry, objects bstack.ObjectStore, cfg Config) (*Service, error) {
	if db == nil || port == nil {
		return nil, errors.New("memory: db and chain port are required")
	}
	if groups == nil {
		groups = bstack.NewGroupRegistry()
	}
	if objects == nil {
		objects = bstack.NewMemoryObjectStore()
	}
	pol := strings.TrimSpace(cfg.PolicyText)
	if pol == "" && len(cfg.PolicyDAGRules) > 0 {
		pol = strings.Join(cfg.PolicyDAGRules, "\n")
	}
	var pc *policy.PolicyCommitment
	if pol != "" {
		pc = &policy.PolicyCommitment{
			Name: "default",
			Text: pol,
			Hash: core.ToHex(core.DSHA256(core.Concat([]byte("nektar:policy:v1"), []byte(pol)))),
		}
	} else {
		pc = &policy.PolicyCommitment{
			Name: "default",
			Text: "",
			Hash: core.ToHex(core.DSHA256([]byte("nektar:policy:default:v1"))),
		}
	}
	rules := append([]string(nil), cfg.DatalogRules...)
	baseURL := strings.TrimSpace(cfg.VerifyBaseURL)
	if baseURL == "" {
		baseURL = DefaultUniversalVerifyBaseURL
	} else if !strings.HasSuffix(baseURL, "#") && !strings.HasSuffix(baseURL, "/") {
		baseURL = strings.TrimRight(baseURL, "/")
	}
	mid := cfg.ModelID
	if mid.Kind == "" {
		mid = reasoning.ModelIdentity{Kind: "api", Provider: "nektar", Release: "v0.1"}
	}
	if port != nil {
		net := port.Network()
		groups.SetRequireOnChainBorg(net == "main" || net == "testnet")
	}
	if err := groups.SetPersistence(&dbGroupStore{db: db, port: port}); err != nil {
		return nil, fmt.Errorf("memory: load borg groups: %w", err)
	}
	latMgr := lattice.NewManager(port.DeriveLatticeRoot)
	if port != nil {
		latMgr.AttachTwoPartyECDH(port.DeriveLatticeRootWithCounterparty, port.DefaultLatticeCounterpartyPub)
	}
	if err := latMgr.SetPersistence(&dbLatticeStore{db: db}); err != nil {
		return nil, fmt.Errorf("memory: load lattice states: %w", err)
	}
	pubChirps := loadPublicChirpAllowlist(db)
	bus := cfg.EventBus
	if bus == nil {
		bus = eventbus.New()
	}
	unattended := cfg.UnattendedMode || strings.TrimSpace(os.Getenv("NEKTAR_UNATTENDED")) == "1"
	svc := &Service{
		publicChirps:   pubChirps,
		db:             db,
		port:           port,
		groups:         groups,
		lattice:        latMgr,
		objects:        objects,
		policyText:     pol,
		policyCommit:   pc,
		rules:          rules,
		verifyBaseURL:  baseURL,
		modelID:        mid,
		bus:            bus,
		hooks:          cfg.Hooks,
		revocationSMT:  hydrateRevocationSMT(db),
		unattendedMode: unattended,
	}
	return svc, nil
}

func strictStoredFragmentHDPValid(f store.FragmentRecord) bool {
	if len(f.Provenance) == 0 {
		return false
	}
	hdpB, err := hex.DecodeString(strings.TrimSpace(f.HDP))
	if err != nil || len(hdpB) != 32 {
		return false
	}
	return core.VerifyHDP(f.Data, f.Provenance, hdpB)
}

// AllowPublicChirpHashes registers CHIRP DAG object hashes that may be fetched unauthenticated via /v1/chirp/{hash}
// and persists the allowlist incrementally in SQLite in O(k) so intentionally published packs survive daemon restarts.
func (s *Service) AllowPublicChirpHashes(hashes ...[32]byte) {
	if len(hashes) == 0 {
		return
	}
	var newHex []string
	s.publicChirpMu.Lock()
	for _, h := range hashes {
		if _, exists := s.publicChirps[h]; !exists {
			s.publicChirps[h] = struct{}{}
			newHex = append(newHex, hex.EncodeToString(h[:]))
		}
	}
	s.publicChirpMu.Unlock()
	if len(newHex) > 0 && s.db != nil {
		if err := s.db.AllowPublicChirpHashes(newHex, time.Now().Unix()); err != nil {
			log.Printf("memory: persist public chirp hashes: %v", err)
		}
	}
}

// RevokePublicChirpHashes removes CHIRP DAG object hashes from the public unauthenticated allowlist
// and deletes them incrementally in SQLite in O(k) (called when shredding forgotten fragments).
func (s *Service) RevokePublicChirpHashes(hashes ...[32]byte) {
	if len(hashes) == 0 {
		return
	}
	var delHex []string
	s.publicChirpMu.Lock()
	for _, h := range hashes {
		if _, exists := s.publicChirps[h]; exists {
			delete(s.publicChirps, h)
			delHex = append(delHex, hex.EncodeToString(h[:]))
		}
	}
	s.publicChirpMu.Unlock()
	if len(delHex) > 0 && s.db != nil {
		if err := s.db.RevokePublicChirpHashes(delHex); err != nil {
			log.Printf("memory: revoke public chirp hashes: %v", err)
		}
	}
}

// IsPublicChirp reports whether hash h belongs to an intentionally published public CHIRP closure.
func (s *Service) IsPublicChirp(h [32]byte) bool {
	s.publicChirpMu.RLock()
	_, ok := s.publicChirps[h]
	s.publicChirpMu.RUnlock()
	return ok
}

func (s *Service) lockShard(shard string) func() {
	m := &s.shardLocks[s.shardSlotIndex(shard)]
	m.Lock()
	return m.Unlock
}

func (s *Service) lockAnchor(shard string) func() {
	m := &s.anchorLocks[s.shardSlotIndex(shard)]
	m.Lock()
	return m.Unlock
}

// SetOnRemember registers an optional hook invoked whenever a new fragment is committed to a shard
// (used to trigger debounced batch-anchor scheduling).
func (s *Service) SetOnRemember(fn func(shard string)) {
	s.mu.Lock()
	s.onRemember = fn
	s.mu.Unlock()
}

// SetOnSupersede registers an optional hook invoked whenever a non-dedup fragment supersedes
// an older fragment via Supersedes or core.RefinementSupersedes (powering Grade S live SSE feeds).
func (s *Service) SetOnSupersede(fn func(ev SupersessionEvent)) {
	s.mu.Lock()
	s.onSupersede = fn
	s.mu.Unlock()
}

// SetEventBus attaches the process-wide zero-polling EventBus for instant shard & Grade S notifications.
func (s *Service) SetEventBus(b *eventbus.Bus) {
	s.mu.Lock()
	s.bus = b
	s.mu.Unlock()
}

// EventBus returns the attached EventBus, if any.
func (s *Service) EventBus() *eventbus.Bus {
	s.mu.RLock()
	b := s.bus
	s.mu.RUnlock()
	return b
}

func (s *Service) notifyRemember(shard string) {
	if strings.TrimSpace(shard) == "" {
		return
	}
	s.mu.RLock()
	hook := s.onRemember
	bus := s.bus
	s.mu.RUnlock()
	if bus != nil {
		bus.Publish("shard:"+shard, "fragment_committed", map[string]any{"shard": shard})
	}
	if hook != nil {
		s.hookWG.Add(1)
		go func(sh string) {
			defer s.hookWG.Done()
			hook(sh)
		}(shard)
	}
}

// Close waits for all in-flight asynchronous hooks to finish draining.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.hookWG.Wait()
	s.closeAuditStream()
	return nil
}

func (s *Service) DB() *store.DB                 { return s.db }
func (s *Service) Chain() *chain.Port            { return s.port }
func (s *Service) Groups() *bstack.GroupRegistry { return s.groups }
func (s *Service) Lattice() *lattice.Manager     { return s.lattice }
func (s *Service) Objects() bstack.ObjectStore   { return s.objects }

func (s *Service) PolicyCommit() *policy.PolicyCommitment {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policyCommit
}

func (s *Service) PolicyRef() *reasoning.FragmentRef {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.policyRef == nil {
		return nil
	}
	cp := *s.policyRef
	return &cp
}

func (s *Service) OntologyHead() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ontologyHead
}

func (s *Service) CommittedRules() []reasoning.CommittedRule {
	if h := s.currentHooks(); h.CommittedRules != nil {
		return h.CommittedRules()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]reasoning.CommittedRule, len(s.committedRules))
	copy(out, s.committedRules)
	return out
}

// AuthorizeAction evaluates the configured host authorization hook (e.g. PolicyDAG in nektar)
// or falls back to DefaultAuthorizeAction clearance checks.
func (s *Service) AuthorizeAction(principal policy.Principal, action string, resource policy.Resource) (policy.Decision, error) {
	return s.AuthorizeActionWithContext(principal, action, resource, nil)
}

// AuthorizeActionWithContext evaluates the configured host authorization hook with optional ContextAttrs.
func (s *Service) AuthorizeActionWithContext(principal policy.Principal, action string, resource policy.Resource, contextAttrs map[string]string) (policy.Decision, error) {
	if h := s.currentHooks(); h.Authorize != nil {
		return h.Authorize(principal, action, resource, contextAttrs)
	}
	return DefaultAuthorizeAction(principal, action, resource)
}
