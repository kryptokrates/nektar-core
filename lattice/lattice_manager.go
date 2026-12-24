package lattice

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/kryptokrates/nektar-core/core"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// GGMShardMasterProvider derives a disjoint GGM v5 shard master root inside wallet custody.
type GGMShardMasterProvider func(ctx context.Context, shard, counterpartyPub string) ([32]byte, error)

// Manager coordinates per-shard CLKA epochs, domain privilege DAGs, sealing/opening, and clearance provisioning.
type Manager struct {
	mu          sync.RWMutex
	rootFn      RootProvider
	cpRootFn    CounterpartyRootProvider
	ggmMasterFn GGMShardMasterProvider
	defaultCPFn DefaultCounterpartyProvider
	persist     Persistence
	states      map[string]*ShardState
	lvlCache    map[string]*[32]byte
	domCache    map[string]*[32]byte
}

// NewManager creates a CLKA Manager backed by a BRC-43 RootProvider.
func NewManager(rootFn RootProvider) *Manager {
	return &Manager{
		rootFn:   rootFn,
		states:   make(map[string]*ShardState),
		lvlCache: make(map[string]*[32]byte),
		domCache: make(map[string]*[32]byte),
	}
}

// AttachTwoPartyECDH wires BRC-42 Two-Party ECDH root derivation K_{U,A} = ECDH(sk_wallet, P_counterparty)
// and a default counterparty pubkey resolver onto Manager (§6 & App A).
func (m *Manager) AttachTwoPartyECDH(cpRootFn CounterpartyRootProvider, defaultCPFn DefaultCounterpartyProvider) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.cpRootFn = cpRootFn
	m.defaultCPFn = defaultCPFn
	m.mu.Unlock()
}

// AttachGGMShardMaster wires a disjoint BRC-100 GGM v5 shard-master derivation callback onto Manager.
func (m *Manager) AttachGGMShardMaster(fn GGMShardMasterProvider) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ggmMasterFn = fn
	m.mu.Unlock()
}

func (m *Manager) resolveGGMShardMasterV5(ctx context.Context, shard, counterpartyPub string) ([32]byte, error) {
	m.mu.RLock()
	fn := m.ggmMasterFn
	m.mu.RUnlock()
	if fn != nil {
		return fn(ctx, shard, counterpartyPub)
	}
	base, err := m.resolveRoot(ctx, shard, 0, counterpartyPub)
	if err != nil {
		return [32]byte{}, err
	}
	defer core.Zero32Array(&base)
	derived, hErr := hkdf.Key(sha256.New, base[:], []byte(shard), "nektar:ggm:shard-master:v2", 32)
	if hErr != nil {
		return [32]byte{}, fmt.Errorf("lattice: derive GGM v5 shard master: %w", hErr)
	}
	defer core.ZeroBytes(derived)
	var out [32]byte
	copy(out[:], derived)
	return out, nil
}

// SetCounterpartyPub pairs an explicit User/Operator compressed secp256k1 public key P_U with shard
// so all subsequent seals and clearances derive roots from K_{U,A} = ECDH(sk_A, P_U) = ECDH(sk_U, P_A).
func (m *Manager) SetCounterpartyPub(shard, pubHex string) error {
	clean := strings.ToLower(strings.TrimSpace(pubHex))
	if clean != "" {
		if _, _, err := core.ParseStrictCompressedPubKey(clean); err != nil {
			return fmt.Errorf("lattice: invalid counterparty pubkey: %w", err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.getOrInitStateLocked(shard)
	next := *cur
	next.CounterpartyPubHex = clean
	if m.persist != nil {
		if err := m.persist.SaveLatticeState(next); err != nil {
			return err
		}
	}
	m.states[shard] = &next
	m.clearShardKeyCacheLocked(shard)
	return nil
}

func (m *Manager) resolveActiveCounterparty(ctx context.Context, shard string) (string, error) {
	m.mu.RLock()
	st := m.states[shard]
	var cp string
	if st != nil {
		cp = st.CounterpartyPubHex
	}
	defFn := m.defaultCPFn
	cpFn := m.cpRootFn
	m.mu.RUnlock()
	if cp != "" {
		return cp, nil
	}
	if cpFn != nil && defFn != nil {
		derived, err := defFn(ctx, shard)
		if err != nil {
			return "", fmt.Errorf("lattice: resolve default counterparty for %q: %w", shard, err)
		}
		return strings.ToLower(strings.TrimSpace(derived)), nil
	}
	return "", nil
}

func (m *Manager) resolveRoot(ctx context.Context, shard string, epoch uint64, counterpartyPub string) ([32]byte, error) {
	cp := strings.ToLower(strings.TrimSpace(counterpartyPub))
	m.mu.RLock()
	cpFn := m.cpRootFn
	rFn := m.rootFn
	m.mu.RUnlock()
	if cp != "" && cpFn != nil {
		return cpFn(ctx, shard, epoch, cp)
	}
	if rFn == nil {
		return [32]byte{}, errors.New("lattice: nil root provider")
	}
	return rFn(ctx, shard, epoch)
}

func (m *Manager) clearShardKeyCacheLocked(shard string) {
	prefix := shard + "\x00"
	for k, v := range m.lvlCache {
		if strings.HasPrefix(k, prefix) {
			if v != nil {
				core.Zero32Array(v)
			}
			delete(m.lvlCache, k)
		}
	}
	for k, v := range m.domCache {
		if strings.HasPrefix(k, prefix) {
			if v != nil {
				core.Zero32Array(v)
			}
			delete(m.domCache, k)
		}
	}
}

func (m *Manager) cachedShardKeysForCP(ctx context.Context, shard string, epoch uint64, level int, domain, counterpartyPub string) ([32]byte, [32]byte, error) {
	dom := normDomain(domain)
	cp := strings.ToLower(strings.TrimSpace(counterpartyPub))
	lkKey := fmt.Sprintf("%s\x00%d\x00%d\x00%s", shard, epoch, level, cp)
	dkKey := fmt.Sprintf("%s\x00%d\x00%s\x00%s", shard, epoch, dom, cp)

	m.mu.RLock()
	lkPtr, hasLK := m.lvlCache[lkKey]
	dkPtr, hasDK := m.domCache[dkKey]
	var lk, dk [32]byte
	if hasLK && lkPtr != nil {
		lk = *lkPtr
	} else {
		hasLK = false
	}
	if hasDK && dkPtr != nil {
		dk = *dkPtr
	} else {
		hasDK = false
	}
	m.mu.RUnlock()
	if hasLK && hasDK {
		return lk, dk, nil
	}

	root, err := m.resolveRoot(ctx, shard, epoch, cp)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	defer core.Zero32Array(&root)

	if !hasLK {
		lk, err = DeriveDisjointTierKey(root, level, shard, epoch)
		if err != nil {
			return [32]byte{}, [32]byte{}, err
		}
	}
	if !hasDK {
		dk, err = deriveDomainSecret(root, shard, epoch, dom)
		if err != nil {
			core.Zero32Array(&lk)
			return [32]byte{}, [32]byte{}, err
		}
	}

	m.mu.Lock()
	if m.lvlCache == nil {
		m.lvlCache = make(map[string]*[32]byte)
	}
	if m.domCache == nil {
		m.domCache = make(map[string]*[32]byte)
	}
	if len(m.lvlCache) >= 256 {
		for k, v := range m.lvlCache {
			if v != nil {
				core.Zero32Array(v)
			}
			delete(m.lvlCache, k)
		}
	}
	if len(m.domCache) >= 256 {
		for k, v := range m.domCache {
			if v != nil {
				core.Zero32Array(v)
			}
			delete(m.domCache, k)
		}
	}
	lkCopy := lk
	dkCopy := dk
	m.lvlCache[lkKey] = &lkCopy
	m.domCache[dkKey] = &dkCopy
	m.mu.Unlock()
	return lk, dk, nil
}

// ComputeTierContentHMAC computes a deterministic tier-keyed HMAC-SHA256 over plaintext so private
// SQLite/Git blob ContentSHA256 digests never leak unsalted SHA256(plaintext) across clearance levels (§7).
func (m *Manager) ComputeTierContentHMAC(ctx context.Context, shard string, epoch uint64, level int, plaintext []byte) (string, error) {
	if m == nil {
		return "", errors.New("lattice: nil manager")
	}
	if epoch == 0 {
		epoch = m.CurrentEpoch(shard)
	}
	cp, err := m.resolveActiveCounterparty(ctx, shard)
	if err != nil {
		return "", err
	}
	lk, dk, err := m.cachedShardKeysForCP(ctx, shard, epoch, level, DefaultDomain, cp)
	core.Zero32Array(&dk)
	if err != nil {
		return "", err
	}
	defer core.Zero32Array(&lk)
	mac := hmac.New(sha256.New, lk[:])
	_, _ = mac.Write([]byte("nektar:lattice:content-mac:v1:"))
	_, _ = mac.Write(plaintext)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// SetPersistence attaches durable epoch/DAG persistence and loads existing shard states.
func (m *Manager) SetPersistence(p Persistence) error {
	if p == nil {
		return nil
	}
	loaded, err := p.LoadLatticeStates()
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.persist = p
	for _, st := range loaded {
		cp := st
		if cp.Epoch == 0 {
			cp.Epoch = 1
		}
		m.states[cp.Shard] = &cp
	}
	return nil
}

func (m *Manager) getOrInitStateLocked(shard string) *ShardState {
	st, ok := m.states[shard]
	if !ok {
		st = &ShardState{Shard: shard, Epoch: 1}
		m.states[shard] = st
	}
	return st
}

// CurrentEpoch returns the active lattice epoch for shard (defaults to 1).
func (m *Manager) CurrentEpoch(shard string) uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if st, ok := m.states[shard]; ok && st.Epoch > 0 {
		return st.Epoch
	}
	return 1
}

// SetDomainHierarchy configures the ontological privilege DAG (Parent >= Child) for shard,
// rejecting cycles before persisting.
func (m *Manager) SetDomainHierarchy(shard string, edges []DomainEdge) error {
	if err := validateDAG(edges); err != nil {
		return err
	}
	norm := make([]DomainEdge, 0, len(edges))
	seen := make(map[DomainEdge]bool, len(edges))
	for _, e := range edges {
		ne := DomainEdge{Parent: normDomain(e.Parent), Child: normDomain(e.Child)}
		if !seen[ne] {
			seen[ne] = true
			norm = append(norm, ne)
		}
	}
	sort.Slice(norm, func(i, j int) bool {
		if norm[i].Parent != norm[j].Parent {
			return norm[i].Parent < norm[j].Parent
		}
		return norm[i].Child < norm[j].Child
	})

	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.getOrInitStateLocked(shard)
	next := ShardState{Shard: shard, Epoch: cur.Epoch, CounterpartyPubHex: cur.CounterpartyPubHex, DomainEdges: norm}
	if m.persist != nil {
		if err := m.persist.SaveLatticeState(next); err != nil {
			return err
		}
	}
	m.states[shard] = &next
	return nil
}

func validateDAG(edges []DomainEdge) error {
	adj := make(map[string][]string)
	nodes := make(map[string]bool)
	for _, e := range edges {
		p, c := normDomain(e.Parent), normDomain(e.Child)
		if p == c {
			return fmt.Errorf("%w: self-loop on %q", ErrDomainCycle, p)
		}
		adj[p] = append(adj[p], c)
		nodes[p] = true
		nodes[c] = true
	}
	// Standard 3-color DFS cycle check (0=unvisited, 1=visiting, 2=done).
	color := make(map[string]int, len(nodes))
	var dfs func(u string) error
	dfs = func(u string) error {
		color[u] = 1
		for _, v := range adj[u] {
			if color[v] == 1 {
				return fmt.Errorf("%w: %q -> %q", ErrDomainCycle, u, v)
			}
			if color[v] == 0 {
				if err := dfs(v); err != nil {
					return err
				}
			}
		}
		color[u] = 2
		return nil
	}
	for u := range nodes {
		if color[u] == 0 {
			if err := dfs(u); err != nil {
				return err
			}
		}
	}
	return nil
}

// RotateEpoch bumps the shard's lattice epoch, yielding brand-new BRC-43 root keys and
// revoking all prior-epoch clearance bundles for future writes (forward secrecy).
func (m *Manager) RotateEpoch(shard string) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.getOrInitStateLocked(shard)
	next := ShardState{
		Shard:              shard,
		Epoch:              cur.Epoch + 1,
		CounterpartyPubHex: cur.CounterpartyPubHex,
		DomainEdges:        append([]DomainEdge(nil), cur.DomainEdges...),
	}
	if m.persist != nil {
		if err := m.persist.SaveLatticeState(next); err != nil {
			return 0, err
		}
	}
	m.states[shard] = &next
	m.clearShardKeyCacheLocked(shard)
	return next.Epoch, nil
}

// BuildManifest constructs the public, canonical CBOR-hashed Manifest with AEAD edge tokens for (shard, epoch).
func (m *Manager) BuildManifest(ctx context.Context, shard string, epoch uint64) (*Manifest, error) {
	cp, err := m.resolveActiveCounterparty(ctx, shard)
	if err != nil {
		return nil, err
	}
	return m.buildManifestWithCP(ctx, shard, epoch, cp)
}

func (m *Manager) buildManifestWithCP(ctx context.Context, shard string, epoch uint64, cp string) (*Manifest, error) {
	m.mu.RLock()
	st := m.states[shard]
	var edges []DomainEdge
	if st != nil {
		edges = append([]DomainEdge(nil), st.DomainEdges...)
		if epoch == 0 {
			epoch = st.Epoch
		}
	}
	m.mu.RUnlock()
	if epoch == 0 {
		epoch = 1
	}
	root, err := m.resolveRoot(ctx, shard, epoch, cp)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&root)

	domSet := map[string]bool{DefaultDomain: true}
	for _, e := range edges {
		domSet[normDomain(e.Parent)] = true
		domSet[normDomain(e.Child)] = true
	}
	domains := make([]string, 0, len(domSet))
	for d := range domSet {
		domains = append(domains, d)
	}
	sort.Strings(domains)

	toks := make([]EdgeToken, 0, len(edges))
	for _, e := range edges {
		pk, err := deriveDomainSecret(root, shard, epoch, e.Parent)
		if err != nil {
			return nil, err
		}
		ck, err := deriveDomainSecret(root, shard, epoch, e.Child)
		if err != nil {
			core.Zero32Array(&pk)
			return nil, err
		}
		tok, err := sealEdgeToken(shard, epoch, e.Parent, e.Child, pk, ck)
		core.Zero32Array(&pk)
		core.Zero32Array(&ck)
		if err != nil {
			return nil, err
		}
		toks = append(toks, tok)
	}
	man := &Manifest{
		Version:  1,
		Shard:    shard,
		Epoch:    epoch,
		MaxLevel: MaxLevel,
		Domains:  domains,
		Edges:    toks,
	}
	h, err := ComputeManifestHash(*man)
	if err != nil {
		return nil, err
	}
	man.ManifestHash = h
	return man, nil
}

// SealFragment encrypts plaintext for (shard, level, domain, contentID) under the shard's current CLKA epoch.
func (m *Manager) SealFragment(ctx context.Context, shard string, level int, domain string, contentID [32]byte, plaintext []byte) (*SealedEnvelope, [32]byte, error) {
	return m.SealFragmentWithContext(ctx, shard, level, domain, SealContext{}, contentID, plaintext)
}

// SealFragmentWithPolicy encrypts plaintext for (shard, level, domain, policyHash, contentID) under the shard's current CLKA epoch.
func (m *Manager) SealFragmentWithPolicy(ctx context.Context, shard string, level int, domain, policyHash string, contentID [32]byte, plaintext []byte) (*SealedEnvelope, [32]byte, error) {
	return m.SealFragmentWithContext(ctx, shard, level, domain, SealContext{PolicyHash: policyHash}, contentID, plaintext)
}

// SealFragmentWithContext encrypts plaintext under the shard's Two-Party BRC-42 ECDH root and binds
// the full Paper §6 Eq. (316) & App A context tuple (t_i, psi_i, rho_i, pi_i, l).
func (m *Manager) SealFragmentWithContext(ctx context.Context, shard string, level int, domain string, sctx SealContext, contentID [32]byte, plaintext []byte) (*SealedEnvelope, [32]byte, error) {
	if err := clampLevel(level); err != nil {
		return nil, [32]byte{}, err
	}
	epoch := m.CurrentEpoch(shard)
	if strings.TrimSpace(sctx.CounterpartyPub) == "" {
		cp, err := m.resolveActiveCounterparty(ctx, shard)
		if err != nil {
			return nil, [32]byte{}, err
		}
		sctx.CounterpartyPub = cp
	}
	lvlKey, domKey, err := m.cachedShardKeysForCP(ctx, shard, epoch, level, domain, sctx.CounterpartyPub)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return SealWithKeysAndContext(shard, epoch, level, domain, sctx, contentID, lvlKey, domKey, plaintext)
}

func (m *Manager) deriveEnvelopeTierKey(root [32]byte, env *SealedEnvelope) ([32]byte, error) {
	if env.Scheme != "" && env.Scheme != SchemeV3 {
		return [32]byte{}, fmt.Errorf("lattice: unsupported CLKA scheme %q (only %s is supported)", env.Scheme, SchemeV3)
	}
	return DeriveDisjointTierKey(root, env.Level, env.Shard, env.Epoch)
}

// OpenFragmentForPrincipal decrypts env strictly after verifying principalLevel >= env.Level and
// deriving ONLY the disjoint tier key for env.Level (for owner/local daemon calls).
// External/sub-agent callers with a provisioned Clearance should call OpenWithClearance directly.
func (m *Manager) OpenFragmentForPrincipal(ctx context.Context, env *SealedEnvelope, principalLevel int) ([]byte, error) {
	if env == nil {
		return nil, errors.New("lattice: nil envelope")
	}
	if principalLevel > MaxLevel {
		principalLevel = MaxLevel
	}
	if principalLevel < env.Level {
		return nil, fmt.Errorf("%w: principal level %d < fragment level %d", ErrUpwardTraversal, principalLevel, env.Level)
	}
	root, err := m.resolveRoot(ctx, env.Shard, env.Epoch, env.CounterpartyPub)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&root)

	fragKey, err := m.deriveEnvelopeTierKey(root, env)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&fragKey)

	domKey, err := deriveDomainSecret(root, env.Shard, env.Epoch, env.Domain)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&domKey)

	return openWithNodeKeys(env, fragKey, domKey)
}

// OpenFragmentForPrincipalDomains decrypts env strictly after provisioning disjoint tier keys
// for [0..principalLevel] and frontier keys for principalDomains at env.Epoch and verifying
// downward domain reachability through the CBOR-committed Manifest.
func (m *Manager) OpenFragmentForPrincipalDomains(ctx context.Context, env *SealedEnvelope, principalLevel int, principalDomains []string) ([]byte, error) {
	if env == nil {
		return nil, errors.New("lattice: nil envelope")
	}
	if principalLevel > MaxLevel {
		principalLevel = MaxLevel
	}
	if principalLevel < 0 {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidLevel, principalLevel)
	}
	if principalLevel < env.Level {
		return nil, fmt.Errorf("%w: principal level %d < fragment level %d", ErrUpwardTraversal, principalLevel, env.Level)
	}
	levels := make([]int, principalLevel+1)
	for l := 0; l <= principalLevel; l++ {
		levels[l] = l
	}
	clr, man, err := m.provisionClearanceAtEpochWithCP(ctx, env.Shard, env.Epoch, env.CounterpartyPub, principalLevel, levels, principalDomains)
	if err != nil {
		return nil, err
	}
	return OpenWithClearance(env, clr, man)
}

func (m *Manager) provisionClearanceAtEpoch(ctx context.Context, shard string, epoch uint64, maxLevel int, allowedLevels []int, domains []string) (*Clearance, *Manifest, error) {
	cp, err := m.resolveActiveCounterparty(ctx, shard)
	if err != nil {
		return nil, nil, err
	}
	return m.provisionClearanceAtEpochWithCP(ctx, shard, epoch, cp, maxLevel, allowedLevels, domains)
}

func (m *Manager) provisionClearanceAtEpochWithCP(ctx context.Context, shard string, epoch uint64, cpPub string, maxLevel int, allowedLevels []int, domains []string) (*Clearance, *Manifest, error) { //nolint:revive // internal helper
	if err := clampLevel(maxLevel); err != nil {
		return nil, nil, err
	}
	root, err := m.resolveRoot(ctx, shard, epoch, cpPub)
	if err != nil {
		return nil, nil, err
	}
	defer core.Zero32Array(&root)

	tierKeys := make(map[string]string, len(allowedLevels))
	for _, lvl := range allowedLevels {
		if err := clampLevel(lvl); err != nil {
			return nil, nil, err
		}
		if lvl > maxLevel {
			return nil, nil, fmt.Errorf("%w: tier %d > maxLevel %d", ErrUpwardTraversal, lvl, maxLevel)
		}
		tk, tErr := DeriveDisjointTierKey(root, lvl, shard, epoch)
		if tErr != nil {
			return nil, nil, tErr
		}
		tierKeys[strconv.Itoa(lvl)] = hex.EncodeToString(tk[:])
		core.Zero32Array(&tk)
	}
	topTierHex := tierKeys[strconv.Itoa(maxLevel)]
	if topTierHex == "" {
		tk, tErr := DeriveDisjointTierKey(root, maxLevel, shard, epoch)
		if tErr != nil {
			return nil, nil, tErr
		}
		topTierHex = hex.EncodeToString(tk[:])
		core.Zero32Array(&tk)
	}

	if len(domains) == 0 {
		domains = []string{DefaultDomain}
	}
	domKeys := make(map[string]string, len(domains))
	for _, d := range domains {
		nd := normDomain(d)
		sk, dErr := deriveDomainSecret(root, shard, epoch, nd)
		if dErr != nil {
			return nil, nil, dErr
		}
		domKeys[nd] = hex.EncodeToString(sk[:])
		core.Zero32Array(&sk)
	}
	man, err := m.buildManifestWithCP(ctx, shard, epoch, cpPub)
	if err != nil {
		return nil, nil, err
	}
	clr := &Clearance{
		Shard:        shard,
		Epoch:        epoch,
		MaxLevel:     maxLevel,
		LevelKeyHex:  topTierHex,
		TierKeys:     tierKeys,
		DomainKeys:   domKeys,
		ManifestHash: man.ManifestHash,
	}
	return clr, man, nil
}

// ProvisionStrictTierClearance provisions ONLY the exact disjoint tier keys in allowedLevels
// (arXiv:2506.13246 §7 Strict Compartmentalization: holding K_tier^(l_j) reveals zero keys at any l_k != l_j).
func (m *Manager) ProvisionStrictTierClearance(ctx context.Context, shard string, allowedLevels []int, domains []string) (*Clearance, *Manifest, error) {
	if len(allowedLevels) == 0 {
		return nil, nil, errors.New("lattice: allowedLevels cannot be empty")
	}
	maxLvl := 0
	for _, lvl := range allowedLevels {
		if err := clampLevel(lvl); err != nil {
			return nil, nil, err
		}
		if lvl > maxLvl {
			maxLvl = lvl
		}
	}
	return m.provisionClearanceAtEpoch(ctx, shard, m.CurrentEpoch(shard), maxLvl, allowedLevels, domains)
}

// ProvisionClearance derives disjoint per-tier keys for [0..maxLevel] and frontier domain secrets
// {S_d for d in domains} for shard's current epoch — NEVER exposing keys above maxLevel or outside granted domains.
func (m *Manager) ProvisionClearance(ctx context.Context, shard string, maxLevel int, domains []string) (*Clearance, *Manifest, error) {
	if err := clampLevel(maxLevel); err != nil {
		return nil, nil, err
	}
	levels := make([]int, maxLevel+1)
	for l := 0; l <= maxLevel; l++ {
		levels[l] = l
	}
	return m.provisionClearanceAtEpoch(ctx, shard, m.CurrentEpoch(shard), maxLevel, levels, domains)
}
