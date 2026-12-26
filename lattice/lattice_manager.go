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
	"strings"
	"sync"
)

// GGMShardMasterProvider derives a disjoint GGM shard master root inside wallet custody.
type GGMShardMasterProvider func(ctx context.Context, shard, counterpartyPub string) ([32]byte, error)

const maxManagerEpochCacheEntries = 256

type managerTierEpochKey struct {
	shard           string
	counterpartyPub string
	epoch           uint64
	level           int
}

type managerDomainEpochKey struct {
	shard           string
	counterpartyPub string
	epoch           uint64
	domain          string
}

// Manager coordinates per-shard CLKA epochs, domain privilege DAGs, sealing/opening, and clearance provisioning.
type Manager struct {
	mu            sync.RWMutex
	rootFn        RootProvider
	cpRootFn      CounterpartyRootProvider
	ggmMasterFn   GGMShardMasterProvider
	defaultCPFn   DefaultCounterpartyProvider
	persist       Persistence
	states        map[string]*ShardState
	tierEpochKeys map[managerTierEpochKey]*[32]byte
	domEpochKeys  map[managerDomainEpochKey]*[32]byte
}

// NewManager creates a CLKA Manager backed by a BRC-43 RootProvider.
func NewManager(rootFn RootProvider) *Manager {
	return &Manager{
		rootFn:        rootFn,
		states:        make(map[string]*ShardState),
		tierEpochKeys: make(map[managerTierEpochKey]*[32]byte),
		domEpochKeys:  make(map[managerDomainEpochKey]*[32]byte),
	}
}

// Close scrubs all memoized active-epoch GGM leaf keys in place from heap memory.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.scrubAllKeysLocked()
	m.mu.Unlock()
}

func (m *Manager) scrubAllKeysLocked() {
	for k, v := range m.tierEpochKeys {
		if v != nil {
			core.Zero32Array(v)
		}
		delete(m.tierEpochKeys, k)
	}
	for k, v := range m.domEpochKeys {
		if v != nil {
			core.Zero32Array(v)
		}
		delete(m.domEpochKeys, k)
	}
}

func (m *Manager) scrubShardKeysLocked(shard string) {
	for k, v := range m.tierEpochKeys {
		if k.shard == shard {
			if v != nil {
				core.Zero32Array(v)
			}
			delete(m.tierEpochKeys, k)
		}
	}
	for k, v := range m.domEpochKeys {
		if k.shard == shard {
			if v != nil {
				core.Zero32Array(v)
			}
			delete(m.domEpochKeys, k)
		}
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
	m.scrubAllKeysLocked()
	m.mu.Unlock()
}

// AttachGGMShardMaster wires a disjoint BRC-100 GGM shard-master derivation callback onto Manager.
func (m *Manager) AttachGGMShardMaster(fn GGMShardMasterProvider) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ggmMasterFn = fn
	m.scrubAllKeysLocked()
	m.mu.Unlock()
}

func (m *Manager) resolveGGMShardMaster(ctx context.Context, shard, counterpartyPub string) ([32]byte, error) {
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
	derived, hErr := hkdf.Key(sha256.New, base[:], []byte(shard), "nektar:ggm:shard-master", 32)
	if hErr != nil {
		return [32]byte{}, fmt.Errorf("lattice: derive GGM shard master: %w", hErr)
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
	m.scrubShardKeysLocked(shard)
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

func (m *Manager) resolveOwnerTierEpochKey(ctx context.Context, shard, counterpartyPub string, epoch uint64, level int) ([32]byte, error) {
	normCP := strings.ToLower(strings.TrimSpace(counterpartyPub))
	tk := managerTierEpochKey{shard: shard, counterpartyPub: normCP, epoch: epoch, level: level}
	m.mu.RLock()
	if cached, ok := m.tierEpochKeys[tk]; ok && cached != nil {
		out := *cached
		m.mu.RUnlock()
		return out, nil
	}
	m.mu.RUnlock()

	shardMaster, err := m.resolveGGMShardMaster(ctx, shard, normCP)
	if err != nil {
		return [32]byte{}, err
	}
	defer core.Zero32Array(&shardMaster)
	tierMaster, err := DeriveGGMShardTierMaster(shardMaster, shard, level)
	if err != nil {
		return [32]byte{}, err
	}
	defer core.Zero32Array(&tierMaster)
	lk, err := DeriveGGMEpochKey(tierMaster, shard, epoch)
	if err != nil {
		return [32]byte{}, err
	}
	m.storeTierEpochKey(tk, lk)
	return lk, nil
}

func (m *Manager) resolveOwnerEpochKeys(ctx context.Context, shard, counterpartyPub string, epoch uint64, level int, domain string) ([32]byte, [32]byte, error) {
	normCP := strings.ToLower(strings.TrimSpace(counterpartyPub))
	normDom := normDomain(domain)
	tk := managerTierEpochKey{shard: shard, counterpartyPub: normCP, epoch: epoch, level: level}
	dk := managerDomainEpochKey{shard: shard, counterpartyPub: normCP, epoch: epoch, domain: normDom}

	var lvlKey, domKey [32]byte
	var haveLvl, haveDom bool
	m.mu.RLock()
	if c, ok := m.tierEpochKeys[tk]; ok && c != nil {
		lvlKey = *c
		haveLvl = true
	}
	if c, ok := m.domEpochKeys[dk]; ok && c != nil {
		domKey = *c
		haveDom = true
	}
	m.mu.RUnlock()
	if haveLvl && haveDom {
		return lvlKey, domKey, nil
	}

	shardMaster, err := m.resolveGGMShardMaster(ctx, shard, normCP)
	if err != nil {
		core.Zero32Array(&lvlKey)
		core.Zero32Array(&domKey)
		return [32]byte{}, [32]byte{}, err
	}
	defer core.Zero32Array(&shardMaster)

	if !haveLvl {
		tierMaster, tErr := DeriveGGMShardTierMaster(shardMaster, shard, level)
		if tErr != nil {
			core.Zero32Array(&domKey)
			return [32]byte{}, [32]byte{}, tErr
		}
		lvlKey, err = DeriveGGMEpochKey(tierMaster, shard, epoch)
		core.Zero32Array(&tierMaster)
		if err != nil {
			core.Zero32Array(&domKey)
			return [32]byte{}, [32]byte{}, err
		}
		m.storeTierEpochKey(tk, lvlKey)
	}
	if !haveDom {
		domMaster, dErr := DeriveGGMShardDomainMaster(shardMaster, shard, normDom)
		if dErr != nil {
			core.Zero32Array(&lvlKey)
			return [32]byte{}, [32]byte{}, dErr
		}
		domKey, err = DeriveGGMEpochKey(domMaster, shard, epoch)
		core.Zero32Array(&domMaster)
		if err != nil {
			core.Zero32Array(&lvlKey)
			return [32]byte{}, [32]byte{}, err
		}
		m.storeDomEpochKey(dk, domKey)
	}
	return lvlKey, domKey, nil
}

func (m *Manager) storeTierEpochKey(tk managerTierEpochKey, lk [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tierEpochKeys == nil {
		m.tierEpochKeys = make(map[managerTierEpochKey]*[32]byte)
	}
	if existing, ok := m.tierEpochKeys[tk]; ok && existing != nil {
		*existing = lk
		return
	}
	if len(m.tierEpochKeys) >= maxManagerEpochCacheEntries {
		for k, v := range m.tierEpochKeys {
			if v != nil {
				core.Zero32Array(v)
			}
			delete(m.tierEpochKeys, k)
			break
		}
	}
	entry := lk
	m.tierEpochKeys[tk] = &entry
}

func (m *Manager) storeDomEpochKey(dk managerDomainEpochKey, dkVal [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domEpochKeys == nil {
		m.domEpochKeys = make(map[managerDomainEpochKey]*[32]byte)
	}
	if existing, ok := m.domEpochKeys[dk]; ok && existing != nil {
		*existing = dkVal
		return
	}
	if len(m.domEpochKeys) >= maxManagerEpochCacheEntries {
		for k, v := range m.domEpochKeys {
			if v != nil {
				core.Zero32Array(v)
			}
			delete(m.domEpochKeys, k)
			break
		}
	}
	entry := dkVal
	m.domEpochKeys[dk] = &entry
}

// ComputeTierContentHMAC computes a deterministic GGM tier-keyed HMAC-SHA256 over plaintext so private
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
	lk, err := m.resolveOwnerTierEpochKey(ctx, shard, cp, epoch, level)
	if err != nil {
		return "", err
	}
	defer core.Zero32Array(&lk)
	mac := hmac.New(sha256.New, lk[:])
	_, _ = mac.Write([]byte("nektar:lattice:content-mac:"))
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
	m.scrubAllKeysLocked()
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
	m.scrubShardKeysLocked(shard)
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
	m.scrubShardKeysLocked(shard)
	return next.Epoch, nil
}

// Non-GGM SealFragment*/ProvisionClearance* paths were removed; SchemeGGM + KeyRing is the sole model.
