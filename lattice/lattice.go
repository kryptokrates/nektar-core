package lattice

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/keyed"
	"strconv"
	"strings"
)

const (
	// MaxLevel is the top clearance tier of the cryptographic level lattice [0..MaxLevel].
	MaxLevel = 100
	// SchemeV3 identifies Two-Party BRC-42 ECDH K_{U,A} + disjoint-tier + full (t_i, psi_i, rho_i, pi_i, l) HKDF envelopes (Paper §§6–7).
	SchemeV3 = "clka-brc369-v3"
	// BRC369LatticeDomain domain-separates CLKA wraps inside bcommon/keyed.
	BRC369LatticeDomain = "nektar:lattice:brc369:v1"
	// DefaultDomain is the base ontological class node when a fragment specifies no class.
	DefaultDomain = "general"
)

var (
	ErrInvalidLevel          = errors.New("lattice: level outside [0, MaxLevel]")
	ErrUpwardTraversal       = errors.New("lattice: upward clearance derivation is cryptographically forbidden")
	ErrTierCompartmentDenied = errors.New("lattice: clearance lacks disjoint key for target privilege tier")
	ErrDomainAccess          = errors.New("lattice: no downward cryptographic path to target domain")
	ErrDomainCycle           = errors.New("lattice: domain privilege graph contains a cycle")
	ErrEpochMismatch         = errors.New("lattice: envelope epoch does not match clearance epoch")
	ErrShardMismatch         = errors.New("lattice: envelope shard does not match clearance shard")
	ErrManifestTampered      = errors.New("lattice: manifest hash or edge token invalid")
)

// RootProvider derives the BRC-43 wallet-rooted 32-byte lattice master seed for (shard, epoch)
// without exposing raw private keys outside wallet custody.
type RootProvider func(ctx context.Context, shard string, epoch uint64) ([32]byte, error)

// CounterpartyRootProvider derives a Two-Party BRC-42 ECDH root seed K_{U,A} = ECDH(sk_wallet, P_counterparty)
// for (shard, epoch, counterpartyPubHex) inside wallet custody (§6 & App A).
type CounterpartyRootProvider func(ctx context.Context, shard string, epoch uint64, counterpartyPubHex string) ([32]byte, error)

// DefaultCounterpartyProvider resolves the default compressed secp256k1 counterparty pubkey hex for shard.
type DefaultCounterpartyProvider func(ctx context.Context, shard string) (string, error)

// DomainEdge expresses ontological dominance: Parent >= Child (holding Parent's key unlocks Child's key).
type DomainEdge struct {
	Parent string `json:"parent"`
	Child  string `json:"child"`
}

// EdgeToken is a public AEAD-encrypted transition token allowing downward traversal Parent -> Child.
type EdgeToken struct {
	Parent string `json:"parent"`
	Child  string `json:"child"`
	Nonce  string `json:"nonce"` // 12-byte hex
	CT     string `json:"ct"`    // AES-256-GCM ciphertext+tag hex wrapping Child's 32-byte secret
}

// Manifest is the public, canonical CBOR-committed lattice topology for a shard epoch.
// Publishing EdgeTokens leaks zero bits upward or laterally while enabling offline downward traversal.
type Manifest struct {
	Version      uint64      `json:"v"`
	Shard        string      `json:"shard"`
	Epoch        uint64      `json:"epoch"`
	MaxLevel     int         `json:"maxLevel"`
	Domains      []string    `json:"domains"`
	Edges        []EdgeToken `json:"edges,omitempty"`
	ManifestHash string      `json:"manifestHash"`
}

// SealedEnvelope is a BRC-369 keyed content envelope sealed under a CLKA (level, domain, epoch, hdp) node key.
// Compatible with DisclosureSale paid atomic reveals via KeyCommitment == keyed.Commitment(k).
type SealedEnvelope struct {
	Scheme          string `json:"scheme"` // "clka-brc369-v3"
	Shard           string `json:"shard"`
	Epoch           uint64 `json:"epoch"`
	Level           int    `json:"level"`
	Domain          string `json:"domain"`
	PolicyHash      string `json:"policyHash,omitempty"`      // pi_i: committed PolicyDAG hash bound into node key
	Timestamp       int64  `json:"timestamp,omitempty"`       // t_i: unix timestamp bound into node key (§6 Eq. 316)
	ContextTag      string `json:"contextTag,omitempty"`      // psi_i: contextual classifier bound into node key (§6 Eq. 316)
	RefRoot         string `json:"refRoot,omitempty"`         // rho_i: prior anchored shard Merkle root bound into node key (§6 Eq. 316)
	CounterpartyPub string `json:"counterpartyPub,omitempty"` // P_U / P_A: Two-Party BRC-42 ECDH counterparty pubkey hex
	ContentID       string `json:"contentId"`                 // 32-byte hex HDP or blob digest
	KeyCommitment   string `json:"keyCommitment"`             // 32-byte hex BRC-369 keyed.Commitment(k)
	Salt            string `json:"salt"`                      // 4-byte hex BRC-369 segment salt
	Ciphertext      string `json:"ciphertext"`                // hex BRC-369 sealed segment
	NodeWrap        string `json:"nodeWrap"`                  // hex content key wrapped to derived node key
}

// SealContext carries the Paper §6 Eq. (316) & App A cryptographic context tuple (t_i, psi_i, rho_i, pi_i) + optional ECDH counterparty.
type SealContext struct {
	PolicyHash      string
	Timestamp       int64
	ContextTag      string
	RefRoot         string
	CounterpartyPub string
}

// Clearance holds the exact cryptographic keys provisioned to a principal for a shard epoch:
// Disjoint per-tier keys in TierKeys (arXiv:2506.13246 §7 Strict Compartmentalization) and
// DomainKeys for its directly granted ontological frontier domains.
type Clearance struct {
	Shard        string            `json:"shard"`
	Epoch        uint64            `json:"epoch"`
	MaxLevel     int               `json:"maxLevel"`
	LevelKeyHex  string            `json:"levelKeyHex,omitempty"` // K_tier^(MaxLevel) (or legacy v1 frontier)
	TierKeys     map[string]string `json:"tierKeys,omitempty"`    // strconv.Itoa(level) -> disjoint 32B hex K_tier^(level)
	DomainKeys   map[string]string `json:"domainKeys,omitempty"`  // domain -> 32B hex S_domain
	ManifestHash string            `json:"manifestHash,omitempty"`
}

// ShardState persists per-shard lattice epoch & domain DAG topology (never persisting raw keys!).
type ShardState struct {
	Shard              string       `json:"shard"`
	Epoch              uint64       `json:"epoch"`
	CounterpartyPubHex string       `json:"counterpartyPub,omitempty"`
	DomainEdges        []DomainEdge `json:"domainEdges,omitempty"`
}

// Persistence optionally persists shard epoch and domain DAG structure across restarts.
type Persistence interface {
	LoadLatticeStates() ([]ShardState, error)
	SaveLatticeState(st ShardState) error
}

func normDomain(d string) string {
	s := strings.ToLower(strings.TrimSpace(d))
	if s == "" {
		return DefaultDomain
	}
	return s
}

func clampLevel(l int) error {
	if l < 0 || l > MaxLevel {
		return fmt.Errorf("%w: got %d", ErrInvalidLevel, l)
	}
	return nil
}

// DeriveDisjointTierKey derives a strictly compartmentalized 256-bit symmetric base key for tier level
// directly from (root, shard, epoch, level) via RFC 5869 HKDF-SHA256 (arXiv:2506.13246 §6–§7 & App A).
// Compromising K_tier^(l_j) yields zero cryptographic insight into K_tier^(l_k) for any k != j.
func DeriveDisjointTierKey(root [32]byte, level int, shard string, epoch uint64) ([32]byte, error) {
	var out [32]byte
	if err := clampLevel(level); err != nil {
		return out, err
	}
	salt := core.DSHA256(core.Concat([]byte("nektar:lattice:tier-salt:v2"), core.Field([]byte(shard)), core.U64LE(epoch)))
	info := fmt.Sprintf("nektar:lattice:tier:v2:%d", level)
	b, err := hkdf.Key(sha256.New, root[:], salt, info, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	core.ZeroBytes(b)
	return out, nil
}

// deriveDomainSecret derives an independent 256-bit secret S_domain from (root, shard, epoch, domain).
// Two sibling domains share ZERO cryptographic correlation without an explicit EdgeToken in Manifest.
func deriveDomainSecret(root [32]byte, shard string, epoch uint64, domain string) ([32]byte, error) {
	var out [32]byte
	d := normDomain(domain)
	salt := core.DSHA256(core.Concat([]byte("nektar:lattice:domain-salt:v1"), core.Field([]byte(shard)), core.U64LE(epoch)))
	b, err := hkdf.Key(sha256.New, root[:], salt, "nektar:lattice:domain:v1:"+d, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	core.ZeroBytes(b)
	return out, nil
}

func edgeAAD(shard string, epoch uint64, parent, child string) []byte {
	return core.Concat(
		[]byte("nektar:lattice:edge:v1"),
		core.Field([]byte(shard)),
		core.U64LE(epoch),
		core.Field([]byte(normDomain(parent))),
		core.Field([]byte(normDomain(child))),
	)
}

func sealEdgeToken(shard string, epoch uint64, parent, child string, parentKey, childKey [32]byte) (EdgeToken, error) {
	block, err := aes.NewCipher(parentKey[:])
	if err != nil {
		return EdgeToken{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return EdgeToken{}, err
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return EdgeToken{}, err
	}
	aad := edgeAAD(shard, epoch, parent, child)
	ct := gcm.Seal(nil, nonce[:], childKey[:], aad)
	return EdgeToken{
		Parent: normDomain(parent),
		Child:  normDomain(child),
		Nonce:  hex.EncodeToString(nonce[:]),
		CT:     hex.EncodeToString(ct),
	}, nil
}

func openEdgeToken(shard string, epoch uint64, tok EdgeToken, parentKey [32]byte) ([32]byte, error) {
	var out [32]byte
	nonce, err := hex.DecodeString(tok.Nonce)
	if err != nil || len(nonce) != 12 {
		return out, ErrManifestTampered
	}
	ct, err := hex.DecodeString(tok.CT)
	if err != nil {
		return out, ErrManifestTampered
	}
	block, err := aes.NewCipher(parentKey[:])
	if err != nil {
		return out, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return out, err
	}
	pt, err := gcm.Open(nil, nonce, ct, edgeAAD(shard, epoch, tok.Parent, tok.Child))
	if err != nil || len(pt) != 32 {
		return out, ErrManifestTampered
	}
	copy(out[:], pt)
	core.ZeroBytes(pt)
	return out, nil
}

// ComputeManifestHash computes the canonical CBOR DSHA256 digest over a Manifest's topology and edge tokens.
func ComputeManifestHash(m Manifest) (string, error) {
	domVals := make([]cbor.Value, len(m.Domains))
	for i, d := range m.Domains {
		domVals[i] = d
	}
	edgeVals := make([]cbor.Value, len(m.Edges))
	for i, e := range m.Edges {
		edgeVals[i] = cbor.Map{
			{Key: uint64(0), Val: e.Parent},
			{Key: uint64(1), Val: e.Child},
			{Key: uint64(2), Val: e.Nonce},
			{Key: uint64(3), Val: e.CT},
		}
	}
	h, err := core.HashCBOR([]byte("nektar:lattice:manifest:v1"), cbor.Map{
		{Key: uint64(0), Val: uint64(1)},
		{Key: uint64(1), Val: m.Shard},
		{Key: uint64(2), Val: m.Epoch},
		{Key: uint64(3), Val: uint64(m.MaxLevel)},
		{Key: uint64(4), Val: domVals},
		{Key: uint64(5), Val: edgeVals},
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h), nil
}

type fragmentNodeKeyInput struct {
	levelKey        [32]byte
	domainKey       [32]byte
	shard           string
	epoch           uint64
	level           int
	domain          string
	policyHash      string
	timestamp       int64
	contextTag      string
	refRoot         string
	counterpartyPub string
	contentID       [32]byte
}

// deriveFragmentNodeKey binds level key + domain secret + canonical CBOR fragment context
// (shard, epoch, level, domain, policyHash pi_i, timestamp t_i, contextTag psi_i, refRoot rho_i, counterpartyPub, hdp).
func deriveFragmentNodeKey(in fragmentNodeKeyInput) ([32]byte, error) {
	var out [32]byte
	entries := cbor.Map{
		{Key: uint64(0), Val: in.shard},
		{Key: uint64(1), Val: in.epoch},
		{Key: uint64(2), Val: uint64(in.level)},
		{Key: uint64(3), Val: normDomain(in.domain)},
	}
	if ph := strings.ToLower(strings.TrimSpace(in.policyHash)); ph != "" {
		entries = append(entries, cbor.Pair{Key: uint64(4), Val: ph})
	}
	if in.timestamp > 0 {
		entries = append(entries, cbor.Pair{Key: uint64(5), Val: uint64(in.timestamp)})
	}
	if ct := strings.TrimSpace(in.contextTag); ct != "" {
		entries = append(entries, cbor.Pair{Key: uint64(6), Val: ct})
	}
	if rr := strings.ToLower(strings.TrimSpace(in.refRoot)); rr != "" {
		entries = append(entries, cbor.Pair{Key: uint64(7), Val: rr})
	}
	if cp := strings.ToLower(strings.TrimSpace(in.counterpartyPub)); cp != "" {
		entries = append(entries, cbor.Pair{Key: uint64(8), Val: cp})
	}
	ctxCBOR, err := core.EncodeCBOR(entries)
	if err != nil {
		return out, err
	}
	ikm := make([]byte, 64)
	copy(ikm[:32], in.levelKey[:])
	copy(ikm[32:], in.domainKey[:])
	defer core.ZeroBytes(ikm)
	b, err := hkdf.Key(sha256.New, ikm, in.contentID[:], "nektar:lattice:frag:v1:"+hex.EncodeToString(ctxCBOR), 32)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	core.ZeroBytes(b)
	return out, nil
}

// SealWithKeys encrypts plaintext under a fresh BRC-369 content scalar k wrapped to the CLKA node key.
//
//nolint:revive // exported signature
func SealWithKeys(shard string, epoch uint64, level int, domain string, contentID [32]byte, levelKey, domainKey [32]byte, plaintext []byte) (*SealedEnvelope, [32]byte, error) {
	return SealWithKeysAndPolicy(shard, epoch, level, domain, "", contentID, levelKey, domainKey, plaintext)
}

// SealWithKeysAndPolicy encrypts plaintext under a fresh BRC-369 content scalar k wrapped to the CLKA node key,
// optionally binding policyHash cryptographically into the derived node key.
//
//nolint:revive // exported signature
func SealWithKeysAndPolicy(shard string, epoch uint64, level int, domain, policyHash string, contentID [32]byte, levelKey, domainKey [32]byte, plaintext []byte) (*SealedEnvelope, [32]byte, error) {
	return SealWithKeysAndContext(shard, epoch, level, domain, SealContext{PolicyHash: policyHash}, contentID, levelKey, domainKey, plaintext)
}

// SealWithKeysAndContext encrypts plaintext under a fresh BRC-369 content scalar k wrapped to the CLKA node key,
// binding the full Paper §6 Eq. (316) & App A tuple (t_i, psi_i, rho_i, pi_i, l) + optional ECDH counterparty.
//
//nolint:revive // exported signature
func SealWithKeysAndContext(shard string, epoch uint64, level int, domain string, sctx SealContext, contentID [32]byte, levelKey, domainKey [32]byte, plaintext []byte) (*SealedEnvelope, [32]byte, error) {
	if err := clampLevel(level); err != nil {
		return nil, [32]byte{}, err
	}
	dom := normDomain(domain)
	ph := strings.ToLower(strings.TrimSpace(sctx.PolicyHash))
	ctag := strings.TrimSpace(sctx.ContextTag)
	rroot := strings.ToLower(strings.TrimSpace(sctx.RefRoot))
	cpub := strings.ToLower(strings.TrimSpace(sctx.CounterpartyPub))
	nodeKey, err := deriveFragmentNodeKey(fragmentNodeKeyInput{
		levelKey:        levelKey,
		domainKey:       domainKey,
		shard:           shard,
		epoch:           epoch,
		level:           level,
		domain:          dom,
		policyHash:      ph,
		timestamp:       sctx.Timestamp,
		contextTag:      ctag,
		refRoot:         rroot,
		counterpartyPub: cpub,
		contentID:       contentID,
	})
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer core.Zero32Array(&nodeKey)

	k, err := keyed.SampleKey(rand.Reader)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("lattice: sample BRC-369 key: %w", err)
	}
	salt, err := keyed.SampleSalt(rand.Reader)
	if err != nil {
		core.Zero32Array(&k)
		return nil, [32]byte{}, fmt.Errorf("lattice: sample salt: %w", err)
	}
	ct, err := keyed.SealSegment(k, salt, plaintext)
	if err != nil {
		core.Zero32Array(&k)
		return nil, [32]byte{}, fmt.Errorf("lattice: seal segment: %w", err)
	}
	commit := keyed.Commitment(k)
	wrap, err := keyed.WrapToEpoch(BRC369LatticeDomain, nodeKey, contentID, k, rand.Reader)
	if err != nil {
		core.Zero32Array(&k)
		return nil, [32]byte{}, fmt.Errorf("lattice: wrap to node key: %w", err)
	}
	return &SealedEnvelope{
		Scheme:          SchemeV3,
		Shard:           shard,
		Epoch:           epoch,
		Level:           level,
		Domain:          dom,
		PolicyHash:      ph,
		Timestamp:       sctx.Timestamp,
		ContextTag:      ctag,
		RefRoot:         rroot,
		CounterpartyPub: cpub,
		ContentID:       hex.EncodeToString(contentID[:]),
		KeyCommitment:   hex.EncodeToString(commit[:]),
		Salt:            hex.EncodeToString(salt[:]),
		Ciphertext:      hex.EncodeToString(ct),
		NodeWrap:        hex.EncodeToString(wrap),
	}, k, nil
}

func resolveTierKeyFromClearance(env *SealedEnvelope, clr *Clearance) ([32]byte, error) {
	var zero [32]byte
	if env.Scheme != "" && env.Scheme != SchemeV3 {
		return zero, fmt.Errorf("lattice: unsupported CLKA scheme %q (only %s is supported)", env.Scheme, SchemeV3)
	}
	if len(clr.TierKeys) > 0 {
		hx, ok := clr.TierKeys[strconv.Itoa(env.Level)]
		if !ok {
			return zero, fmt.Errorf("%w: tier %d not provisioned in clearance", ErrTierCompartmentDenied, env.Level)
		}
		b, err := hex.DecodeString(strings.TrimSpace(hx))
		if err != nil || len(b) != 32 {
			return zero, errors.New("lattice: invalid clearance tierKey hex")
		}
		var out [32]byte
		copy(out[:], b)
		return out, nil
	}
	if env.Level == clr.MaxLevel && strings.TrimSpace(clr.LevelKeyHex) != "" {
		b, err := hex.DecodeString(strings.TrimSpace(clr.LevelKeyHex))
		if err != nil || len(b) != 32 {
			return zero, errors.New("lattice: invalid clearance levelKeyHex")
		}
		var out [32]byte
		copy(out[:], b)
		return out, nil
	}
	return zero, fmt.Errorf("%w: tier %d not provisioned in clearance", ErrTierCompartmentDenied, env.Level)
}

// OpenWithClearance decrypts a CLKA SealedEnvelope completely offline using ONLY the caller's
// Clearance bundle and the public Manifest — cryptographically enforcing strict tier compartmentalization
// (zero upward or unprovisioned tier access) and no unauthorized lateral/upward domain traversal.
func OpenWithClearance(env *SealedEnvelope, clr *Clearance, manifest *Manifest) ([]byte, error) {
	if env == nil || clr == nil {
		return nil, errors.New("lattice: envelope and clearance are required")
	}
	if env.Shard != clr.Shard {
		return nil, ErrShardMismatch
	}
	if env.Epoch != clr.Epoch {
		return nil, ErrEpochMismatch
	}
	if env.Level > clr.MaxLevel {
		return nil, fmt.Errorf("%w: fragment level %d > clearance maxLevel %d", ErrUpwardTraversal, env.Level, clr.MaxLevel)
	}
	if manifest != nil {
		if manifest.Shard != env.Shard || manifest.Epoch != env.Epoch {
			return nil, ErrManifestTampered
		}
		gotHash, mErr := ComputeManifestHash(*manifest)
		if mErr != nil {
			return nil, ErrManifestTampered
		}
		if manifest.ManifestHash != "" && !strings.EqualFold(manifest.ManifestHash, gotHash) {
			return nil, ErrManifestTampered
		}
		if clr.ManifestHash != "" && !strings.EqualFold(clr.ManifestHash, gotHash) {
			return nil, ErrManifestTampered
		}
	}
	fragLevelKey, err := resolveTierKeyFromClearance(env, clr)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&fragLevelKey)

	domKey, err := resolveDomainKeyFromClearance(env.Shard, env.Epoch, normDomain(env.Domain), clr, manifest)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&domKey)

	return openWithNodeKeys(env, fragLevelKey, domKey)
}

func openWithNodeKeys(env *SealedEnvelope, levelKey, domainKey [32]byte) ([]byte, error) {
	cidBytes, err := hex.DecodeString(env.ContentID)
	if err != nil || len(cidBytes) != 32 {
		return nil, errors.New("lattice: invalid contentId")
	}
	commitBytes, err := hex.DecodeString(env.KeyCommitment)
	if err != nil || len(commitBytes) != 32 {
		return nil, errors.New("lattice: invalid keyCommitment")
	}
	saltBytes, err := hex.DecodeString(env.Salt)
	if err != nil || len(saltBytes) != keyed.SaltLen {
		return nil, errors.New("lattice: invalid salt")
	}
	ct, err := hex.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}
	wrap, err := hex.DecodeString(env.NodeWrap)
	if err != nil {
		return nil, err
	}
	var cid, commit [32]byte
	var salt [keyed.SaltLen]byte
	copy(cid[:], cidBytes)
	copy(commit[:], commitBytes)
	copy(salt[:], saltBytes)

	nodeKey, err := deriveFragmentNodeKey(fragmentNodeKeyInput{
		levelKey:        levelKey,
		domainKey:       domainKey,
		shard:           env.Shard,
		epoch:           env.Epoch,
		level:           env.Level,
		domain:          env.Domain,
		policyHash:      env.PolicyHash,
		timestamp:       env.Timestamp,
		contextTag:      env.ContextTag,
		refRoot:         env.RefRoot,
		counterpartyPub: env.CounterpartyPub,
		contentID:       cid,
	})
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&nodeKey)

	k, err := keyed.UnwrapFromEpoch(BRC369LatticeDomain, nodeKey, cid, wrap, commit)
	if err != nil {
		return nil, fmt.Errorf("lattice: BRC-369 unwrap/commitment check failed: %w", err)
	}
	defer core.Zero32Array(&k)
	return keyed.OpenSegment(k, salt, ct)
}

func resolveDomainKeyFromClearance(shard string, epoch uint64, target string, clr *Clearance, manifest *Manifest) ([32]byte, error) {
	var zero [32]byte
	if hx, ok := clr.DomainKeys[target]; ok {
		b, err := hex.DecodeString(strings.TrimSpace(hx))
		if err != nil || len(b) != 32 {
			return zero, errors.New("lattice: invalid clearance domain key hex")
		}
		var out [32]byte
		copy(out[:], b)
		return out, nil
	}
	if manifest == nil || len(manifest.Edges) == 0 {
		return zero, fmt.Errorf("%w: target domain %q", ErrDomainAccess, target)
	}
	if manifest.Shard != shard || manifest.Epoch != epoch {
		return zero, ErrManifestTampered
	}
	adj := make(map[string][]EdgeToken)
	for _, e := range manifest.Edges {
		adj[normDomain(e.Parent)] = append(adj[normDomain(e.Parent)], e)
	}
	// BFS downward from principal's granted frontier domains using public AEAD edge tokens.
	visited := make(map[string][32]byte, len(clr.DomainKeys))
	queue := make([]string, 0, len(clr.DomainKeys))
	defer func() {
		for k, v := range visited {
			core.Zero32Array(&v)
			delete(visited, k)
		}
	}()
	for dom, hx := range clr.DomainKeys {
		b, err := hex.DecodeString(strings.TrimSpace(hx))
		if err != nil || len(b) != 32 {
			continue
		}
		var dk [32]byte
		copy(dk[:], b)
		nd := normDomain(dom)
		visited[nd] = dk
		queue = append(queue, nd)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		curKey := visited[cur]
		for _, tok := range adj[cur] {
			child := normDomain(tok.Child)
			if _, seen := visited[child]; seen {
				continue
			}
			childKey, err := openEdgeToken(shard, epoch, tok, curKey)
			if err != nil {
				return zero, err
			}
			if child == target {
				return childKey, nil
			}
			visited[child] = childKey
			queue = append(queue, child)
		}
	}
	return zero, fmt.Errorf("%w: target domain %q", ErrDomainAccess, target)
}
