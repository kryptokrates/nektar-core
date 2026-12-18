package lattice

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"
)

// ClearanceGrantScope is the public, secret-free commitment describing what one shard grant unlocks.
type ClearanceGrantScope struct {
	Shard          string   `json:"shard"`
	MinEpoch       uint64   `json:"minEpoch"`
	MaxEpoch       uint64   `json:"maxEpoch"`
	AllowedTiers   []int    `json:"allowedTiers"`
	AllowedDomains []string `json:"allowedDomains"`
	ManifestHash   string   `json:"manifestHash,omitempty"`
}

// KeyRingScope is the public, secret-free canonical scope committed into ClearanceRoot (K).
type KeyRingScope struct {
	Version         int                   `json:"v"`
	PrincipalPubHex string                `json:"principalPubHex"`
	IssuedAt        int64                 `json:"issuedAt"`
	ExpiresAt       int64                 `json:"expiresAt,omitempty"`
	Grants          []ClearanceGrantScope `json:"grants"`
}

// ClearanceGrant carries the minimal GGM binary-HKDF subtree covers for one shard across [MinEpoch, MaxEpoch].
type ClearanceGrant struct {
	Scope            ClearanceGrantScope         `json:"scope"`
	CounterpartyPub  string                      `json:"counterpartyPub,omitempty"`
	TierEpochSeeds   map[int][]GGMSubtreeSeed    `json:"tierEpochSeeds"`
	DomainEpochSeeds map[string][]GGMSubtreeSeed `json:"domainEpochSeeds"`
}

// KeyRing is a multi-shard, epoch-interval-bounded cryptographic capability bundle.
// Evaluating with OpenWithKeyRing requires ZERO Manager/RootProvider reference: access control is pure HKDF math.
type KeyRing struct {
	Scope             KeyRingScope             `json:"scope"`
	Grants            []ClearanceGrant         `json:"grants"`
	ClearanceRoot     string                   `json:"clearanceRoot"` // 64-hex DSHA256(TagClearanceKeyRingV1 || CanonJSON(Scope))
	IssuerPubHex      string                   `json:"issuerPubHex,omitempty"`
	IssuerHandle      string                   `json:"issuerHandle,omitempty"`
	IssuerFingerProof *core.BfingerHandleProof `json:"issuerFingerProof,omitempty"`
	SignatureHex      string                   `json:"signatureHex,omitempty"`
}

// KeyRingGrantRequest requests GGM subtree key material for one shard inside Manager.IssueKeyRing.
type KeyRingGrantRequest struct {
	Shard           string
	MinEpoch        uint64
	MaxEpoch        uint64
	AllowedTiers    []int
	AllowedDomains  []string
	CounterpartyPub string
}

// KeyRingRequest requests a signed multi-shard KeyRing from Manager.
type KeyRingRequest struct {
	PrincipalPubHex string
	IssuedAt        int64
	ExpiresAt       int64
	Grants          []KeyRingGrantRequest
}

func normalizeKeyRingScope(sc KeyRingScope) KeyRingScope {
	out := sc
	if out.Version <= 0 {
		out.Version = 1
	}
	out.PrincipalPubHex = strings.ToLower(strings.TrimSpace(out.PrincipalPubHex))
	out.Grants = make([]ClearanceGrantScope, len(sc.Grants))
	for i, g := range sc.Grants {
		tiers := append([]int(nil), g.AllowedTiers...)
		sort.Ints(tiers)
		tiers = slices.Compact(tiers)
		doms := make([]string, 0, len(g.AllowedDomains))
		for _, d := range g.AllowedDomains {
			doms = append(doms, normDomain(d))
		}
		if len(doms) == 0 {
			doms = []string{DefaultDomain}
		}
		sort.Strings(doms)
		doms = slices.Compact(doms)
		out.Grants[i] = ClearanceGrantScope{
			Shard:          strings.TrimSpace(g.Shard),
			MinEpoch:       g.MinEpoch,
			MaxEpoch:       g.MaxEpoch,
			AllowedTiers:   tiers,
			AllowedDomains: doms,
			ManifestHash:   strings.ToLower(strings.TrimSpace(g.ManifestHash)),
		}
	}
	sort.Slice(out.Grants, func(i, j int) bool {
		if out.Grants[i].Shard != out.Grants[j].Shard {
			return out.Grants[i].Shard < out.Grants[j].Shard
		}
		if out.Grants[i].MinEpoch != out.Grants[j].MinEpoch {
			return out.Grants[i].MinEpoch < out.Grants[j].MinEpoch
		}
		return out.Grants[i].MaxEpoch < out.Grants[j].MaxEpoch
	})
	return out
}

// ComputeClearanceRoot computes the canonical 64-hex ClearanceRoot (K) committing KeyRingScope without secrets.
func ComputeClearanceRoot(sc KeyRingScope) (string, error) {
	norm := normalizeKeyRingScope(sc)
	raw, err := core.CanonicalJSON(norm)
	if err != nil {
		return "", err
	}
	return core.ToHex(core.DSHA256(core.Concat(core.TagClearanceKeyRingV1, raw))), nil
}

// resolveGGMShardMaster resolves the shard-level master root (epoch=0) for GGM interval-tree derivation.
func (m *Manager) resolveGGMShardMaster(ctx context.Context, shard, counterpartyPub string) ([32]byte, error) {
	return m.resolveRoot(ctx, shard, 0, counterpartyPub)
}

// GGMSealInput carries parameters for sealing a Law Book record under CLKA v4 GGM epoch keys.
type GGMSealInput struct {
	Shard       string
	Level       int
	Domain      string
	SealContext SealContext
	ContentID   [32]byte
	Plaintext   []byte
}

// SealFragmentGGM seals plaintext under CLKA v4 GGM binary-HKDF epoch keys for (shard, currentEpoch, level, domain).
func (m *Manager) SealFragmentGGM(ctx context.Context, in GGMSealInput) (*SealedEnvelope, [32]byte, error) {
	if err := clampLevel(in.Level); err != nil {
		return nil, [32]byte{}, err
	}
	epoch := m.CurrentEpoch(in.Shard)
	sctx := in.SealContext
	if strings.TrimSpace(sctx.CounterpartyPub) == "" {
		sctx.CounterpartyPub = m.resolveActiveCounterparty(ctx, in.Shard)
	}
	shardMaster, err := m.resolveGGMShardMaster(ctx, in.Shard, sctx.CounterpartyPub)
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer core.Zero32Array(&shardMaster)

	tierMaster, err := DeriveGGMShardTierMaster(shardMaster, in.Shard, in.Level)
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer core.Zero32Array(&tierMaster)

	domMaster, err := DeriveGGMShardDomainMaster(shardMaster, in.Shard, in.Domain)
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer core.Zero32Array(&domMaster)

	lvlKey, err := DeriveGGMEpochKey(tierMaster, in.Shard, epoch)
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer core.Zero32Array(&lvlKey)

	domKey, err := DeriveGGMEpochKey(domMaster, in.Shard, epoch)
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer core.Zero32Array(&domKey)

	env, contentKey, err := SealWithKeysAndContext(in.Shard, epoch, in.Level, in.Domain, sctx, in.ContentID, lvlKey, domKey, in.Plaintext)
	if err != nil {
		return nil, [32]byte{}, err
	}
	env.Scheme = SchemeV4GGM
	return env, contentKey, nil
}

// OpenFragmentGGMForOwner opens a SchemeV4GGM envelope for local owner-only operations (e.g., write-time
// active-ABox consistency gates). Adjudication and external callers MUST use pure keyless OpenWithKeyRing.
func (m *Manager) OpenFragmentGGMForOwner(ctx context.Context, env *SealedEnvelope) ([]byte, error) {
	if env == nil {
		return nil, errors.New("lattice: nil envelope")
	}
	if env.Scheme != SchemeV4GGM {
		return nil, fmt.Errorf("lattice: expected %s envelope, got %q", SchemeV4GGM, env.Scheme)
	}
	shardMaster, err := m.resolveGGMShardMaster(ctx, env.Shard, env.CounterpartyPub)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&shardMaster)

	tierMaster, err := DeriveGGMShardTierMaster(shardMaster, env.Shard, env.Level)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&tierMaster)

	domMaster, err := DeriveGGMShardDomainMaster(shardMaster, env.Shard, env.Domain)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&domMaster)

	lvlKey, err := DeriveGGMEpochKey(tierMaster, env.Shard, env.Epoch)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&lvlKey)

	domKey, err := DeriveGGMEpochKey(domMaster, env.Shard, env.Epoch)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&domKey)

	return openWithNodeKeys(env, lvlKey, domKey)
}

func (m *Manager) buildClearanceGrant(ctx context.Context, gr KeyRingGrantRequest) (ClearanceGrant, ClearanceGrantScope, error) {
	sh := strings.TrimSpace(gr.Shard)
	if sh == "" {
		return ClearanceGrant{}, ClearanceGrantScope{}, errors.New("lattice: grant requires non-empty shard")
	}
	if gr.MinEpoch > gr.MaxEpoch {
		return ClearanceGrant{}, ClearanceGrantScope{}, fmt.Errorf("lattice: grant %s invalid epoch interval [%d, %d]", sh, gr.MinEpoch, gr.MaxEpoch)
	}
	if len(gr.AllowedTiers) == 0 {
		return ClearanceGrant{}, ClearanceGrantScope{}, fmt.Errorf("lattice: grant %s requires at least one allowed tier", sh)
	}
	cp := strings.TrimSpace(gr.CounterpartyPub)
	if cp == "" {
		cp = m.resolveActiveCounterparty(ctx, sh)
	}
	shardMaster, err := m.resolveGGMShardMaster(ctx, sh, cp)
	if err != nil {
		return ClearanceGrant{}, ClearanceGrantScope{}, err
	}
	defer core.Zero32Array(&shardMaster)

	tiers := append([]int(nil), gr.AllowedTiers...)
	sort.Ints(tiers)
	tiers = slices.Compact(tiers)
	tierSeeds := make(map[int][]GGMSubtreeSeed, len(tiers))
	for _, tier := range tiers {
		tMaster, tErr := DeriveGGMShardTierMaster(shardMaster, sh, tier)
		if tErr != nil {
			return ClearanceGrant{}, ClearanceGrantScope{}, tErr
		}
		cov, cErr := CoverGGMEpochInterval(tMaster, gr.MinEpoch, gr.MaxEpoch)
		core.Zero32Array(&tMaster)
		if cErr != nil {
			return ClearanceGrant{}, ClearanceGrantScope{}, cErr
		}
		tierSeeds[tier] = cov
	}

	doms := make([]string, 0, len(gr.AllowedDomains))
	for _, d := range gr.AllowedDomains {
		doms = append(doms, normDomain(d))
	}
	if len(doms) == 0 {
		doms = []string{DefaultDomain}
	}
	sort.Strings(doms)
	doms = slices.Compact(doms)
	domSeeds := make(map[string][]GGMSubtreeSeed, len(doms))
	for _, d := range doms {
		dMaster, dErr := DeriveGGMShardDomainMaster(shardMaster, sh, d)
		if dErr != nil {
			return ClearanceGrant{}, ClearanceGrantScope{}, dErr
		}
		cov, cErr := CoverGGMEpochInterval(dMaster, gr.MinEpoch, gr.MaxEpoch)
		core.Zero32Array(&dMaster)
		if cErr != nil {
			return ClearanceGrant{}, ClearanceGrantScope{}, cErr
		}
		domSeeds[d] = cov
	}

	sc := ClearanceGrantScope{
		Shard:          sh,
		MinEpoch:       gr.MinEpoch,
		MaxEpoch:       gr.MaxEpoch,
		AllowedTiers:   tiers,
		AllowedDomains: doms,
	}
	return ClearanceGrant{
		Scope:            sc,
		CounterpartyPub:  strings.ToLower(strings.TrimSpace(cp)),
		TierEpochSeeds:   tierSeeds,
		DomainEpochSeeds: domSeeds,
	}, sc, nil
}

// IssueKeyRing provisions a multi-shard, epoch-interval-bounded GGM KeyRing signed by the authority signer.
// Only the exact requested (tier, domain) GGM subtree covers for [MinEpoch, MaxEpoch] are emitted.
func (m *Manager) IssueKeyRing(
	ctx context.Context,
	req KeyRingRequest,
	signDigest func(digest32 []byte) (sigHex string, issuerPubHex string, err error),
) (*KeyRing, error) {
	if m == nil {
		return nil, errors.New("lattice: nil manager")
	}
	if len(req.Grants) == 0 {
		return nil, errors.New("lattice: KeyRing requires at least one grant")
	}
	grants := make([]ClearanceGrant, 0, len(req.Grants))
	scopes := make([]ClearanceGrantScope, 0, len(req.Grants))

	for _, grReq := range req.Grants {
		gr, sc, err := m.buildClearanceGrant(ctx, grReq)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, sc)
		grants = append(grants, gr)
	}

	sort.Slice(grants, func(i, j int) bool {
		if grants[i].Scope.Shard != grants[j].Scope.Shard {
			return grants[i].Scope.Shard < grants[j].Scope.Shard
		}
		if grants[i].Scope.MinEpoch != grants[j].Scope.MinEpoch {
			return grants[i].Scope.MinEpoch < grants[j].Scope.MinEpoch
		}
		return grants[i].Scope.MaxEpoch < grants[j].Scope.MaxEpoch
	})

	krScope := normalizeKeyRingScope(KeyRingScope{
		Version:         1,
		PrincipalPubHex: req.PrincipalPubHex,
		IssuedAt:        req.IssuedAt,
		ExpiresAt:       req.ExpiresAt,
		Grants:          scopes,
	})
	rootHex, err := ComputeClearanceRoot(krScope)
	if err != nil {
		return nil, err
	}
	kr := &KeyRing{
		Scope:         krScope,
		Grants:        grants,
		ClearanceRoot: rootHex,
	}
	if signDigest != nil {
		digest, _ := hex.DecodeString(rootHex)
		sigHex, pubHex, sErr := signDigest(digest)
		if sErr != nil {
			return nil, fmt.Errorf("lattice: sign KeyRing: %w", sErr)
		}
		kr.IssuerPubHex = strings.ToLower(strings.TrimSpace(pubHex))
		kr.SignatureHex = strings.ToLower(strings.TrimSpace(sigHex))
	}
	return kr, nil
}

// VerifyKeyRingSignature verifies ClearanceRoot consistency, grant-scope parity, and mandatory ECDSA signature.
func VerifyKeyRingSignature(kr *KeyRing, expectedIssuerPubHex string) error {
	return VerifyKeyRingSignatureAt(kr, expectedIssuerPubHex, 0)
}

// VerifyKeyRingSignatureAt verifies ClearanceRoot consistency, grant-scope parity, mandatory non-empty ECDSA signature,
// and (when nowUnix > 0 and ExpiresAt > 0) temporal validity `nowUnix <= ExpiresAt`.
func VerifyKeyRingSignatureAt(kr *KeyRing, expectedIssuerPubHex string, nowUnix int64) error {
	if kr == nil {
		return errors.New("lattice: nil KeyRing")
	}
	wantRoot, err := ComputeClearanceRoot(kr.Scope)
	if err != nil {
		return err
	}
	if !strings.EqualFold(wantRoot, strings.TrimSpace(kr.ClearanceRoot)) {
		return fmt.Errorf("lattice: KeyRing clearanceRoot mismatch (got %s, want %s)", kr.ClearanceRoot, wantRoot)
	}
	if len(kr.Grants) != len(kr.Scope.Grants) {
		return errors.New("lattice: KeyRing grants length mismatches scope")
	}
	if nowUnix > 0 && kr.Scope.ExpiresAt > 0 && nowUnix > kr.Scope.ExpiresAt {
		return fmt.Errorf("lattice: KeyRing expired at %d (now %d)", kr.Scope.ExpiresAt, nowUnix)
	}
	if strings.TrimSpace(kr.IssuerPubHex) == "" || strings.TrimSpace(kr.SignatureHex) == "" {
		return errors.New("lattice: KeyRing requires non-empty issuerPubHex and ECDSA signatureHex")
	}
	if strings.TrimSpace(expectedIssuerPubHex) != "" {
		if !strings.EqualFold(strings.TrimSpace(kr.IssuerPubHex), strings.TrimSpace(expectedIssuerPubHex)) {
			return errors.New("lattice: KeyRing issuer pubkey mismatch")
		}
	}
	return verifyKeyRingECDSA(wantRoot, kr.IssuerPubHex, kr.SignatureHex)
}

func verifyKeyRingECDSA(wantRoot, issuerPubHex, sigHex string) error {
	digest, dErr := hex.DecodeString(wantRoot)
	if dErr != nil || len(digest) != 32 {
		return errors.New("lattice: invalid KeyRing clearanceRoot digest")
	}
	lowerPub := strings.ToLower(strings.TrimSpace(issuerPubHex))
	lowerSig := strings.ToLower(strings.TrimSpace(sigHex))
	if fErr := core.FastVerifyStrictHex(lowerPub, lowerSig, digest); fErr == nil {
		return nil
	}
	pubBytes, pErr := hex.DecodeString(strings.TrimSpace(issuerPubHex))
	if pErr != nil {
		return fmt.Errorf("lattice: invalid KeyRing issuerPubHex: %w", pErr)
	}
	pub, pErr := ec.ParsePubKey(pubBytes)
	if pErr != nil {
		return fmt.Errorf("lattice: parse KeyRing issuer pubkey: %w", pErr)
	}
	sigBytes, sErr := hex.DecodeString(strings.TrimSpace(sigHex))
	if sErr != nil {
		return fmt.Errorf("lattice: invalid KeyRing signatureHex: %w", sErr)
	}
	sig, sErr := ec.ParseDERSignature(sigBytes)
	if sErr != nil {
		return fmt.Errorf("lattice: parse KeyRing DER signature: %w", sErr)
	}
	if !sig.Verify(digest, pub) {
		return errors.New("lattice: KeyRing ECDSA signature verification failed")
	}
	return nil
}

type tierEpochCacheKey struct {
	grantIdx int
	epoch    uint64
	tier     int
}

type domainEpochCacheKey struct {
	grantIdx int
	epoch    uint64
	domain   string
}

type cachedDerivedKey32 struct {
	key [32]byte
	ok  bool
}

// KeyRingSession memoizes GGM binary-HKDF key derivations across a batch of envelopes opened
// under one KeyRing and Manifest map (zero Manager / wallet reference).
type KeyRingSession struct {
	kr        *KeyRing
	manifests map[string]*Manifest
	tierKeys  map[tierEpochCacheKey]cachedDerivedKey32
	domKeys   map[domainEpochCacheKey]cachedDerivedKey32
}

// NewKeyRingSession creates a batch GGM decryption session for kr and manifests.
func NewKeyRingSession(kr *KeyRing, manifests map[string]*Manifest) *KeyRingSession {
	return &KeyRingSession{
		kr:        kr,
		manifests: manifests,
		tierKeys:  make(map[tierEpochCacheKey]cachedDerivedKey32, 8),
		domKeys:   make(map[domainEpochCacheKey]cachedDerivedKey32, 8),
	}
}

// Close scrubs all memoized GGM epoch keys from memory.
func (s *KeyRingSession) Close() {
	if s == nil {
		return
	}
	for k, v := range s.tierKeys {
		core.Zero32Array(&v.key)
		delete(s.tierKeys, k)
	}
	for k, v := range s.domKeys {
		core.Zero32Array(&v.key)
		delete(s.domKeys, k)
	}
}

// Open decrypts env using memoized GGM binary-HKDF keys derived strictly from s.kr.
func (s *KeyRingSession) Open(env *SealedEnvelope) ([]byte, bool, error) {
	if s == nil || env == nil || s.kr == nil {
		return nil, false, nil
	}
	if env.Scheme != SchemeV4GGM {
		return nil, false, fmt.Errorf("lattice: OpenWithKeyRing requires %s envelope (got %q)", SchemeV4GGM, env.Scheme)
	}
	wantDomain := normDomain(env.Domain)
	for i := range s.kr.Grants {
		gr := &s.kr.Grants[i]
		if gr.Scope.Shard != env.Shard {
			continue
		}
		if env.Epoch < gr.Scope.MinEpoch || env.Epoch > gr.Scope.MaxEpoch {
			continue
		}
		tierCover, hasTier := gr.TierEpochSeeds[env.Level]
		if !hasTier || len(tierCover) == 0 {
			continue
		}
		tk := tierEpochCacheKey{grantIdx: i, epoch: env.Epoch, tier: env.Level}
		cachedLvl, hasCachedLvl := s.tierKeys[tk]
		if !hasCachedLvl {
			lvlKey, okLvl, err := DeriveFromGGMCover(tierCover, env.Shard, env.Epoch)
			if err != nil {
				return nil, false, err
			}
			cachedLvl = cachedDerivedKey32{key: lvlKey, ok: okLvl}
			s.tierKeys[tk] = cachedLvl
		}
		if !cachedLvl.ok {
			continue
		}
		dk := domainEpochCacheKey{grantIdx: i, epoch: env.Epoch, domain: wantDomain}
		cachedDom, hasCachedDom := s.domKeys[dk]
		if !hasCachedDom {
			domKey, okDom, err := resolveKeyRingDomainKey(gr, env.Shard, env.Epoch, wantDomain, s.manifests)
			if err != nil {
				return nil, false, err
			}
			cachedDom = cachedDerivedKey32{key: domKey, ok: okDom}
			s.domKeys[dk] = cachedDom
		}
		if !cachedDom.ok {
			continue
		}
		plain, openErr := openWithNodeKeys(env, cachedLvl.key, cachedDom.key)
		if openErr != nil {
			grCP := strings.TrimSpace(gr.CounterpartyPub)
			envCP := strings.TrimSpace(env.CounterpartyPub)
			if grCP != "" && envCP != "" && !strings.EqualFold(grCP, envCP) {
				continue
			}
			return nil, false, openErr
		}
		return plain, true, nil
	}
	return nil, false, nil
}

// OpenWithKeyRing is a PURE KEYLESS decryption boundary taking ZERO Manager or RootProvider.
// Access control is enforced strictly by GGM binary-HKDF key derivability: unauthorized shards,
// tiers, domains, or epochs outside [MinEpoch, MaxEpoch] mathematically cannot be decrypted and
// return (nil, false, nil).
func OpenWithKeyRing(env *SealedEnvelope, kr *KeyRing, manifests map[string]*Manifest) ([]byte, bool, error) {
	if env == nil || kr == nil {
		return nil, false, nil
	}
	if env.Scheme != SchemeV4GGM {
		return nil, false, fmt.Errorf("lattice: OpenWithKeyRing requires %s envelope (got %q)", SchemeV4GGM, env.Scheme)
	}
	wantDomain := normDomain(env.Domain)
	for i := range kr.Grants {
		gr := &kr.Grants[i]
		if gr.Scope.Shard != env.Shard {
			continue
		}
		if env.Epoch < gr.Scope.MinEpoch || env.Epoch > gr.Scope.MaxEpoch {
			continue
		}
		tierCover, hasTier := gr.TierEpochSeeds[env.Level]
		if !hasTier || len(tierCover) == 0 {
			continue
		}
		lvlKey, okLvl, err := DeriveFromGGMCover(tierCover, env.Shard, env.Epoch)
		if err != nil {
			return nil, false, err
		}
		if !okLvl {
			continue
		}
		domKey, okDom, err := resolveKeyRingDomainKey(gr, env.Shard, env.Epoch, wantDomain, manifests)
		if err != nil {
			return nil, false, err
		}
		if !okDom {
			continue
		}
		plain, openErr := openWithNodeKeys(env, lvlKey, domKey)
		if openErr != nil {
			// When a shard contains historical envelopes sealed under a different 2-party
			// counterparty/wallet custody key (e.g. embedded wallet before migrating to BSV Desktop),
			// treat non-matching CounterpartyPub envelopes as outside this grant's cryptographic
			// scope. Same-counterparty (or unspecified-counterparty) failures ALWAYS fail closed.
			grCP := strings.TrimSpace(gr.CounterpartyPub)
			envCP := strings.TrimSpace(env.CounterpartyPub)
			if grCP != "" && envCP != "" && !strings.EqualFold(grCP, envCP) {
				continue
			}
			return nil, false, openErr
		}
		return plain, true, nil
	}
	return nil, false, nil
}

// ManifestEpochKey returns the canonical map key for a shard's epoch-specific GGM Manifest (`"shard@epoch"`).
func ManifestEpochKey(shard string, epoch uint64) string {
	return fmt.Sprintf("%s@%d", strings.TrimSpace(shard), epoch)
}

// DomainHierarchy returns a copy of the configured domain dominance edges for shard.
func (m *Manager) DomainHierarchy(shard string) []DomainEdge {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.states[strings.TrimSpace(shard)]
	if st == nil || len(st.DomainEdges) == 0 {
		return nil
	}
	return append([]DomainEdge(nil), st.DomainEdges...)
}

// ShardDomains returns all configured domains for shard (always including DefaultDomain).
func (m *Manager) ShardDomains(shard string) []string {
	domSet := map[string]bool{DefaultDomain: true}
	if m != nil {
		m.mu.RLock()
		if st := m.states[strings.TrimSpace(shard)]; st != nil {
			for _, e := range st.DomainEdges {
				domSet[normDomain(e.Parent)] = true
				domSet[normDomain(e.Child)] = true
			}
		}
		m.mu.RUnlock()
	}
	out := make([]string, 0, len(domSet))
	for d := range domSet {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// BuildManifestGGM constructs the canonical CBOR-hashed Manifest for (shard, epoch) with EdgeTokens
// sealed under CLKA v4 GGM binary-HKDF domain epoch keys (so parent grants in a KeyRing cleanly unwrap
// child domains in OpenWithKeyRing without ErrManifestTampered).
func (m *Manager) BuildManifestGGM(ctx context.Context, shard string, epoch uint64) (*Manifest, error) {
	return m.BuildManifestGGMWithCP(ctx, shard, epoch, m.resolveActiveCounterparty(ctx, shard))
}

// BuildManifestGGMWithCP constructs a GGM v4 Manifest under an explicit 2-party ECDH counterparty pubkey.
func (m *Manager) BuildManifestGGMWithCP(ctx context.Context, shard string, epoch uint64, cp string) (*Manifest, error) {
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
	shardMaster, err := m.resolveGGMShardMaster(ctx, shard, cp)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&shardMaster)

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
		pMaster, pErr := DeriveGGMShardDomainMaster(shardMaster, shard, e.Parent)
		if pErr != nil {
			return nil, pErr
		}
		pk, pErr := DeriveGGMEpochKey(pMaster, shard, epoch)
		core.Zero32Array(&pMaster)
		if pErr != nil {
			return nil, pErr
		}
		cMaster, cErr := DeriveGGMShardDomainMaster(shardMaster, shard, e.Child)
		if cErr != nil {
			core.Zero32Array(&pk)
			return nil, cErr
		}
		ck, cErr := DeriveGGMEpochKey(cMaster, shard, epoch)
		core.Zero32Array(&cMaster)
		if cErr != nil {
			core.Zero32Array(&pk)
			return nil, cErr
		}
		tok, tErr := sealEdgeToken(shard, epoch, e.Parent, e.Child, pk, ck)
		core.Zero32Array(&pk)
		core.Zero32Array(&ck)
		if tErr != nil {
			return nil, tErr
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

func resolveKeyRingDomainKey(
	gr *ClearanceGrant,
	shard string,
	epoch uint64,
	wantDomain string,
	manifests map[string]*Manifest,
) ([32]byte, bool, error) {
	if cover, ok := gr.DomainEpochSeeds[wantDomain]; ok && len(cover) > 0 {
		return DeriveFromGGMCover(cover, shard, epoch)
	}
	// Downward DAG edge-token traversal using GGM v4 epoch-derived domain keys from this KeyRing only.
	var man *Manifest
	if manifests != nil {
		man = manifests[ManifestEpochKey(shard, epoch)]
		if man == nil {
			if fallback := manifests[shard]; fallback != nil && (fallback.Epoch == 0 || fallback.Epoch == epoch) {
				man = fallback
			}
		}
	}
	if man == nil || len(man.Edges) == 0 {
		return [32]byte{}, false, nil
	}
	derivedDoms := make(map[string]string, len(gr.DomainEpochSeeds))
	for d, cov := range gr.DomainEpochSeeds {
		if k, ok, err := DeriveFromGGMCover(cov, shard, epoch); err == nil && ok {
			derivedDoms[d] = hex.EncodeToString(k[:])
		}
	}
	if len(derivedDoms) == 0 {
		return [32]byte{}, false, nil
	}
	dk, err := resolveDomainKeyFromClearance(shard, epoch, wantDomain, &Clearance{DomainKeys: derivedDoms}, man)
	if err != nil {
		if errors.Is(err, ErrDomainAccess) {
			return [32]byte{}, false, nil
		}
		return [32]byte{}, false, err
	}
	return dk, true, nil
}
