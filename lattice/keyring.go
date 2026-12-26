package lattice

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

// ClearanceGrantScope is the public, secret-free commitment describing what one shard grant unlocks.
type ClearanceGrantScope struct {
	Shard           string   `json:"shard"`
	MinEpoch        uint64   `json:"minEpoch"`
	MaxEpoch        uint64   `json:"maxEpoch"`
	AllowedTiers    []int    `json:"allowedTiers"`
	AllowedDomains  []string `json:"allowedDomains"`
	AllowedBranches []string `json:"allowedBranches,omitempty"`
	ManifestHash    string   `json:"manifestHash,omitempty"`
	CounterpartyPub string   `json:"counterpartyPub,omitempty"`
}

// KeyRingScope is the public, secret-free canonical scope committed into ClearanceRoot (K).
type KeyRingScope struct {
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
	BranchGrants     []BranchSubtreeGrant        `json:"branchGrants,omitempty"`
}

// KeyRing is a multi-shard, epoch-interval-bounded cryptographic capability bundle.
// Evaluating with OpenWithKeyRing requires ZERO Manager/RootProvider reference: access control is pure HKDF math.
type KeyRing struct {
	Scope             KeyRingScope             `json:"scope"`
	Grants            []ClearanceGrant         `json:"grants"`
	ClearanceRoot     string                   `json:"clearanceRoot"` // 64-hex DSHA256(TagClearanceKeyRing || CBOR(Scope))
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
	AllowedBranches []string
	CounterpartyPub string
}

// KeyRingRequest requests a signed multi-shard KeyRing from Manager.
type KeyRingRequest struct {
	PrincipalPubHex         string
	IssuedAt                int64
	ExpiresAt               int64
	Grants                  []KeyRingGrantRequest
	AllowOwnerVaultInternal bool `json:"-"` // internal local-owner self-evaluation only (never external KeyRings)
}

func normalizeKeyRingScope(sc KeyRingScope) KeyRingScope {
	out := sc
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
		branches, _ := normalizeBranchList(g.AllowedBranches)
		out.Grants[i] = ClearanceGrantScope{
			Shard:           strings.TrimSpace(g.Shard),
			MinEpoch:        g.MinEpoch,
			MaxEpoch:        g.MaxEpoch,
			AllowedTiers:    tiers,
			AllowedDomains:  doms,
			AllowedBranches: branches,
			ManifestHash:    strings.ToLower(strings.TrimSpace(g.ManifestHash)),
			CounterpartyPub: strings.ToLower(strings.TrimSpace(g.CounterpartyPub)),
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

// ComputeClearanceRoot computes the canonical 64-hex ClearanceRoot (K) committing KeyRingScope in CBOR without secrets.
func ComputeClearanceRoot(sc KeyRingScope) (string, error) {
	norm := normalizeKeyRingScope(sc)
	raw, err := encodeKeyRingScopeCBOR(norm)
	if err != nil {
		return "", err
	}
	return core.ToHex(core.DSHA256(core.Concat(core.TagClearanceKeyRing, raw))), nil
}

func encodeKeyRingScopeCBOR(sc KeyRingScope) ([]byte, error) {
	grants := make([]cbor.Value, len(sc.Grants))
	for i, g := range sc.Grants {
		tiers := make([]cbor.Value, len(g.AllowedTiers))
		for j, t := range g.AllowedTiers {
			tiers[j] = int64(t)
		}
		gm := cbor.Map{
			{Key: uint64(1), Val: g.Shard},
			{Key: uint64(2), Val: g.MinEpoch},
			{Key: uint64(3), Val: g.MaxEpoch},
			{Key: uint64(4), Val: tiers},
			{Key: uint64(5), Val: core.CBORStringsVal(g.AllowedDomains)},
			{Key: uint64(6), Val: g.ManifestHash},
			{Key: uint64(7), Val: g.CounterpartyPub},
		}
		if len(g.AllowedBranches) > 0 {
			gm = append(gm, cbor.Pair{Key: uint64(9), Val: core.CBORStringsVal(g.AllowedBranches)})
		}
		grants[i] = gm
	}
	return core.EncodeCBOR(cbor.Map{
		{Key: uint64(1), Val: sc.PrincipalPubHex},
		{Key: uint64(2), Val: sc.IssuedAt},
		{Key: uint64(3), Val: sc.ExpiresAt},
		{Key: uint64(4), Val: grants},
	})
}

// GGMSealInput carries parameters for sealing a Rules record under CLKA GGM epoch keys.
type GGMSealInput struct {
	Shard       string
	Level       int
	Domain      string
	SealContext SealContext
	ContentID   [32]byte
	Plaintext   []byte
}

// SealFragmentGGM seals plaintext under CLKA GGM binary-HKDF epoch keys for (shard, currentEpoch, level, domain).
func (m *Manager) SealFragmentGGM(ctx context.Context, in GGMSealInput) (*SealedEnvelope, [32]byte, error) {
	if err := clampLevel(in.Level); err != nil {
		return nil, [32]byte{}, err
	}
	epoch := m.CurrentEpoch(in.Shard)
	sctx := in.SealContext
	if strings.TrimSpace(sctx.CounterpartyPub) == "" {
		cp, err := m.resolveActiveCounterparty(ctx, in.Shard)
		if err != nil {
			return nil, [32]byte{}, err
		}
		sctx.CounterpartyPub = cp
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

	obk, err := deriveOwnerBranchKey(shardMaster, in.Shard, sctx.BranchPath)
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer core.Zero32Array(&obk.key)
	if obk.ok {
		sctx.BranchPath = obk.normPath
		sctx.BranchNodePub = obk.nodePub
	}

	env, contentKey, err := sealWithOptionalBranchKey(branchSealInput{
		shard:        in.Shard,
		epoch:        epoch,
		level:        in.Level,
		domain:       in.Domain,
		sctx:         sctx,
		contentID:    in.ContentID,
		levelKey:     lvlKey,
		domainKey:    domKey,
		branchKey:    obk.key,
		hasBranchKey: obk.ok,
		plaintext:    in.Plaintext,
	})
	if err != nil {
		return nil, [32]byte{}, err
	}
	env.Scheme = SchemeGGM
	return env, contentKey, nil
}

// OpenFragmentGGMForOwner opens a SchemeGGM envelope for local owner-only operations (e.g., write-time
// active-ABox consistency gates). Adjudication and external callers MUST use pure keyless OpenWithKeyRing.
func (m *Manager) OpenFragmentGGMForOwner(ctx context.Context, env *SealedEnvelope) ([]byte, error) {
	if env == nil {
		return nil, errors.New("lattice: nil envelope")
	}
	if env.Scheme != SchemeGGM {
		return nil, fmt.Errorf("lattice: expected %s envelope, got %q", SchemeGGM, env.Scheme)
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

	obk, err := deriveOwnerBranchKey(shardMaster, env.Shard, env.BranchPath)
	if err != nil {
		return nil, err
	}
	defer core.Zero32Array(&obk.key)

	return openWithNodeAndBranchKeys(env, lvlKey, domKey, obk.key, obk.ok)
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
		var err error
		cp, err = m.resolveActiveCounterparty(ctx, sh)
		if err != nil {
			return ClearanceGrant{}, ClearanceGrantScope{}, err
		}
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

	branchGrants, normBranches, err := buildShardBranchGrants(shardMaster, sh, gr.AllowedBranches)
	if err != nil {
		return ClearanceGrant{}, ClearanceGrantScope{}, err
	}

	sc := ClearanceGrantScope{
		Shard:           sh,
		MinEpoch:        gr.MinEpoch,
		MaxEpoch:        gr.MaxEpoch,
		AllowedTiers:    tiers,
		AllowedDomains:  doms,
		AllowedBranches: normBranches,
		CounterpartyPub: strings.ToLower(strings.TrimSpace(cp)),
	}
	return ClearanceGrant{
		Scope:            sc,
		CounterpartyPub:  strings.ToLower(strings.TrimSpace(cp)),
		TierEpochSeeds:   tierSeeds,
		DomainEpochSeeds: domSeeds,
		BranchGrants:     branchGrants,
	}, sc, nil
}

// DefaultKeyRingTTLSeconds enforces Paper §7 bounded-lifetime key discipline (30 days)
// whenever an exported KeyRing omits an explicit ExpiresAt timestamp.
const DefaultKeyRingTTLSeconds int64 = 30 * 24 * 3600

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
	if req.IssuedAt <= 0 {
		req.IssuedAt = time.Now().Unix()
	}
	if req.IssuedAt > time.Now().Unix()+300 {
		return nil, errors.New("lattice: KeyRing issuedAt too far in the future")
	}
	if !req.AllowOwnerVaultInternal && req.ExpiresAt <= 0 {
		expBase := max(req.IssuedAt, time.Now().Unix())
		req.ExpiresAt = expBase + DefaultKeyRingTTLSeconds
	}
	if req.ExpiresAt > 0 && req.ExpiresAt < req.IssuedAt {
		return nil, errors.New("lattice: KeyRing expiresAt < issuedAt")
	}
	grants := make([]ClearanceGrant, 0, len(req.Grants))
	scopes := make([]ClearanceGrantScope, 0, len(req.Grants))

	for _, grReq := range req.Grants {
		if !req.AllowOwnerVaultInternal {
			for _, t := range grReq.AllowedTiers {
				if t >= 80 {
					return nil, fmt.Errorf("lattice: Locked Vault tier %d cannot be exported in a KeyRing", t)
				}
			}
		}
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
	if signDigest == nil {
		return nil, errors.New("lattice: IssueKeyRing requires a non-nil signDigest callback")
	}
	digest, _ := hex.DecodeString(rootHex)
	sigHex, pubHex, sErr := signDigest(digest)
	if sErr != nil {
		return nil, fmt.Errorf("lattice: sign KeyRing: %w", sErr)
	}
	kr.IssuerPubHex = strings.ToLower(strings.TrimSpace(pubHex))
	kr.SignatureHex = strings.ToLower(strings.TrimSpace(sigHex))
	return kr, nil
}

// VerifyKeyRingSignature verifies ClearanceRoot consistency, grant-scope parity, and mandatory ECDSA signature
// without checking ExpiresAt (nowUnix == 0). Prefer VerifyKeyRingSignatureAt(..., time.Now().Unix()) on runtime paths.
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
	if err := verifyKeyRingGrantsParity(kr); err != nil {
		return err
	}
	if kr.Scope.ExpiresAt > 0 && kr.Scope.ExpiresAt < kr.Scope.IssuedAt {
		return fmt.Errorf("lattice: KeyRing expiresAt %d < issuedAt %d", kr.Scope.ExpiresAt, kr.Scope.IssuedAt)
	}
	if nowUnix > 0 {
		wallNow := time.Now().Unix()
		if kr.Scope.IssuedAt > wallNow+300 {
			return fmt.Errorf("lattice: KeyRing issuedAt %d is in the future (wallNow %d)", kr.Scope.IssuedAt, wallNow)
		}
		if kr.Scope.ExpiresAt > 0 && nowUnix > kr.Scope.ExpiresAt {
			return fmt.Errorf("lattice: KeyRing expired at %d (now %d)", kr.Scope.ExpiresAt, nowUnix)
		}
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
	if fErr := core.FastVerifyStrictHex(lowerPub, lowerSig, digest); fErr != nil {
		return fmt.Errorf("lattice: KeyRing strict ECDSA verification failed: %w", fErr)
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
	sigErr    error
	sigDone   bool
	tierKeys  map[tierEpochCacheKey]*cachedDerivedKey32
	domKeys   map[domainEpochCacheKey]*cachedDerivedKey32
}

// NewKeyRingSession creates a batch GGM decryption session for kr and manifests.
func NewKeyRingSession(kr *KeyRing, manifests map[string]*Manifest) *KeyRingSession {
	return &KeyRingSession{
		kr:        kr,
		manifests: manifests,
		tierKeys:  make(map[tierEpochCacheKey]*cachedDerivedKey32, 8),
		domKeys:   make(map[domainEpochCacheKey]*cachedDerivedKey32, 8),
	}
}

// Close scrubs all memoized GGM epoch keys in place from heap memory.
func (s *KeyRingSession) Close() {
	if s == nil {
		return
	}
	for k, v := range s.tierKeys {
		if v != nil {
			core.Zero32Array(&v.key)
		}
		delete(s.tierKeys, k)
	}
	for k, v := range s.domKeys {
		if v != nil {
			core.Zero32Array(&v.key)
		}
		delete(s.domKeys, k)
	}
}

func validateKeyRingForOpen(kr *KeyRing) error {
	if kr == nil {
		return nil
	}
	if strings.TrimSpace(kr.ClearanceRoot) == "" || strings.TrimSpace(kr.IssuerPubHex) == "" || strings.TrimSpace(kr.SignatureHex) == "" {
		return errors.New("lattice: KeyRing requires non-empty clearanceRoot, issuerPubHex, and signatureHex")
	}
	return VerifyKeyRingSignatureAt(kr, "", time.Now().Unix())
}

// Open decrypts env using memoized GGM binary-HKDF keys derived strictly from s.kr.
func (s *KeyRingSession) Open(env *SealedEnvelope) ([]byte, bool, error) {
	if s == nil || env == nil || s.kr == nil {
		return nil, false, nil
	}
	if !s.sigDone {
		s.sigErr = validateKeyRingForOpen(s.kr)
		s.sigDone = true
	}
	if s.sigErr != nil {
		return nil, false, s.sigErr
	}
	if env.Scheme != SchemeGGM {
		return nil, false, fmt.Errorf("lattice: OpenWithKeyRing requires %s envelope (got %q)", SchemeGGM, env.Scheme)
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
			cachedLvl = &cachedDerivedKey32{key: lvlKey, ok: okLvl}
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
			cachedDom = &cachedDerivedKey32{key: domKey, ok: okDom}
			s.domKeys[dk] = cachedDom
		}
		if !cachedDom.ok {
			continue
		}
		branchKey, hasBranch, okBranch, bErr := resolveKeyRingBranchKey(gr, env)
		if bErr != nil {
			return nil, false, bErr
		}
		if !okBranch {
			core.Zero32Array(&branchKey)
			continue
		}
		plain, openErr := openWithNodeAndBranchKeys(env, cachedLvl.key, cachedDom.key, branchKey, hasBranch)
		core.Zero32Array(&branchKey)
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
	if err := validateKeyRingForOpen(kr); err != nil {
		return nil, false, err
	}
	if env.Scheme != SchemeGGM {
		return nil, false, fmt.Errorf("lattice: OpenWithKeyRing requires %s envelope (got %q)", SchemeGGM, env.Scheme)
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
			core.Zero32Array(&lvlKey)
			continue
		}
		domKey, okDom, err := resolveKeyRingDomainKey(gr, env.Shard, env.Epoch, wantDomain, manifests)
		if err != nil {
			core.Zero32Array(&lvlKey)
			return nil, false, err
		}
		if !okDom {
			core.Zero32Array(&lvlKey)
			core.Zero32Array(&domKey)
			continue
		}
		branchKey, hasBranch, okBranch, bErr := resolveKeyRingBranchKey(gr, env)
		if bErr != nil {
			core.Zero32Array(&lvlKey)
			core.Zero32Array(&domKey)
			return nil, false, bErr
		}
		if !okBranch {
			core.Zero32Array(&lvlKey)
			core.Zero32Array(&domKey)
			core.Zero32Array(&branchKey)
			continue
		}
		plain, openErr := openWithNodeAndBranchKeys(env, lvlKey, domKey, branchKey, hasBranch)
		core.Zero32Array(&lvlKey)
		core.Zero32Array(&domKey)
		core.Zero32Array(&branchKey)
		if openErr != nil {
			// When a shard contains historical envelopes sealed under a different 2-party
			// counterparty/wallet custody key (e.g. a prior wallet identity before key rotation),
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
