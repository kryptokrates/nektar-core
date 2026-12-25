package lattice

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// verifyKeyRingGrantsParity strictly verifies every ClearanceGrant's Scope and GGM seed maps
// match the canonical signed KeyRingScope.Grants slice 1:1, preventing revoked/expired grant
// transplant and selective tier/domain/epoch seed omission under an unmodified ClearanceRoot.
func verifyKeyRingGrantsParity(kr *KeyRing) error {
	if len(kr.Grants) != len(kr.Scope.Grants) {
		return errors.New("lattice: KeyRing grants length mismatches scope")
	}
	normScope := normalizeKeyRingScope(kr.Scope)
	matched := make([]bool, len(normScope.Grants))
	for i := range kr.Grants {
		gr := &kr.Grants[i]
		normGrant := normalizeKeyRingScope(KeyRingScope{Grants: []ClearanceGrantScope{gr.Scope}}).Grants[0]
		matchIdx := -1
		for j, sg := range normScope.Grants {
			if matched[j] {
				continue
			}
			if sg.Shard == normGrant.Shard &&
				sg.MinEpoch == normGrant.MinEpoch &&
				sg.MaxEpoch == normGrant.MaxEpoch &&
				sg.ManifestHash == normGrant.ManifestHash &&
				sg.CounterpartyPub == normGrant.CounterpartyPub &&
				slices.Equal(sg.AllowedTiers, normGrant.AllowedTiers) &&
				slices.Equal(sg.AllowedDomains, normGrant.AllowedDomains) &&
				slices.Equal(sg.AllowedBranches, normGrant.AllowedBranches) {
				matchIdx = j
				break
			}
		}
		if matchIdx < 0 {
			return fmt.Errorf("lattice: KeyRing grant[%d] scope does not match signed KeyRingScope", i)
		}
		if !strings.EqualFold(strings.TrimSpace(gr.CounterpartyPub), normGrant.CounterpartyPub) {
			return fmt.Errorf("lattice: KeyRing grant[%d] counterpartyPub does not match signed scope", i)
		}
		matched[matchIdx] = true

		// Verify exact tier seed map keys and non-empty covers for every declared AllowedTier.
		if len(gr.TierEpochSeeds) != len(normGrant.AllowedTiers) {
			return fmt.Errorf("lattice: KeyRing grant[%d] tier seed set mismatches allowedTiers", i)
		}
		for _, t := range normGrant.AllowedTiers {
			cov, ok := gr.TierEpochSeeds[t]
			if !ok || len(cov) == 0 {
				return fmt.Errorf("lattice: KeyRing grant[%d] missing GGM epoch cover for tier %d", i, t)
			}
			if err := verifyGGMCoverMatchesInterval(cov, normGrant.MinEpoch, normGrant.MaxEpoch); err != nil {
				return fmt.Errorf("lattice: KeyRing grant[%d] tier %d cover invalid: %w", i, t, err)
			}
		}

		// Verify exact domain seed map keys and non-empty covers for every declared AllowedDomain.
		if len(gr.DomainEpochSeeds) != len(normGrant.AllowedDomains) {
			return fmt.Errorf("lattice: KeyRing grant[%d] domain seed set mismatches allowedDomains", i)
		}
		for _, d := range normGrant.AllowedDomains {
			cov, ok := gr.DomainEpochSeeds[d]
			if !ok || len(cov) == 0 {
				return fmt.Errorf("lattice: KeyRing grant[%d] missing GGM epoch cover for domain %q", i, d)
			}
			if err := verifyGGMCoverMatchesInterval(cov, normGrant.MinEpoch, normGrant.MaxEpoch); err != nil {
				return fmt.Errorf("lattice: KeyRing grant[%d] domain %q cover invalid: %w", i, d, err)
			}
		}
		if err := verifyGrantBranchParity(i, gr, normGrant.AllowedBranches); err != nil {
			return err
		}
	}
	return nil
}

func verifyGrantBranchParity(grantIdx int, gr *ClearanceGrant, allowedBranches []string) error {
	if len(gr.BranchGrants) != len(allowedBranches) {
		return fmt.Errorf("lattice: KeyRing grant[%d] branchGrants length mismatches allowedBranches", grantIdx)
	}
	if len(allowedBranches) == 0 {
		return nil
	}
	gotPaths := make([]string, 0, len(gr.BranchGrants))
	for _, bg := range gr.BranchGrants {
		bp := bg.BranchPath
		if bp != "/" {
			norm, _, err := core.NormalizeBranchTopicPath(bp)
			if err != nil || norm == "" {
				return fmt.Errorf("lattice: KeyRing grant[%d] invalid branchPath %q", grantIdx, bp)
			}
			bp = norm
		}
		if _, _, err := core.ParseStrictCompressedPubKey(strings.ToLower(strings.TrimSpace(bg.RootNodePubHex))); err != nil {
			return fmt.Errorf("lattice: KeyRing grant[%d] invalid branch rootNodePubHex: %w", grantIdx, err)
		}
		if _, err := decodeGrantHex32(bg.ChainCodeHex, "chainCodeHex"); err != nil {
			return err
		}
		if _, err := decodeGrantHex32(bg.ReadSeedHex, "readSeedHex"); err != nil {
			return err
		}
		gotPaths = append(gotPaths, bp)
	}
	sort.Strings(gotPaths)
	if !slices.Equal(gotPaths, allowedBranches) {
		return fmt.Errorf("lattice: KeyRing grant[%d] branchGrants paths mismatch signed allowedBranches", grantIdx)
	}
	return nil
}

// verifyGGMCoverMatchesInterval verifies that cover nodes lie strictly within [minEpoch, maxEpoch]
// and cover every epoch in [minEpoch, maxEpoch] (exact dyadic partition, zero gaps, zero widening).
func verifyGGMCoverMatchesInterval(cover []GGMSubtreeSeed, minEpoch, maxEpoch uint64) error {
	if minEpoch > maxEpoch {
		return fmt.Errorf("invalid epoch interval [%d, %d]", minEpoch, maxEpoch)
	}
	type interval struct {
		lo, hi uint64
	}
	ivs := make([]interval, 0, len(cover))
	for _, s := range cover {
		if s.Depth > GGMTreeDepth {
			return fmt.Errorf("invalid GGM depth %d", s.Depth)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(s.SeedHex))
		if err != nil || len(raw) != 32 {
			return errors.New("invalid GGM subtree seed hex")
		}
		var lo, hi uint64
		switch s.Depth {
		case 0:
			lo = 0
			hi = ^uint64(0)
		case GGMTreeDepth:
			lo = s.Prefix
			hi = s.Prefix
		default:
			shift := GGMTreeDepth - s.Depth
			lo = s.Prefix << shift
			hi = lo | ((uint64(1) << shift) - 1)
		}
		if lo < minEpoch || hi > maxEpoch {
			return fmt.Errorf("GGM node [%d, %d] escapes signed interval [%d, %d]", lo, hi, minEpoch, maxEpoch)
		}
		ivs = append(ivs, interval{lo: lo, hi: hi})
	}
	sort.Slice(ivs, func(i, j int) bool { return ivs[i].lo < ivs[j].lo })
	cursor := minEpoch
	for idx, iv := range ivs {
		if iv.lo != cursor {
			return fmt.Errorf("GGM cover gap/overlap at epoch %d (node [%d, %d])", cursor, iv.lo, iv.hi)
		}
		if iv.hi == maxEpoch {
			if idx != len(ivs)-1 {
				return errors.New("GGM cover has trailing nodes past maxEpoch")
			}
			return nil
		}
		cursor = iv.hi + 1
	}
	return fmt.Errorf("GGM cover incomplete (stopped before maxEpoch %d)", maxEpoch)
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
// sealed under CLKA v4 GGM binary-HKDF domain epoch keys.
func (m *Manager) BuildManifestGGM(ctx context.Context, shard string, epoch uint64) (*Manifest, error) {
	cp, err := m.resolveActiveCounterparty(ctx, shard)
	if err != nil {
		return nil, err
	}
	return m.BuildManifestGGMWithCP(ctx, shard, epoch, cp)
}

// BuildManifestGGMWithCP constructs a GGM Manifest under an explicit 2-party ECDH counterparty pubkey.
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
	// Verify manifest hash integrity and binding to the grant's signed ManifestHash.
	computedHash, hErr := ComputeManifestHash(*man)
	if hErr != nil {
		return [32]byte{}, false, hErr
	}
	if strings.TrimSpace(man.ManifestHash) != "" && !strings.EqualFold(computedHash, strings.TrimSpace(man.ManifestHash)) {
		return [32]byte{}, false, ErrManifestTampered
	}
	if grMH := strings.TrimSpace(gr.Scope.ManifestHash); grMH != "" && !strings.EqualFold(computedHash, grMH) {
		return [32]byte{}, false, ErrManifestTampered
	}
	derivedDoms := make(map[string]string, len(gr.DomainEpochSeeds))
	for d, cov := range gr.DomainEpochSeeds {
		if k, ok, err := DeriveFromGGMCover(cov, shard, epoch); err == nil && ok {
			derivedDoms[d] = hex.EncodeToString(k[:])
			core.Zero32Array(&k)
		}
	}
	if len(derivedDoms) == 0 {
		return [32]byte{}, false, nil
	}
	dk, err := resolveDomainKeyFromMap(shard, epoch, wantDomain, derivedDoms, man)
	if err != nil {
		if errors.Is(err, ErrDomainAccess) {
			return [32]byte{}, false, nil
		}
		return [32]byte{}, false, err
	}
	return dk, true, nil
}
