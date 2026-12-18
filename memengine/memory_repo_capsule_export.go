package memengine

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
	"io"
	"strings"
)

// ExportCapsule packages repo (full history or incremental sinceCommit..head delta) into a
// self-verifying .nkt MemoryCapsule, stores it in BRC-167 CHIRP, and returns metadata + raw bytes.
// MaxShareableCapsuleLevel caps external shareable .nkt Capsule & 1-way subscription exports at Level 19
// ("Shareable" tier 0..19), automatically redacting Level 25 ("My AI Apps") and Level 80 ("Only Me")
// blobs into hash-preserving BlobStubs so they stay strictly on your own devices (Self sync / ExportVaultCapsule).
const MaxShareableCapsuleLevel = 19

var vaultCapsuleProtocol = sdkwallet.Protocol{
	SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
	Protocol:      "nektar backup",
}

const vaultCapsuleKeyID = "capsule-vault-v1"

// ShareableCapsulePrincipal returns the default clearance principal for unencrypted shareable .nkt exports.
func ShareableCapsulePrincipal() policy.Principal {
	return policy.Principal{Type: "Agent", ID: "capsule-share", Level: MaxShareableCapsuleLevel}
}

// SelfWrapCapsuleDEK wraps a 32-byte outer CapsuleModeAEAD DEK using the node's BRC-42 self-key.
func (s *Service) SelfWrapCapsuleDEK(ctx context.Context) func(dek []byte) ([]byte, string, error) {
	return func(dek []byte) ([]byte, string, error) {
		if s == nil || s.port == nil || s.port.WalletInterface() == nil {
			return nil, "", errors.New("memory: BRC-100 wallet required for --vault AEAD capsule export")
		}
		encRes, err := s.port.WalletInterface().Encrypt(ctx, sdkwallet.EncryptArgs{
			ProtocolID:   vaultCapsuleProtocol,
			KeyID:        vaultCapsuleKeyID,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
			Plaintext:    dek,
		}, chain.Originator)
		if err != nil || encRes == nil || len(encRes.Ciphertext) == 0 {
			return nil, "", fmt.Errorf("memory: BRC-42 wrap vault capsule DEK: %w", err)
		}
		return encRes.Ciphertext, s.port.IdentityPubHex(), nil
	}
}

// SelfUnwrapCapsuleDEK unwraps an outer CapsuleModeAEAD DEK sealed by SelfWrapCapsuleDEK.
func (s *Service) SelfUnwrapCapsuleDEK(ctx context.Context) func(hdr memrepo.CapsuleEnvelopeHeader) ([]byte, error) {
	return func(hdr memrepo.CapsuleEnvelopeHeader) ([]byte, error) {
		if s == nil || s.port == nil || s.port.WalletInterface() == nil {
			return nil, errors.New("memory: BRC-100 wallet required to decrypt AEAD vault capsule")
		}
		decRes, err := s.port.WalletInterface().Decrypt(ctx, sdkwallet.DecryptArgs{
			ProtocolID:   vaultCapsuleProtocol,
			KeyID:        vaultCapsuleKeyID,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
			Ciphertext:   hdr.WrappedDEK,
		}, chain.Originator)
		if err != nil || decRes == nil {
			return nil, fmt.Errorf("memory: BRC-42 unwrap vault capsule DEK: %w", err)
		}
		return decRes.Plaintext, nil
	}
}

// ExportVaultCapsule packages repo (including Level 80 "Only Me" personal vault fragments) inside a
// mandatory outer BRC-42/AES-256-GCM CapsuleModeAEAD (0x01) envelope for safe cross-machine recovery.
func (s *Service) ExportVaultCapsule(ctx context.Context, repo, branch, sinceCommit string) (*CapsuleExportResult, *memrepo.MemoryCapsule, []byte, error) {
	op := ownerPrincipal()
	capObj, err := s.buildMemoryCapsule(ctx, repo, branch, sinceCommit, op, false)
	if err != nil {
		return nil, nil, nil, err
	}
	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{
		SelfContained:   true,
		SignExport:      true,
		Principal:       &op,
		WrapDEK:         s.SelfWrapCapsuleDEK(ctx),
		RecipientPubHex: s.port.IdentityPubHex(),
	})
	if err := memrepo.WriteCapsuleStream(&buf, capObj, encOpts); err != nil {
		return nil, nil, nil, err
	}
	encoded := buf.Bytes()
	res := &CapsuleExportResult{
		Repo:           capObj.Repo,
		Branch:         capObj.Branch,
		BaseCommit:     capObj.BaseCommit,
		HeadCommit:     capObj.HeadCommit,
		GenesisShardID: capObj.GenesisShardID,
		CommitCount:    len(capObj.Commits),
		BlobCount:      len(capObj.Blobs),
		AnchorCount:    len(capObj.Anchors),
		SizeBytes:      len(encoded),
	}
	return res, capObj, encoded, nil
}

func (s *Service) ExportCapsule(ctx context.Context, repo, branch, sinceCommit string) (*CapsuleExportResult, *memrepo.MemoryCapsule, []byte, error) {
	return s.ExportCapsuleAuthorized(ctx, repo, branch, sinceCommit, ShareableCapsulePrincipal(), false)
}

// ExportShareableSubscriptionCapsule exports a peer-readable capsule for 1-way (`Author -> Subscribers`)
// LightBSV `borg`-encrypted subscriptions:
//   - Strictly enforces ShareableCapsulePrincipal() (`Level <= 19` = "Shareable" tier): ZERO `My AI Apps` (`L25`)
//     or `Only Me` (`L80`) fragments/blobs ever leave to external subscribers (all `L >= 20` blobs become BlobStubs).
//   - Excludes foreign tainted peer-imported fragments (`f.Tainted && !f.Distilled`) so each org's 1-way stream
//     only publishes that org's own authored Shareable facts (zero re-broadcast loops in N-org meshes).
//   - Unseals owner-local CLKA (`LatticeEpoch > 0`) `Level <= 19` fragments into plaintext `Data`
//     (preserving exact HDP/Leaf/Provenance/Ciphertext hashes!) for authorized subscribers under outer BRC-369 encryption.
func (s *Service) ExportShareableSubscriptionCapsule(ctx context.Context, repo, branch, sinceCommit string) (*CapsuleExportResult, *memrepo.MemoryCapsule, []byte, error) {
	p := ShareableCapsulePrincipal()
	capObj, err := s.buildMemoryCapsule(ctx, repo, branch, sinceCommit, p, false)
	if err != nil {
		return nil, nil, nil, err
	}
	openOpts := openPlaintextOpts{principal: p}
	filtered := capObj.Fragments[:0]
	for i := range capObj.Fragments {
		f := capObj.Fragments[i]
		if !f.Forgotten && f.Tainted && !f.Distilled {
			continue
		}
		if !f.Forgotten && f.Level <= MaxShareableCapsuleLevel && f.LatticeEpoch > 0 && len(f.Data) == 0 {
			if plain, ok := s.openFragmentPlaintext(ctx, f, openOpts); ok && len(plain) > 0 {
				f.Data = plain
				// Preserve f.Ciphertext intact so ComputeLeaf(..., Ciphertext, ...) & BSV Merkle proofs verify 100%,
				// while clearing LatticeEpoch so authorized peers verify HDP(f.Data, Provenance) directly!
				f.KeyedMeta = nil
				f.LatticeEpoch = 0
			}
		}
		filtered = append(filtered, f)
	}
	capObj.Fragments = filtered
	s.redactTaintedPeerBlobsInShareableCapsule(repo, capObj)
	if err := checkOutboundCapsuleSecrets(repo, capObj); err != nil {
		return nil, nil, nil, err
	}
	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{
		SelfContained: true,
		SignExport:    true,
		Principal:     &p,
	})
	if err := memrepo.WriteCapsuleStream(&buf, capObj, encOpts); err != nil {
		return nil, nil, nil, err
	}
	encoded := buf.Bytes()
	res := &CapsuleExportResult{
		Repo:           capObj.Repo,
		Branch:         capObj.Branch,
		BaseCommit:     capObj.BaseCommit,
		HeadCommit:     capObj.HeadCommit,
		GenesisShardID: capObj.GenesisShardID,
		CommitCount:    len(capObj.Commits),
		BlobCount:      len(capObj.Blobs),
		AnchorCount:    len(capObj.Anchors),
		SizeBytes:      len(encoded),
	}
	return res, capObj, encoded, nil
}

// redactTaintedPeerBlobsInShareableCapsule converts tree blobs belonging strictly to foreign
// undistilled peer-imported paths (`f.Tainted && !f.Distilled`) into hash-preserving `Redacted: true`
// `BlobStub`s so an intermediate subscriber (`Org B`) NEVER re-shares another org's (`Org A`'s) Epoch-gated
// content to third parties (`Org C`) and never triggers spurious cross-org merge conflicts.
func (s *Service) redactTaintedPeerBlobsInShareableCapsule(repo string, capObj *memrepo.MemoryCapsule) {
	if s == nil || s.db == nil || capObj == nil || len(capObj.Blobs) == 0 {
		return
	}
	allFrags, err := s.db.ListFragments(repo)
	if err != nil || len(allFrags) == 0 {
		return
	}
	ownShareablePaths := make(map[string]bool)
	taintedPaths := make(map[string]bool)
	for i := range allFrags {
		f := &allFrags[i]
		if f.Forgotten {
			continue
		}
		rawP := strings.TrimSpace(f.Path)
		if rawP == "" {
			rawP = fmt.Sprintf("fragments/%06d.md", f.Seq)
		}
		p, nErr := memrepo.NormalizePath(rawP)
		if nErr != nil || p == "" {
			continue
		}
		if f.Tainted && !f.Distilled {
			taintedPaths[p] = true
		} else if f.Level <= MaxShareableCapsuleLevel {
			ownShareablePaths[p] = true
		}
	}
	ownBlobHashes := make(map[string]bool)
	redactBlobHashes := make(map[string]bool)
	for _, cm := range capObj.Commits {
		entries, fErr := memrepo.FlattenTreeFromMap(cm.TreeHash, capObj.Trees)
		if fErr != nil {
			continue
		}
		for _, e := range entries {
			if e.BlobHash == "" {
				continue
			}
			p, nErr := memrepo.NormalizePath(e.Path)
			if nErr != nil || p == "" {
				continue
			}
			if ownShareablePaths[p] {
				ownBlobHashes[e.BlobHash] = true
			} else if taintedPaths[p] {
				redactBlobHashes[e.BlobHash] = true
			}
		}
	}
	for bh := range redactBlobHashes {
		if ownBlobHashes[bh] {
			continue
		}
		if b, ok := capObj.Blobs[bh]; ok && !b.Redacted {
			capObj.Blobs[bh] = b.ToRedactedStub()
		}
	}
}

// ExportCapsuleAuthorized packages repo into a .nkt MemoryCapsule while enforcing Cedar read
// authorization and redacting forgotten/unauthorized blobs into hash-preserving BlobStubs.
func (s *Service) ExportCapsuleAuthorized(ctx context.Context, repo, branch, sinceCommit string, principal policy.Principal, disallowBorg bool) (*CapsuleExportResult, *memrepo.MemoryCapsule, []byte, error) {
	capObj, err := s.buildMemoryCapsule(ctx, repo, branch, sinceCommit, principal, disallowBorg)
	if err != nil {
		return nil, nil, nil, err
	}
	// Outbound (below-owner clearance) exports fail closed on readable hard secrets. Owner-level exports
	// (self-sync to your own devices) are exempt — they never leave your custody boundary.
	if principal.Level < ownerPrincipal().Level {
		if err := checkOutboundCapsuleSecrets(repo, capObj); err != nil {
			return nil, nil, nil, err
		}
	}
	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{
		SelfContained: true,
		SignExport:    true,
		Principal:     &principal,
		DisallowBorg:  disallowBorg,
	})
	if err := memrepo.WriteCapsuleStream(&buf, capObj, encOpts); err != nil {
		return nil, nil, nil, err
	}
	encoded := buf.Bytes()
	chirpURL, rootHash, _, err := bstack.StoreChirpWithHashes(s.objects, encoded)
	if err != nil {
		return nil, nil, nil, err
	}

	res := &CapsuleExportResult{
		Repo:           capObj.Repo,
		Branch:         capObj.Branch,
		BaseCommit:     capObj.BaseCommit,
		HeadCommit:     capObj.HeadCommit,
		GenesisShardID: capObj.GenesisShardID,
		ChirpURL:       chirpURL,
		RootHex:        hex.EncodeToString(rootHash[:]),
		CommitCount:    len(capObj.Commits),
		BlobCount:      len(capObj.Blobs),
		AnchorCount:    len(capObj.Anchors),
		SizeBytes:      len(encoded),
	}
	return res, capObj, encoded, nil
}

// ImportCapsule verifies and imports a .nkt MemoryCapsule (raw bytes or chirp:// URL) into targetRepo.
// When mergeIntoMain is true, it imports into a provenance branch ("fork/<genesis8>") and creates a
// 2-parent Merge Commit on targetBranch atomically inside ONE SQLite transaction!
func (s *Service) ImportCapsule(ctx context.Context, raw []byte, chirpURL, targetRepo, targetBranch string, mergeIntoMain bool) (*CapsuleImportResult, error) {
	return s.ImportCapsuleAuthorized(ctx, raw, chirpURL, targetRepo, targetBranch, mergeIntoMain, nil)
}

// ImportCapsuleStream verifies and imports a streaming .nkt Memory Capsule from r into targetRepo.
//
//nolint:revive // exported signature preserved for cross-package callers
func (s *Service) ImportCapsuleStream(ctx context.Context, r io.Reader, targetRepo, targetBranch string, mergeIntoMain bool, principal *policy.Principal, unwrapDEK func(memrepo.CapsuleEnvelopeHeader) ([]byte, error)) (*CapsuleImportResult, error) {
	if unwrapDEK == nil {
		unwrapDEK = s.SelfUnwrapCapsuleDEK(ctx)
	}
	capObj, err := memrepo.ReadCapsuleStream(r, memrepo.CapsuleVerifyOpts{
		Objects:   s.objects,
		UnwrapDEK: unwrapDEK,
	})
	if err != nil {
		return nil, err
	}
	return s.importDecodedCapsule(ctx, importCapsuleReq{
		capObj:        capObj,
		targetRepo:    targetRepo,
		targetBranch:  targetBranch,
		mergeIntoMain: mergeIntoMain,
		principal:     principal,
	})
}

// ImportVerifiedCapsule imports an ALREADY-decoded and ALREADY-verified *memrepo.MemoryCapsule into
// targetRepo, eliminating duplicate decompression, parsing, and Chronicle Bitcoin Script VM verification
// on the BuyerVerifyAndCommit market settlement hot path.
//
//nolint:revive // exported signature preserved for cross-package callers
func (s *Service) ImportVerifiedCapsule(
	ctx context.Context,
	capObj *memrepo.MemoryCapsule,
	preVer *memrepo.CapsuleVerifyReport,
	targetRepo, targetBranch string,
	mergeIntoMain bool,
	principal *policy.Principal,
) (*CapsuleImportResult, error) {
	if capObj == nil {
		return nil, errors.New("memory: nil decoded capsule")
	}
	return s.importDecodedCapsule(ctx, importCapsuleReq{
		capObj:        capObj,
		preVer:        preVer,
		targetRepo:    targetRepo,
		targetBranch:  targetBranch,
		mergeIntoMain: mergeIntoMain,
		principal:     principal,
	})
}

// ImportCapsuleAuthorized enforces Cedar write policy, verifies the capsule, and persists all
// blobs, trees, commits, transitions, branch ref, anchors, fragments, and optional 2-parent merge
// commit atomically in ONE single SQLite transaction while holding the shard lock.
//
//nolint:revive // exported signature preserved for cross-package callers
func (s *Service) ImportCapsuleAuthorized(ctx context.Context, raw []byte, chirpURL, targetRepo, targetBranch string, mergeIntoMain bool, principal *policy.Principal) (*CapsuleImportResult, error) {
	return s.ImportCapsuleWithOpts(ctx, raw, chirpURL, targetRepo, targetBranch, mergeIntoMain, &CapsuleImportOpts{Principal: principal})
}

// ImportCapsuleWithOpts verifies and imports an Open Memory Archive (.zip) with explicit 3-way merge strategy/resolutions.
//
//nolint:revive // exported API
func (s *Service) ImportCapsuleWithOpts(ctx context.Context, raw []byte, chirpURL, targetRepo, targetBranch string, mergeIntoMain bool, opts *CapsuleImportOpts) (*CapsuleImportResult, error) {
	if len(raw) == 0 && strings.TrimSpace(chirpURL) != "" {
		var err error
		raw, err = bstack.ResolveChirp(s.objects, strings.TrimSpace(chirpURL))
		if err != nil {
			return nil, fmt.Errorf("memory: resolve capsule chirp: %w", err)
		}
	}
	var (
		principal   *policy.Principal
		unwrapDEK   func(memrepo.CapsuleEnvelopeHeader) ([]byte, error)
		strategy    string
		resolutions map[string]string
	)
	if opts != nil {
		principal = opts.Principal
		unwrapDEK = opts.UnwrapDEK
		strategy = opts.MergeStrategy
		resolutions = opts.Resolutions
	}
	if unwrapDEK == nil {
		unwrapDEK = s.SelfUnwrapCapsuleDEK(ctx)
	}
	capObj, err := memrepo.ReadCapsuleStream(bytes.NewReader(raw), memrepo.CapsuleVerifyOpts{
		Objects:   s.objects,
		UnwrapDEK: unwrapDEK,
	})
	if err != nil {
		return nil, err
	}
	return s.importDecodedCapsule(ctx, importCapsuleReq{
		capObj:        capObj,
		targetRepo:    targetRepo,
		targetBranch:  targetBranch,
		mergeIntoMain: mergeIntoMain,
		principal:     principal,
		mergeStrategy: strategy,
		resolutions:   resolutions,
	})
}

func (s *Service) resolveLocalBaseAnchor(targetRepo string, capObj *memrepo.MemoryCapsule, mergeIntoMain bool) *store.BatchAnchor {
	if capObj == nil || capObj.BaseAnchorN < 0 {
		return nil
	}
	candidates := []string{targetRepo}
	isForeign := mergeIntoMain || !strings.EqualFold(capObj.OwnerPub, s.port.IdentityPubHex()) || !strings.EqualFold(targetRepo, capObj.Repo)
	if isForeign {
		tag := capObj.GenesisShardID
		if tag == "" {
			tag = capObj.Repo
		}
		if tag == "" {
			tag = "external"
		}
		candidates = append([]string{"import:" + tag}, candidates...)
	}
	for _, sh := range candidates {
		if a, err := s.db.GetAnchor(sh, capObj.BaseAnchorN); err == nil {
			return &a
		}
	}
	return nil
}

func (s *Service) checkCapsuleAnchorConflicts(targetRepo, anchorTargetShard string, capObj *memrepo.MemoryCapsule) error {
	if len(capObj.Anchors) == 0 {
		return nil
	}
	checkShards := []string{anchorTargetShard}
	sameOwner := s.port != nil && capObj.OwnerPub != "" && strings.EqualFold(capObj.OwnerPub, s.port.IdentityPubHex())
	if sameOwner && anchorTargetShard != targetRepo && strings.EqualFold(targetRepo, capObj.Repo) {
		checkShards = append([]string{targetRepo}, checkShards...)
	}
	for _, chkShard := range checkShards {
		existingAnchors, aErr := s.db.ListAnchors(chkShard)
		if aErr != nil {
			return fmt.Errorf("memory: list local anchors for conflict check: %w", aErr)
		}
		existingByN := make(map[int64]store.BatchAnchor, len(existingAnchors))
		for _, ea := range existingAnchors {
			existingByN[ea.N] = ea
		}
		for _, a := range capObj.Anchors {
			ea, exists := existingByN[a.N]
			if !exists {
				continue
			}
			if ea.TxID != a.TxID || ea.RootHex != a.RootHex || ea.ChainedHex != a.ChainedHex || ea.Size != a.Size {
				return fmt.Errorf("memory: capsule anchor conflict on %s batch n=%d (local tx %s vs imported tx %s)", chkShard, a.N, ea.TxID, a.TxID)
			}
		}
	}
	return nil
}

type preparedCapsuleMerge struct {
	prep      *preparedFileSnapshot
	parents   []memrepo.ParentRef
	genPub    string
	genID     string
	expHead   string
	conflicts []memrepo.MergeConflict
}
