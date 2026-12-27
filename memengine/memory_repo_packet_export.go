package memengine

import (
	"bytes"
	"context"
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

// MaxShareablePacketLevel caps external Public-level MemoryPacket exports at Level 19
// (Public level 0..19), automatically redacting Context (25) and Vault (80)
// blobs into hash-preserving BlobStubs so they stay strictly on your own devices (Self sync / ExportVaultPacket).
const MaxShareablePacketLevel = 19

var vaultPacketProtocol = sdkwallet.Protocol{
	SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
	Protocol:      "nektar backup",
}

const vaultPacketKeyID = "capsule-vault-v1" // wire BRC-42 key ID preserved for existing --vault backups

// ShareablePacketPrincipal returns the default clearance principal for unencrypted Public-zone capsule exports.
func ShareablePacketPrincipal() policy.Principal {
	return policy.Principal{Type: "Agent", ID: "capsule-share", Level: MaxShareablePacketLevel}
}

// SelfWrapPacketDEK wraps a 32-byte outer CapsuleModeAEAD DEK using the node's BRC-42 self-key.
func (s *Service) SelfWrapPacketDEK(ctx context.Context) func(dek []byte) ([]byte, string, error) {
	return func(dek []byte) ([]byte, string, error) {
		if s == nil || s.port == nil || s.port.WalletInterface() == nil {
			return nil, "", errors.New("memory: BRC-100 wallet required for --vault AEAD capsule export")
		}
		encRes, err := s.port.WalletInterface().Encrypt(ctx, sdkwallet.EncryptArgs{
			ProtocolID:   vaultPacketProtocol,
			KeyID:        vaultPacketKeyID,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
			Plaintext:    dek,
		}, chain.Originator)
		if err != nil || encRes == nil || len(encRes.Ciphertext) == 0 {
			return nil, "", fmt.Errorf("memory: BRC-42 wrap vault capsule DEK: %w", err)
		}
		return encRes.Ciphertext, s.port.IdentityPubHex(), nil
	}
}

// SelfUnwrapPacketDEK unwraps an outer CapsuleModeAEAD DEK sealed by SelfWrapPacketDEK.
func (s *Service) SelfUnwrapPacketDEK(ctx context.Context) func(hdr memrepo.PacketEnvelopeHeader) ([]byte, error) {
	return func(hdr memrepo.PacketEnvelopeHeader) ([]byte, error) {
		if s == nil || s.port == nil || s.port.WalletInterface() == nil {
			return nil, errors.New("memory: BRC-100 wallet required to decrypt AEAD vault capsule")
		}
		decRes, err := s.port.WalletInterface().Decrypt(ctx, sdkwallet.DecryptArgs{
			ProtocolID:   vaultPacketProtocol,
			KeyID:        vaultPacketKeyID,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeSelf},
			Ciphertext:   hdr.WrappedDEK,
		}, chain.Originator)
		if err != nil || decRes == nil {
			return nil, fmt.Errorf("memory: BRC-42 unwrap vault capsule DEK: %w", err)
		}
		return decRes.Plaintext, nil
	}
}

// ExportVaultPacket packages repo (including Vault Access Level personal fragments) inside a
// mandatory outer BRC-42/AES-256-GCM CapsuleModeAEAD (0x01) envelope for safe cross-machine recovery.
func (s *Service) ExportVaultPacket(ctx context.Context, repo, branch, sinceCommit string) (*PacketExportResult, *memrepo.MemoryPacket, []byte, error) {
	op := ownerPrincipal()
	capObj, err := s.buildMemoryPacket(ctx, repo, branch, sinceCommit, op, false)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := s.populatePacketOriginsAndHops(ctx, capObj, ForwardMemoryPacketOpts{Repo: repo, OwnerSync: true}); err != nil {
		return nil, nil, nil, err
	}
	var buf bytes.Buffer
	encOpts := s.packetEncodeOpts(ctx, &PacketExportOpts{
		SelfContained:   true,
		SignExport:      true,
		Principal:       &op,
		WrapDEK:         s.SelfWrapPacketDEK(ctx),
		RecipientPubHex: s.port.IdentityPubHex(),
	})
	if err := memrepo.WriteMemoryPacket(&buf, capObj, encOpts); err != nil {
		return nil, nil, nil, err
	}
	encoded := buf.Bytes()
	res := &PacketExportResult{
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

// ImportMemoryPacketStream verifies and imports a streaming canonical MemoryPacket from r into targetRepo.
//
//nolint:revive // exported signature preserved for cross-package callers
func (s *Service) ImportMemoryPacketStream(ctx context.Context, r io.Reader, targetRepo, targetBranch string, mergeIntoMain bool, principal *policy.Principal, unwrapDEK func(memrepo.PacketEnvelopeHeader) ([]byte, error)) (*PacketImportResult, error) {
	if unwrapDEK == nil {
		unwrapDEK = s.SelfUnwrapPacketDEK(ctx)
	}
	capObj, err := memrepo.ReadMemoryPacket(r, memrepo.PacketVerifyOpts{
		Objects:   s.objects,
		UnwrapDEK: unwrapDEK,
	})
	if err != nil {
		return nil, err
	}
	return s.importDecodedPacket(ctx, importPacketReq{
		capObj:        capObj,
		targetRepo:    targetRepo,
		targetBranch:  targetBranch,
		mergeIntoMain: mergeIntoMain,
		principal:     principal,
	})
}

// ImportVerifiedMemoryPacket imports an ALREADY-decoded and ALREADY-verified *memrepo.MemoryPacket into
// targetRepo, eliminating duplicate decompression, parsing, and Chronicle Bitcoin Script VM verification
// on the BuyerVerifyAndCommit market settlement hot path.
//
//nolint:revive // exported signature preserved for cross-package callers
func (s *Service) ImportVerifiedMemoryPacket(
	ctx context.Context,
	capObj *memrepo.MemoryPacket,
	preVer *memrepo.PacketVerifyReport,
	targetRepo, targetBranch string,
	mergeIntoMain bool,
	principal *policy.Principal,
) (*PacketImportResult, error) {
	if capObj == nil {
		return nil, errors.New("memory: nil decoded capsule")
	}
	return s.importDecodedPacket(ctx, importPacketReq{
		capObj:        capObj,
		preVer:        preVer,
		targetRepo:    targetRepo,
		targetBranch:  targetBranch,
		mergeIntoMain: mergeIntoMain,
		principal:     principal,
	})
}

// ImportMemoryPacketWithOpts verifies and imports a canonical MemoryPacket with explicit 3-way merge strategy/resolutions.
//
//nolint:revive // exported API
func (s *Service) ImportMemoryPacketWithOpts(ctx context.Context, raw []byte, chirpURL, targetRepo, targetBranch string, mergeIntoMain bool, opts *PacketImportOpts) (*PacketImportResult, error) {
	if len(raw) == 0 && strings.TrimSpace(chirpURL) != "" {
		var err error
		raw, err = bstack.ResolveChirp(s.objects, strings.TrimSpace(chirpURL))
		if err != nil {
			return nil, fmt.Errorf("memory: resolve capsule chirp: %w", err)
		}
	}
	var (
		principal   *policy.Principal
		unwrapDEK   func(memrepo.PacketEnvelopeHeader) ([]byte, error)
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
		unwrapDEK = s.SelfUnwrapPacketDEK(ctx)
	}
	capObj, err := memrepo.ReadMemoryPacket(bytes.NewReader(raw), memrepo.PacketVerifyOpts{
		Objects:   s.objects,
		UnwrapDEK: unwrapDEK,
	})
	if err != nil {
		return nil, err
	}
	return s.importDecodedPacket(ctx, importPacketReq{
		capObj:        capObj,
		targetRepo:    targetRepo,
		targetBranch:  targetBranch,
		mergeIntoMain: mergeIntoMain,
		principal:     principal,
		mergeStrategy: strategy,
		resolutions:   resolutions,
	})
}

func (s *Service) resolveLocalBaseAnchor(targetRepo string, capObj *memrepo.MemoryPacket, mergeIntoMain bool) *store.BatchAnchor {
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

func (s *Service) checkPacketAnchorConflicts(targetRepo, anchorTargetShard string, capObj *memrepo.MemoryPacket) error {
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

type preparedPacketMerge struct {
	prep      *preparedFileSnapshot
	parents   []memrepo.ParentRef
	genPub    string
	genID     string
	expHead   string
	conflicts []memrepo.MergeConflict
}
