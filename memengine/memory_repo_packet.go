package memengine

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
)

var (
	ErrMemoryPacketPoisonBlocked        = errors.New("memory: foreign MemoryPacket rejected by anti-poisoning scan")
	ErrMemoryPacketLockedVaultForbidden = memrepo.ErrMemoryPacketLockedVaultForbidden
)

// ForwardMemoryPacketOpts configures directed or open transfer/forwarding of a Space as a MemoryPacket.
type ForwardMemoryPacketOpts struct {
	Repo, Branch, SinceCommit, RecipientPubHex, PaymentCommitment string
	OwnerSync, DisallowBorg, StoreInChirp                         bool
	Principal                                                     *policy.Principal
}

func (s *Service) ExportMemoryPacket(ctx context.Context, opts ForwardMemoryPacketOpts) (*CapsuleExportResult, *memrepo.MemoryPacket, []byte, error) {
	if s == nil || s.db == nil {
		return nil, nil, nil, errors.New("memory: service unavailable")
	}
	princ := ShareableCapsulePrincipal()
	if opts.OwnerSync {
		princ = ownerPrincipal()
	} else if opts.Principal != nil {
		princ = *opts.Principal
	}
	pkt, err := s.buildMemoryCapsule(ctx, opts.Repo, opts.Branch, opts.SinceCommit, princ, opts.DisallowBorg)
	if err != nil {
		return nil, nil, nil, err
	}
	pkt.Format, pkt.OwnerSync = memrepo.MemoryPacketFormat, opts.OwnerSync
	if !opts.OwnerSync {
		for _, f := range pkt.Fragments {
			if !f.Forgotten && f.Level >= LockedNoteLevel {
				return nil, nil, nil, fmt.Errorf("%w: seq=%d", ErrMemoryPacketLockedVaultForbidden, f.Seq)
			}
		}
		if err := checkOutboundCapsuleSecrets(opts.Repo, pkt); err != nil {
			return nil, nil, nil, err
		}
	}
	if err := s.populatePacketOriginsAndHops(ctx, pkt, opts); err != nil {
		return nil, nil, nil, err
	}
	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{SelfContained: true, SignExport: true, Principal: &princ, DisallowBorg: opts.DisallowBorg})
	if err := memrepo.WriteMemoryPacket(&buf, pkt, encOpts); err != nil {
		return nil, nil, nil, err
	}
	raw := buf.Bytes()
	res := &CapsuleExportResult{
		Repo: pkt.Repo, Branch: pkt.Branch, BaseCommit: pkt.BaseCommit, HeadCommit: pkt.HeadCommit,
		GenesisShardID: pkt.GenesisShardID, CommitCount: len(pkt.Commits), BlobCount: len(pkt.Blobs),
		AnchorCount: len(pkt.Anchors), SizeBytes: len(raw),
	}
	if opts.StoreInChirp && s.objects != nil {
		chirpURL, rootHash, _, err := bstack.StoreChirpWithHashes(s.objects, raw)
		if err != nil {
			return nil, nil, nil, err
		}
		res.ChirpURL = chirpURL
		res.RootHex = hex.EncodeToString(rootHash[:])
	}
	return res, pkt, raw, nil
}

func (s *Service) ForwardMemoryPacket(ctx context.Context, opts ForwardMemoryPacketOpts) (*CapsuleExportResult, *memrepo.MemoryPacket, []byte, error) {
	return s.ExportMemoryPacket(ctx, opts)
}

func (s *Service) ImportMemoryPacket(ctx context.Context, raw []byte, targetRepo, targetBranch string, mergeIntoMain bool, opts *CapsuleImportOpts) (*CapsuleImportResult, error) {
	if !memrepo.IsArchiveBytes(raw) {
		return nil, errors.New("memory: invalid or legacy format (only nektar-memory-packet is accepted)")
	}
	return s.ImportCapsuleWithOpts(ctx, raw, "", targetRepo, targetBranch, mergeIntoMain, opts)
}

// ImportMemoryPacketFromChirp resolves a chirp:// MemoryPacket closure and imports it via ImportMemoryPacket.
func (s *Service) ImportMemoryPacketFromChirp(ctx context.Context, chirpURL, targetRepo, targetBranch string, mergeIntoMain bool, opts *CapsuleImportOpts) (*CapsuleImportResult, error) {
	raw, err := bstack.ResolveChirp(s.objects, strings.TrimSpace(chirpURL))
	if err != nil {
		return nil, fmt.Errorf("memory: resolve packet chirp: %w", err)
	}
	return s.ImportMemoryPacket(ctx, raw, targetRepo, targetBranch, mergeIntoMain, opts)
}

func (s *Service) InspectMemoryPacket(ctx context.Context, raw []byte) (*memrepo.MemoryPacket, *memrepo.CapsuleVerifyReport, error) {
	return memrepo.VerifyCapsuleStream(ctx, bytes.NewReader(raw), memrepo.CapsuleVerifyOpts{
		Objects: s.objects, Tracker: s.port.Tracker(), MemoryMode: s.port.Network() == "memory", AllowMissingExternal: true,
	})
}

func (s *Service) populatePacketOriginsAndHops(ctx context.Context, pkt *memrepo.MemoryPacket, opts ForwardMemoryPacketOpts) error {
	var signPub string
	var signFn func([]byte) ([]byte, error)
	if s.port != nil {
		signPub = strings.ToLower(strings.TrimSpace(s.commitAuthorPubHex(ctx)))
		signFn = func(d []byte) ([]byte, error) { return s.port.SignDigest(ctx, d) }
	}
	var shardTag string
	parentNodeBySeq := make(map[int64]string)
	if s.db != nil && pkt != nil && strings.TrimSpace(pkt.Repo) != "" {
		repoName := strings.TrimSpace(pkt.Repo)
		if anchors, err := s.db.ListAnchors(repoName); err == nil && len(anchors) > 0 {
			if raw, dErr := hex.DecodeString(strings.TrimSpace(anchors[0].TxID)); dErr == nil && len(raw) == 32 {
				shardTag = core.ComputeAnchorShardTag(raw)
			}
		}
		if allFrags, fErr := s.db.ListFragments(repoName); fErr == nil {
			for _, af := range allFrags {
				if af.Seq <= 0 {
					continue
				}
				if strings.TrimSpace(af.OriginJSON) != "" {
					if rec, pErr := memrepo.ParsePacketOriginRecord(af.OriginJSON); pErr == nil && rec.Origin.NodePub != "" {
						parentNodeBySeq[af.Seq] = strings.ToLower(strings.TrimSpace(rec.Origin.NodePub))
						continue
					}
				}
				if signPub != "" {
					parentNodeBySeq[af.Seq] = signPub
				}
			}
		}
	}
	return memrepo.PopulatePacketOriginsAndHops(pkt, memrepo.PacketOriginBuildOpts{
		SignerPub:         signPub,
		SignDigest:        signFn,
		ParentNodeBySeq:   parentNodeBySeq,
		RecipientPubHex:   opts.RecipientPubHex,
		PaymentCommitment: opts.PaymentCommitment,
		OriginShardTag:    shardTag,
		OwnerSync:         opts.OwnerSync,
	})
}

func originHashOrNil(originJSON string) []byte {
	if s := strings.TrimSpace(originJSON); s != "" {
		return core.SHA256([]byte(s))
	}
	return nil
}

func (s *Service) validateForeignPacketSafety(ctx context.Context, pkt *memrepo.MemoryPacket, ownerSync bool) error {
	if ownerSync || pkt == nil {
		return nil
	}
	for _, f := range pkt.Fragments {
		if !f.Forgotten && len(f.Data) > 0 {
			if reasons := policy.ScanExternalMarkdownForPoison(string(f.Data)); len(reasons) > 0 {
				return fmt.Errorf("%w: seq=%d (%s)", ErrMemoryPacketPoisonBlocked, f.Seq, strings.Join(reasons, ","))
			}
		}
	}
	selfPub := ""
	if s.port != nil {
		selfPub = strings.ToLower(strings.TrimSpace(s.commitAuthorPubHex(ctx)))
	}
	return memrepo.ValidateForeignPacketSafety(pkt, selfPub, LockedNoteLevel)
}

func (s *Service) collectExistingRepoNodeSeqs(targetRepo string) map[string]int64 {
	out := make(map[string]int64)
	if s == nil || s.db == nil {
		return out
	}
	existingFrags, err := s.db.ListFragments(targetRepo)
	if err != nil {
		return out
	}
	for _, ef := range existingFrags {
		if ef.Forgotten || strings.TrimSpace(ef.OriginJSON) == "" {
			continue
		}
		if rec, pErr := memrepo.ParsePacketOriginRecord(ef.OriginJSON); pErr == nil && rec.Origin.NodePub != "" {
			out[strings.ToLower(strings.TrimSpace(rec.Origin.NodePub))] = ef.Seq
		}
	}
	return out
}
