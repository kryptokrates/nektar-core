package memengine

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
)

// ExportPublicMemoryPacket exports only active, Public (unencrypted), Level-0, non-Borg, Cedar-"disclose"
// fragments as a canonical MemoryPacket stored in CHIRP, stamping per-fragment origins/hops and
// registering its DAG object hashes for unauthenticated reads.
func (s *Service) ExportPublicMemoryPacket(ctx context.Context, shard string) (*CapsuleExportResult, *memrepo.MemoryPacket, []byte, error) {
	return s.exportFilteredMemoryPacket(ctx, shard, capsuleExportFilter{
		principal:         policy.Principal{Type: "Agent", ID: "public", Level: 0},
		action:            "disclose",
		disallowBorg:      true,
		disallowPrivate:   true,
		excludeSuperseded: true,
		allowPublicChirp:  true,
	})
}

type capsuleExportFilter struct {
	principal         policy.Principal
	action            string
	disallowBorg      bool
	disallowPrivate   bool
	excludeSuperseded bool
	allowPublicChirp  bool
}

func (s *Service) filterAuthorizedPackFragments(shard string, allFrags []store.FragmentRecord, f capsuleExportFilter) []store.FragmentRecord {
	superseded := s.CollectSupersededSeqs(shard)
	s.mu.RLock()
	_ = s.policyText
	s.mu.RUnlock()

	frags := make([]store.FragmentRecord, 0, len(allFrags))
	for _, r := range allFrags {
		if r.Forgotten || (f.excludeSuperseded && superseded[r.Seq] != 0) {
			continue
		}
		if f.disallowBorg && r.BorgGroup != "" {
			continue
		}
		if f.disallowPrivate && r.LatticeEpoch > 0 && !r.Public {
			continue
		}
		dec, aErr := s.AuthorizeAction(f.principal, f.action, policy.Resource{
			Type:  "Fragment",
			ID:    fmt.Sprintf("%s#%d", r.Shard, r.Seq),
			Level: int64(r.Level),
			Shard: r.Shard,
			Class: r.Class,
		})
		if aErr != nil || !dec.Allow {
			continue
		}
		frags = append(frags, r)
	}
	return frags
}

func (s *Service) buildFilteredPackSnapshot(
	ctx context.Context,
	shard string,
	frags []store.FragmentRecord,
) ([]memrepo.CommitObject, map[string]memrepo.TreeObject, map[string]memrepo.BlobObject, [][32]byte) {
	trees := make(map[string]memrepo.TreeObject)
	blobs := make(map[string]memrepo.BlobObject)
	var chirpHashes [][32]byte
	entries := make([]memrepo.TreeEntry, 0, len(frags))
	for _, r := range frags {
		relPath := r.Path
		if relPath == "" {
			relPath = fmt.Sprintf("fragments/%06d", r.Seq)
		}
		b, bErr := s.buildFragmentBlob(fragmentBlobSpec{
			shard:         r.Shard,
			relPath:       relPath,
			mediaType:     r.MediaType,
			data:          r.Data,
			chirpURL:      r.ChirpURL,
			contentSHAHex: r.ContentSHA256,
			borgGroup:     r.BorgGroup,
			borgEpoch:     r.BorgEpoch,
			latticeEpoch:  r.LatticeEpoch,
			keyedMeta:     r.KeyedMeta,
			level:         r.Level,
			class:         r.Class,
		})
		if bErr != nil || b == nil {
			continue
		}
		if b.ChirpURL != "" && !b.Encrypted {
			if hs, cErr := bstack.CollectChirpHashes(s.objects, b.ChirpURL); cErr == nil {
				chirpHashes = append(chirpHashes, hs...)
			}
		}
		blobs[b.BlobHash] = *b
		entries = append(entries, memrepo.TreeEntry{
			Mode:          "100644",
			Path:          b.Path,
			BlobHash:      b.BlobHash,
			MediaType:     b.MediaType,
			Size:          b.Size,
			ContentSHA256: b.ContentSHA256,
			ChirpURL:      b.ChirpURL,
			Encrypted:     b.Encrypted,
			Level:         b.Level,
			Class:         b.Class,
		})
	}
	tr, tErr := memrepo.BuildTree(entries)
	if tErr != nil || tr == nil {
		return nil, trees, blobs, chirpHashes
	}
	trees[tr.TreeHash] = *tr
	c, cErr := memrepo.FinalizeCommit(memrepo.CommitObject{
		Version:        1,
		Repo:           shard,
		Branch:         memrepo.DefaultBranch,
		TreeHash:       tr.TreeHash,
		AuthorPub:      s.commitAuthorPubHex(ctx),
		ModelID:        s.modelID.Provider + "/" + s.modelID.Release,
		PolicyCommit:   s.PolicyCommit().Hash,
		OntologyCommit: s.OntologyHead(),
		Message:        fmt.Sprintf("Authorized capsule export (%d entries)", len(entries)),
		Timestamp:      time.Now().Unix(),
		AnchorN:        -1,
	}, func(digest []byte) ([]byte, error) {
		return s.port.SignDigest(ctx, digest)
	})
	if cErr != nil {
		return nil, trees, blobs, chirpHashes
	}
	return []memrepo.CommitObject{c}, trees, blobs, chirpHashes
}

func (s *Service) exportFilteredMemoryPacket(ctx context.Context, shard string, f capsuleExportFilter) (*CapsuleExportResult, *memrepo.MemoryPacket, []byte, error) {
	if err := ValidateShardName(shard, false); err != nil {
		return nil, nil, nil, err
	}
	if f.principal.ID == "" {
		f.principal = policy.Principal{Type: "Agent", ID: "public", Level: 0}
	}
	if f.action == "" {
		f.action = "disclose"
	}

	allFrags, err := s.db.ListFragments(shard)
	if err != nil {
		return nil, nil, nil, err
	}
	frags := s.filterAuthorizedPackFragments(shard, allFrags, f)

	// Build a policy-filtered canonical MemoryPacket preserving authorized commits, trees, blobs, and UTXO anchors.
	filtered := len(frags) != len(allFrags)
	var headCommitHash string
	if br, bErr := s.db.GetMemBranch(shard, memrepo.DefaultBranch); bErr == nil {
		headCommitHash = br.HeadCommit
	}
	var commits []memrepo.CommitObject
	var trees map[string]memrepo.TreeObject
	var blobs map[string]memrepo.BlobObject
	var chirpHashes [][32]byte

	if !filtered {
		commits = s.collectReachableCommitsTopo(headCommitHash, "")
		trees, blobs, chirpHashes = s.collectCapsuleDAGObjects(shard, commits, f.principal, f.disallowBorg, true)
	} else {
		// Policy-filtered export: assemble a clean authorized snapshot tree so restricted fragments never leak via parent trees.
		commits, trees, blobs, chirpHashes = s.buildFilteredPackSnapshot(ctx, shard, frags)
	}

	anchors, err := s.db.ListAnchors(shard)
	if err != nil {
		return nil, nil, nil, err
	}
	genPub, genID, _ := s.resolveRepoGenesis(ctx, shard, anchors)
	if len(commits) > 0 {
		headCommitHash = commits[len(commits)-1].CommitHash
	}
	pkt := &memrepo.MemoryPacket{
		Format:         memrepo.MemoryPacketFormat,
		Repo:           shard,
		Branch:         memrepo.DefaultBranch,
		GenesisPub:     genPub,
		GenesisShardID: genID,
		OwnerPub:       s.port.IdentityPubHex(),
		HeadCommit:     headCommitHash,
		BaseAnchorN:    -1,
		ExportedAt:     time.Now().Unix(),
		Commits:        commits,
		Trees:          trees,
		Blobs:          blobs,
		Anchors:        anchors,
		Fragments:      frags,
		BatchProofs:    s.buildCapsuleBatchProofs(shard, anchors, frags, commits),
	}
	if err := s.populatePacketOriginsAndHops(ctx, pkt, ForwardMemoryPacketOpts{Repo: shard}); err != nil {
		return nil, nil, nil, err
	}
	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{
		SelfContained: true,
		SignExport:    true,
		Principal:     &f.principal,
		DisallowBorg:  f.disallowBorg,
	})
	if err := memrepo.WriteMemoryPacket(&buf, pkt, encOpts); err != nil {
		return nil, nil, nil, err
	}
	raw := buf.Bytes()
	u, root, packHashes, err := bstack.StoreChirpWithHashes(s.objects, raw)
	if err != nil {
		return nil, nil, nil, err
	}
	chirpHashes = append(chirpHashes, packHashes...)
	if f.allowPublicChirp {
		s.AllowPublicChirpHashes(chirpHashes...)
	}
	return &CapsuleExportResult{
		Repo:           pkt.Repo,
		Branch:         pkt.Branch,
		HeadCommit:     pkt.HeadCommit,
		GenesisShardID: pkt.GenesisShardID,
		ChirpURL:       u,
		RootHex:        hex.EncodeToString(root[:]),
		CommitCount:    len(pkt.Commits),
		BlobCount:      len(pkt.Blobs),
		AnchorCount:    len(pkt.Anchors),
		SizeBytes:      len(raw),
	}, pkt, raw, nil
}
