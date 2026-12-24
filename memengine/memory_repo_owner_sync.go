package memengine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-core/protocol"
)

func syncExportPrincipal(maxLevel int) policy.Principal {
	if maxLevel <= 0 || maxLevel >= 100 {
		return ownerPrincipal()
	}
	return policy.Principal{
		Type:  "Agent",
		ID:    "owner-sync-scoped",
		Level: int64(maxLevel),
	}
}

// ExportOwnerSyncCapsule packages a full or incremental (`sinceCommit..head`) personal sync archive (.zip)
// containing ALL owner tiers (including Tier-0, Tier-25, and Tier-80 secrets) strictly in memory
// for immediate E2E `NKSY` chunked encryption between paired devices owned by the same user.
func (s *Service) ExportOwnerSyncCapsule(
	ctx context.Context,
	repo, branch, sinceCommit string,
) (*CapsuleExportResult, map[string]string, []byte, error) {
	return s.ExportOwnerSyncCapsuleFiltered(ctx, repo, branch, sinceCommit, 100)
}

// ExportOwnerSyncCapsuleFiltered packages a full or incremental (`sinceCommit..head`) personal sync archive (.zip)
// capped at `maxLevel` (e.g. `maxLevel = 79` syncs Public + Working Memory while emitting hash-preserving BlobStubs
// and excluding Level >= 80 Locked Vault fragments; `maxLevel >= 100` includes Locked Vault notes).
func (s *Service) ExportOwnerSyncCapsuleFiltered(
	ctx context.Context,
	repo, branch, sinceCommit string,
	maxLevel int,
) (*CapsuleExportResult, map[string]string, []byte, error) {
	if err := ValidateShardName(repo, false); err != nil {
		return nil, nil, nil, err
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	exportPrin := syncExportPrincipal(maxLevel)
	capObj, err := s.buildMemoryCapsule(ctx, repo, branch, sinceCommit, exportPrin, false)
	if err != nil {
		return nil, nil, nil, err
	}

	owner := ownerPrincipal()
	openOpts := openPlaintextOpts{principal: owner, callerPub: s.port.IdentityPubHex()}
	domainsByHDP := make(map[string]string, len(capObj.Fragments))
	for i := range capObj.Fragments {
		f := capObj.Fragments[i]
		if f.Forgotten {
			continue
		}
		if strings.TrimSpace(f.Domain) != "" {
			domainsByHDP[strings.ToLower(strings.TrimSpace(f.HDP))] = strings.TrimSpace(f.Domain)
		} else if len(f.KeyedMeta) > 0 {
			var env lattice.SealedEnvelope
			if json.Unmarshal(f.KeyedMeta, &env) == nil && strings.TrimSpace(env.Domain) != "" {
				d := strings.TrimSpace(env.Domain)
				f.Domain = d
				capObj.Fragments[i] = f
				domainsByHDP[strings.ToLower(strings.TrimSpace(f.HDP))] = d
			}
		}
		if f.LatticeEpoch > 0 && len(f.Data) == 0 {
			if plain, ok := s.openFragmentPlaintext(ctx, f, openOpts); ok && len(plain) > 0 {
				f.Data = plain
				// Preserve f.Ciphertext intact so VerifyCapsule validates BSV Merkle proofs & HDP(f.Data, Provenance).
				// Clear source device's local KeyedMeta/LatticeEpoch so receiving device re-seals under its own CLKA GGM keys.
				f.KeyedMeta = nil
				f.LatticeEpoch = 0
				capObj.Fragments[i] = f
			}
		}
	}

	if err := s.populatePacketOriginsAndHops(ctx, capObj, ForwardMemoryPacketOpts{Repo: repo, OwnerSync: true}); err != nil {
		return nil, nil, nil, err
	}
	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{
		SelfContained: true,
		SignExport:    true,
		Principal:     &owner,
	})
	if err := memrepo.WriteMemoryPacket(&buf, capObj, encOpts); err != nil {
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
	return res, domainsByHDP, encoded, nil
}

// ImportOwnerSyncCapsule verifies an authenticated peer-device sync capsule, re-seals every active
// fragment under the local device's CLKA v4 GGM keys at the exact original (Tier, Domain) so zero
// plaintext is written to SQLite, and performs a 3-way Git merge onto `main` (quarantining conflicts).
func (s *Service) ImportOwnerSyncCapsule(
	ctx context.Context,
	raw []byte,
	targetRepo string,
	domainsByHDP map[string]string,
) (*CapsuleImportResult, error) {
	return s.ImportOwnerSyncCapsuleFiltered(ctx, raw, targetRepo, domainsByHDP, 100)
}

func (s *Service) resealSyncedFragment(
	ctx context.Context,
	repo string,
	f store.FragmentRecord,
	domainsByHDP map[string]string,
) (store.FragmentRecord, error) {
	if f.Forgotten || len(f.Data) == 0 {
		return f, nil
	}
	dom := strings.TrimSpace(f.Domain)
	if dom == "" && domainsByHDP != nil {
		dom = strings.TrimSpace(domainsByHDP[strings.ToLower(strings.TrimSpace(f.HDP))])
	}
	if dom == "" {
		dom = lattice.DefaultDomain
	}
	plain := append([]byte(nil), f.Data...)
	sctx := s.buildLatticeSealContext(repo, "fragment:"+f.Class, f.CreatedAt)
	contentID := sha256.Sum256(plain)
	env, contentKey, sErr := s.lattice.SealFragmentGGM(ctx, lattice.GGMSealInput{
		Shard:       repo,
		Level:       f.Level,
		Domain:      dom,
		SealContext: sctx,
		ContentID:   contentID,
		Plaintext:   plain,
	})
	core.Zero32Array(&contentKey)
	if sErr != nil {
		return f, fmt.Errorf("memory: re-seal synced fragment %s#%d at L%d: %w", repo, f.Seq, f.Level, sErr)
	}
	metaBytes, mErr := json.Marshal(env)
	if mErr != nil {
		return f, mErr
	}
	ctBytes, hErr := hex.DecodeString(env.Ciphertext)
	if hErr != nil {
		return f, fmt.Errorf("memory: decode re-sealed ciphertext: %w", hErr)
	}
	f.Data = nil
	f.Ciphertext = ctBytes
	f.KeyedMeta = metaBytes
	f.LatticeEpoch = env.Epoch
	hdpBytes, _ := hex.DecodeString(strings.TrimSpace(f.HDP))
	mpeBytes, _ := hex.DecodeString(strings.TrimSpace(f.MPERoot))
	contentBytes, _ := hex.DecodeString(strings.TrimSpace(f.ContentSHA256))
	commitBytes, _ := hex.DecodeString(strings.TrimSpace(f.CommitHash))
	transBytes, _ := hex.DecodeString(strings.TrimSpace(f.TransitionHash))
	deltaBytes, _ := hex.DecodeString(strings.TrimSpace(f.DeltaPatchHash))
	if core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace {
		f.Leaf = core.ToHex(protocol.ComputeTraceLeafEnvelope(hdpBytes, core.ComputeEH(ctBytes), transBytes))
	} else {
		f.Leaf = core.ToHex(core.ComputeLeaf(core.Fragment{
			HDP:            hdpBytes,
			Ciphertext:     ctBytes,
			MPERoot:        mpeBytes,
			ContentSHA256:  contentBytes,
			CommitHash:     commitBytes,
			TransitionHash: transBytes,
			RecordClass:    f.RecordClass,
			Level:          f.Level,
			Public:         f.Public,
			Tainted:        f.Tainted,
			Distilled:      f.Distilled,
			DeltaPatchHash: deltaBytes,
		}))
	}
	return f, nil
}

// ImportOwnerSyncCapsuleFiltered verifies and imports a peer-device sync capsule while enforcing `maxLevel`
// fail-closed on inbound fragments (so a device that did not opt into Locked Vault sync rejects Level >= 80 items).
func (s *Service) ImportOwnerSyncCapsuleFiltered(
	ctx context.Context,
	raw []byte,
	targetRepo string,
	domainsByHDP map[string]string,
	maxLevel int,
) (*CapsuleImportResult, error) {
	if maxLevel <= 0 {
		maxLevel = 100
	}
	capObj, err := memrepo.ReadCapsuleStream(bytes.NewReader(raw), memrepo.CapsuleVerifyOpts{
		Objects: s.objects,
	})
	if err != nil {
		return nil, fmt.Errorf("memory: decode owner sync capsule: %w", err)
	}
	for _, f := range capObj.Fragments {
		if !f.Forgotten && f.Level > maxLevel {
			return nil, fmt.Errorf("memory: inbound sync fragment %s#%d at Level %d exceeds local max sync Level %d", f.Shard, f.Seq, f.Level, maxLevel)
		}
	}
	repo := strings.TrimSpace(targetRepo)
	if repo == "" {
		repo = capObj.Repo
	}
	if err := ValidateShardName(repo, false); err != nil {
		return nil, err
	}

	preVer, failRes, err := s.verifyCapsuleForImport(ctx, capObj, nil, repo, "main", true)
	if err != nil {
		return failRes, err
	}

	if s.lattice != nil {
		for i := range capObj.Fragments {
			resealed, rErr := s.resealSyncedFragment(ctx, repo, capObj.Fragments[i], domainsByHDP)
			if rErr != nil {
				return nil, rErr
			}
			capObj.Fragments[i] = resealed
		}
	}

	owner := ownerPrincipal()
	return s.importDecodedCapsule(ctx, importCapsuleReq{
		capObj:        capObj,
		preVer:        preVer,
		targetRepo:    repo,
		targetBranch:  "main",
		mergeIntoMain: true,
		ownerSync:     true,
		principal:     &owner,
	})
}
