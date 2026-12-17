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
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
)

// ExportOwnerSyncCapsule packages a full or incremental (`sinceCommit..head`) personal sync archive (.zip)
// containing ALL owner tiers (including Tier-0, Tier-25, and Tier-80 secrets) strictly in memory
// for immediate E2E `NKSY` chunked encryption between paired devices owned by the same user.
// Returns the export summary, per-HDP CLKA domain map (for exact Tier+Domain re-sealing on the peer),
// and the serialized Open Memory Archive (.zip) bytes.
func (s *Service) ExportOwnerSyncCapsule(
	ctx context.Context,
	repo, branch, sinceCommit string,
) (*CapsuleExportResult, map[string]string, []byte, error) {
	if err := ValidateShardName(repo, false); err != nil {
		return nil, nil, nil, err
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	owner := ownerPrincipal()
	capObj, err := s.buildMemoryCapsule(ctx, repo, branch, sinceCommit, owner, false)
	if err != nil {
		return nil, nil, nil, err
	}

	openOpts := openPlaintextOpts{principal: owner, callerPub: s.port.IdentityPubHex()}
	domainsByHDP := make(map[string]string, len(capObj.Fragments))
	for i := range capObj.Fragments {
		f := capObj.Fragments[i]
		if f.Forgotten {
			continue
		}
		if len(f.KeyedMeta) > 0 {
			var env lattice.SealedEnvelope
			if json.Unmarshal(f.KeyedMeta, &env) == nil && strings.TrimSpace(env.Domain) != "" {
				domainsByHDP[strings.ToLower(strings.TrimSpace(f.HDP))] = strings.TrimSpace(env.Domain)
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

	var buf bytes.Buffer
	encOpts := s.capsuleEncodeOpts(ctx, &CapsuleExportOpts{
		SelfContained: true,
		SignExport:    true,
		Principal:     &owner,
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
	capObj, err := memrepo.ReadCapsuleStream(bytes.NewReader(raw), memrepo.CapsuleVerifyOpts{
		Objects: s.objects,
	})
	if err != nil {
		return nil, fmt.Errorf("memory: decode owner sync capsule: %w", err)
	}
	repo := strings.TrimSpace(targetRepo)
	if repo == "" {
		repo = capObj.Repo
	}
	if err := ValidateShardName(repo, false); err != nil {
		return nil, err
	}

	// Verify signature, HDP integrity, and MMR/SPV proofs BEFORE re-sealing fragments locally.
	preVer, failRes, err := s.verifyCapsuleForImport(ctx, capObj, nil, repo, "main", true)
	if err != nil {
		return failRes, err
	}

	// Re-seal every active fragment locally under SchemeV4GGM so Tier 0 / Tier 25 / Tier 80 stay
	// cryptographically isolated under this device's CLKA lattice keys with zero plaintext at rest.
	if s.lattice != nil {
		for i := range capObj.Fragments {
			f := capObj.Fragments[i]
			if f.Forgotten || len(f.Data) == 0 {
				continue
			}
			dom := lattice.DefaultDomain
			if domainsByHDP != nil {
				if d := strings.TrimSpace(domainsByHDP[strings.ToLower(strings.TrimSpace(f.HDP))]); d != "" {
					dom = d
				}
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
				return nil, fmt.Errorf("memory: re-seal synced fragment %s#%d at L%d: %w", repo, f.Seq, f.Level, sErr)
			}
			metaBytes, mErr := json.Marshal(env)
			if mErr != nil {
				return nil, mErr
			}
			ctBytes, hErr := hex.DecodeString(env.Ciphertext)
			if hErr != nil {
				return nil, fmt.Errorf("memory: decode re-sealed ciphertext: %w", hErr)
			}
			f.Data = nil
			f.Ciphertext = ctBytes
			f.KeyedMeta = metaBytes
			f.LatticeEpoch = env.Epoch
			// Recompute canonical local Leaf binding the locally re-sealed ciphertext, HDP,
			// MPERoot, ContentSHA256, CommitHash, and TransitionHash (matches capsule_verify.go
			// so multi-hop 3+ device relays A -> B -> C verify with zero leaf mismatch!).
			hdpBytes, _ := hex.DecodeString(strings.TrimSpace(f.HDP))
			mpeBytes, _ := hex.DecodeString(strings.TrimSpace(f.MPERoot))
			contentBytes, _ := hex.DecodeString(strings.TrimSpace(f.ContentSHA256))
			commitBytes, _ := hex.DecodeString(strings.TrimSpace(f.CommitHash))
			transBytes, _ := hex.DecodeString(strings.TrimSpace(f.TransitionHash))
			if core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace {
				f.Leaf = core.ToHex(core.ComputeTraceLeafEnvelope(hdpBytes, core.ComputeEH(ctBytes), transBytes))
			} else {
				f.Leaf = core.ToHex(core.ComputeLeaf(core.Fragment{
					HDP:            hdpBytes,
					Ciphertext:     ctBytes,
					MPERoot:        mpeBytes,
					ContentSHA256:  contentBytes,
					CommitHash:     commitBytes,
					TransitionHash: transBytes,
				}))
			}
			capObj.Fragments[i] = f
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
