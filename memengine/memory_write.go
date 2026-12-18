package memengine

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
)

// RememberInput describes a fragment (text fact, semantic triples, or volumetric file/blob) to commit into a Memory Repo.
// Private-by-default: every non-system fragment is CLKA-encrypted at rest unless Public: true is explicitly set
// (or BorgGroup is set for multi-party group epoch encryption).
type RememberInput struct {
	Shard                   string                  `json:"shard"`
	Branch                  string                  `json:"branch,omitempty"`
	Path                    string                  `json:"path,omitempty"`
	MediaType               string                  `json:"mediaType,omitempty"`
	Text                    string                  `json:"text"`
	Blob                    []byte                  `json:"blob,omitempty"`
	ChirpURL                string                  `json:"chirpUrl,omitempty"`
	CommitMessage           string                  `json:"commitMessage,omitempty"`
	ExtraParents            []memrepo.ParentRef     `json:"extraParents,omitempty"`
	Source                  string                  `json:"source,omitempty"`
	Level                   int                     `json:"level,omitempty"`
	Class                   string                  `json:"class,omitempty"`
	Domain                  string                  `json:"domain,omitempty"`    // CLKA domain scope (defaults to "default" when UseGGM is set)
	UseGGM                  bool                    `json:"useGgm,omitempty"`    // when true, seals under SchemeV4GGM binary-HKDF interval-tree keys
	Public                  bool                    `json:"public,omitempty"`    // explicit opt-out of CLKA encryption-at-rest
	BorgGroup               string                  `json:"borgGroup,omitempty"` // if set, seals via BRC-369 keyed under group epoch
	Modality                *core.Modality          `json:"modality,omitempty"`
	Refines                 []core.RefinementEdge   `json:"refines,omitempty"`
	Claims                  []ClaimSpec             `json:"claims,omitempty"`          // optional explicit atomic claims (default: SegmentAtomicClaims)
	FromReceipt             string                  `json:"fromReceipt,omitempty"`     // optional nektarr1.* receipt token creating a 'derived' AORG vertex
	DerivedQuestion         string                  `json:"derivedQuestion,omitempty"` // optional originating question when saving a derived synthesis
	TargetClaim             *int                    `json:"targetClaim,omitempty"`     // optional 0-based claim index when Supersedes > 0 targets a single sub-claim
	PremiseRefs             []reasoning.FragmentRef `json:"premiseRefs,omitempty"`     // explicit premises elevating output classification floor (App E)
	CodePins                []core.CodePinRef       `json:"codePins,omitempty"`
	Triples                 []reasoning.Triple      `json:"triples,omitempty"`
	CallerPub               string                  `json:"callerPub,omitempty"`
	Principal               *policy.Principal       `json:"principal,omitempty"`
	Supersedes              int64                   `json:"supersedes,omitempty"`
	Tainted                 bool                    `json:"tainted,omitempty"`
	Distilled               bool                    `json:"distilled,omitempty"` // true iff passed fail-closed PII/secret distillation gate
	AutoAnchor              bool                    `json:"autoAnchor,omitempty"`
	Extra                   map[string]string       `json:"extra,omitempty"`
	QuarantineEdges         bool                    `json:"quarantineEdges,omitempty"` // when true, skip indexing untrusted edges into knowledge_edges
	PreserveTree            bool                    `json:"preserveTree,omitempty"`    // when true, append searchable fragment/commit without altering Git TreeObject
	TreeFileBytes           []byte                  `json:"-"`                         // optional full-file bytes for 1:1 Git TreeObject on multi-chunk files
	TreeFileMediaType       string                  `json:"-"`                         // optional mediaType override for TreeFileBytes
	ModelIDOverride         string                  `json:"modelIdOverride,omitempty"` // optional declared extractor modelId (Honesty Rule)
	SessionID               string                  `json:"sessionId,omitempty"`       // optional active agent session ID
	DerivedFromIDs          []string                `json:"derivedFromIds,omitempty"`  // optional upstream "<space>#<seq>" or Trace UUIDv7 IDs
	AllowOperatorReclassify bool                    `json:"-"`                         // operator-only reclassification
}

// RememberResult summarizes a persisted, Git-committed, automaton-transitioned fragment.
type RememberResult struct {
	Shard            string                `json:"shard"`
	Branch           string                `json:"branch,omitempty"`
	Path             string                `json:"path,omitempty"`
	Seq              int64                 `json:"seq"`
	AORGKind         core.AORGKind         `json:"aorgKind"`
	Claims           []core.AtomicClaim    `json:"claims,omitempty"`
	HDP              string                `json:"hdp"`
	Leaf             string                `json:"leaf"`
	MPERoot          string                `json:"mpeRoot,omitempty"`
	CommitHash       string                `json:"commitHash,omitempty"`
	TreeHash         string                `json:"treeHash,omitempty"`
	TransitionHash   string                `json:"transitionHash,omitempty"`
	DeltaPatchHash   string                `json:"deltaPatchHash,omitempty"`
	StateQ           string                `json:"stateQ,omitempty"`
	ChirpURL         string                `json:"chirpUrl,omitempty"`
	Encrypted        bool                  `json:"encrypted"`
	Public           bool                  `json:"public,omitempty"`
	Distilled        bool                  `json:"distilled,omitempty"`
	LatticeEpoch     uint64                `json:"latticeEpoch,omitempty"`
	BorgGroup        string                `json:"borgGroup,omitempty"`
	BorgEpoch        int64                 `json:"borgEpoch,omitempty"`
	Refines          []core.RefinementEdge `json:"refines,omitempty"`
	PremiseStoreRoot string                `json:"premiseStoreRoot,omitempty"`
	Dedup            bool                  `json:"dedup"`
	AnchorTxID       string                `json:"anchorTxid,omitempty"`
	ImpactedReceipts []string              `json:"impactedReceipts,omitempty"`
}

func appendRememberTriples(in *RememberInput) error {
	if len(in.Triples) == 0 {
		return nil
	}
	var atomLines []string
	for i, tr := range in.Triples {
		fin, tErr := reasoning.FinalizeTriple(tr)
		if tErr != nil {
			return fmt.Errorf("memory: triple %d invalid: %w", i, tErr)
		}
		atoms, aErr := fin.ToMangleAtoms()
		if aErr != nil {
			return fmt.Errorf("memory: triple %d mangle encoding: %w", i, aErr)
		}
		atomLines = append(atomLines, atoms...)
		if fin.Level > in.Level {
			in.Level = fin.Level
		}
		if in.Modality == nil && fin.Modality != nil {
			cp := *fin.Modality
			in.Modality = &cp
		}
	}
	joined := strings.Join(atomLines, "\n")
	if strings.TrimSpace(in.Text) == "" {
		in.Text = joined
	} else {
		in.Text = strings.TrimRight(in.Text, "\n") + "\n" + joined
	}
	return nil
}

func buildClaimSpecsFromGroundedClaims(claims []reasoning.Claim, reasonTag string) []ClaimSpec {
	specs := make([]ClaimSpec, 0, len(claims))
	for _, gc := range claims {
		var prems []core.RefinementEdge
		for _, cite := range gc.Cites {
			if IsSystemShard(cite.Shard) {
				continue
			}
			prems = append(prems, core.RefinementEdge{
				TargetShard:     cite.Shard,
				TargetSeq:       cite.Seq,
				TargetClaim:     cite.Claim.IntPtr(),
				TargetClaimHash: cite.ClaimHash,
				Kind:            core.RefinementDerivedFrom,
				Reason:          reasonTag,
			})
		}
		specs = append(specs, ClaimSpec{
			Text:     gc.Text,
			Literal:  gc.Literal,
			Premises: prems,
		})
	}
	return specs
}

func appendDerivedEdgesFromFragmentRefs(dst []core.RefinementEdge, refs []reasoning.FragmentRef, reasonTag string) []core.RefinementEdge {
	for _, ref := range refs {
		if IsSystemShard(ref.Shard) {
			continue
		}
		dst = append(dst, core.RefinementEdge{
			TargetShard:     ref.Shard,
			TargetSeq:       ref.Seq,
			TargetClaim:     ref.Claim.IntPtr(),
			TargetClaimHash: ref.ClaimHash,
			Kind:            core.RefinementDerivedFrom,
			Reason:          reasonTag,
		})
	}
	return dst
}

func (s *Service) expandRememberFromReceipt(ctx context.Context, tok string, in *RememberInput) error {
	vr, err := s.VerifyReceipt(ctx, tok)
	if err != nil {
		return fmt.Errorf("memory: verify fromReceipt: %w", err)
	}
	if vr == nil || !vr.OK || vr.Receipt == nil {
		reason := "unknown or invalidated receipt"
		if vr != nil && vr.Reason != "" {
			reason = vr.Reason
		}
		return fmt.Errorf("memory: fromReceipt rejected (%s)", reason)
	}
	rcpHash, pErr := reasoning.ParseReceiptToken(tok)
	if pErr != nil {
		rcpHash = vr.ReceiptHash
	}
	shortHash := rcpHash
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	reasonTag := "derived_from_receipt:" + shortHash
	in.PremiseRefs = append(in.PremiseRefs, vr.Receipt.RuleRefs...)

	if len(in.Claims) == 0 && strings.TrimSpace(in.Text) == "" && len(vr.Receipt.GroundedClaims) > 0 {
		in.Claims = buildClaimSpecsFromGroundedClaims(vr.Receipt.GroundedClaims, reasonTag)
		in.Text = vr.Receipt.Answer
	} else {
		if strings.TrimSpace(in.Text) == "" {
			in.Text = vr.Receipt.Answer
		}
		in.Refines = appendDerivedEdgesFromFragmentRefs(in.Refines, vr.Receipt.FragmentRefs, reasonTag)
	}
	if strings.TrimSpace(in.Source) == "" {
		srcHash := rcpHash
		if len(srcHash) > 16 {
			srcHash = srcHash[:16]
		}
		in.Source = "receipt:" + srcHash
	}
	return nil
}

func expandRememberClaimSpecs(in *RememberInput) {
	if len(in.Claims) == 0 {
		return
	}
	var claimTexts []string
	for idx, cs := range in.Claims {
		if t := strings.TrimSpace(cs.Text); t != "" {
			claimTexts = append(claimTexts, t)
		}
		for _, prem := range cs.Premises {
			if prem.Kind == "" {
				prem.Kind = core.RefinementDerivedFrom
			}
			if prem.SourceClaim == nil {
				prem.SourceClaim = new(idx)
			}
			if len(in.Refines) < 32 {
				in.Refines = append(in.Refines, prem)
			}
		}
	}
	if strings.TrimSpace(in.Text) == "" && len(claimTexts) > 0 {
		in.Text = strings.Join(claimTexts, "\n")
	}
}

func (s *Service) expandRememberAORGInputs(ctx context.Context, in *RememberInput) error {
	if strings.TrimSpace(in.Shard) == "" {
		in.Shard = "default"
	}
	if tok := strings.TrimSpace(in.FromReceipt); tok != "" {
		if err := s.expandRememberFromReceipt(ctx, tok, in); err != nil {
			return err
		}
	}
	expandRememberClaimSpecs(in)

	// When Supersedes targets a single sub-claim (TargetClaim != nil), emit a claim-scoped RefinementSupersedes
	// edge and clear legacy whole-fragment Supersedes so sibling claims remain active in CurrentView.
	if in.Supersedes > 0 && in.TargetClaim != nil {
		supEdge, sErr := s.ResolveSupersedesEdge(in.Shard, in.Supersedes)
		if sErr != nil {
			return sErr
		}
		if supEdge != nil {
			supEdge.TargetClaim = new(*in.TargetClaim)
			in.Refines = append(in.Refines, *supEdge)
		}
		in.Supersedes = 0
	}
	return nil
}

func (s *Service) resolveRememberRefinements(in RememberInput) ([]core.RefinementEdge, error) {
	rawRefines := append([]core.RefinementEdge(nil), in.Refines...)
	if in.Supersedes > 0 && !hasSupersedesEdge(rawRefines, in.Shard, in.Supersedes) {
		supEdge, sErr := s.ResolveSupersedesEdge(in.Shard, in.Supersedes)
		if sErr != nil {
			return nil, sErr
		}
		if supEdge != nil {
			rawRefines = append(rawRefines, *supEdge)
		}
	}
	return s.ResolveAndValidateRefinements(in.Shard, rawRefines)
}

func hasSupersedesEdge(edges []core.RefinementEdge, shard string, seq int64) bool {
	for _, e := range edges {
		if e.Kind == core.RefinementSupersedes && e.TargetSeq == seq && (e.TargetShard == "" || e.TargetShard == shard) {
			return true
		}
	}
	return false
}

func (s *Service) prepareRememberPayload(in RememberInput, normPath string, isEncrypted bool) ([]byte, []byte, string, error) {
	payloadBytes := []byte(in.Text)
	var contentSHA []byte
	chirpURL := strings.TrimSpace(in.ChirpURL)

	switch {
	case len(in.Blob) > 0:
		sum := sha256.Sum256(in.Blob)
		contentSHA = sum[:]
		if !isEncrypted && chirpURL == "" && s.objects != nil {
			u, _, _, cErr := bstack.StoreChirpWithHashes(s.objects, in.Blob)
			if cErr != nil {
				if len(in.Blob) > memrepo.InlineBlobMaxBytes {
					return nil, nil, "", fmt.Errorf("memory: store volumetric chirp blob: %w", cErr)
				}
			} else {
				chirpURL = u
			}
		} else if !isEncrypted && chirpURL == "" && s.objects == nil && len(in.Blob) > memrepo.InlineBlobMaxBytes {
			return nil, nil, "", errors.New("memory: volumetric blob (>64 KiB) requires configured CHIRP object store")
		}
		if isEncrypted {
			// For encrypted binary blobs (Borg or CLKA), HDP MUST commit to the exact plaintext bytes
			// sealed inside the envelope so Recall's VerifyHDP(opened, ...) succeeds cleanly.
			payloadBytes = in.Blob
		} else if len(payloadBytes) == 0 {
			label := normPath
			if label == "" {
				label = "attachment.bin"
			}
			// Commit the full 256-bit SHA-256 digest of in.Blob into HDP (preserving [file:...] UI descriptor prefix).
			payloadBytes = []byte(fmt.Sprintf("[file:%s sha256:%s bytes:%d]", label, hex.EncodeToString(contentSHA), len(in.Blob)))
		}
	case chirpURL != "":
		if resolved, rErr := bstack.ResolveChirp(s.objects, chirpURL); rErr == nil {
			sum := sha256.Sum256(resolved)
			contentSHA = sum[:]
		}
		if len(payloadBytes) == 0 {
			payloadBytes = []byte(fmt.Sprintf("[chirp:%s]", chirpURL))
		}
	}
	return payloadBytes, contentSHA, chirpURL, nil
}

func (s *Service) sealBorgFragment(in RememberInput, contentID [32]byte, sealTarget []byte, rec *store.FragmentRecord) error {
	caller := in.CallerPub
	if caller == "" {
		caller = s.port.IdentityPubHex()
	}
	grp, ok := s.groups.GetGroup(in.BorgGroup)
	if !ok {
		var err error
		grp, err = s.groups.CreateGroup(in.BorgGroup, in.BorgGroup, caller)
		if err != nil {
			return err
		}
	}
	epoch := grp.CurrentEpoch
	epochSym, _, err := s.groups.AuthorizeEpochKey(context.Background(), in.BorgGroup, caller, "write", epoch)
	if err != nil {
		return fmt.Errorf("memory: borg encrypt access: %w", err)
	}
	defer core.Zero32Array(&epochSym)
	env, contentKey, err := bstack.SealForEpoch(in.BorgGroup, epoch, epochSym, contentID, sealTarget)
	core.Zero32Array(&contentKey)
	if err != nil {
		return err
	}
	metaBytes, err := json.Marshal(env)
	if err != nil {
		return err
	}
	rec.Data = nil // never store plaintext alongside BRC-369 ciphertext
	rec.Ciphertext, err = hex.DecodeString(env.Ciphertext)
	if err != nil {
		return fmt.Errorf("memory: decode sealed ciphertext: %w", err)
	}
	rec.KeyedMeta = metaBytes
	rec.BorgGroup = in.BorgGroup
	rec.BorgEpoch = epoch
	return nil
}

func (s *Service) combinedPolicyCommitmentHash() string {
	if h := s.currentHooks(); h.PolicyCommitmentHash != nil {
		if v := strings.TrimSpace(h.PolicyCommitmentHash()); v != "" {
			return v
		}
	}
	if pc := s.PolicyCommit(); pc != nil && pc.Hash != "" {
		return pc.Hash
	}
	return core.ToHex(core.DSHA256([]byte("nektar:policy:default:v1")))
}

func (s *Service) latestShardAnchorRootHex(shard string) string {
	if s != nil && s.db != nil {
		if anchors, err := s.db.ListAnchorSummaries(shard); err == nil && len(anchors) > 0 {
			if rh := strings.ToLower(strings.TrimSpace(anchors[len(anchors)-1].RootHex)); len(rh) == 64 {
				return rh
			}
		}
	}
	return strings.Repeat("0", 64)
}

func (s *Service) buildLatticeSealContext(shard, contextTag string, nowUnix int64) lattice.SealContext {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	return lattice.SealContext{
		PolicyHash: s.combinedPolicyCommitmentHash(),
		Timestamp:  nowUnix,
		ContextTag: contextTag,
		RefRoot:    s.latestShardAnchorRootHex(shard),
	}
}

func (s *Service) computePrivateContentDigest(ctx context.Context, shard string, epoch uint64, level int, plaintext []byte) string {
	if s != nil && s.lattice != nil {
		if macHex, err := s.lattice.ComputeTierContentHMAC(ctx, shard, epoch, level, plaintext); err == nil && len(macHex) == 64 {
			return macHex
		}
	}
	sum := sha256.Sum256(plaintext)
	return hex.EncodeToString(sum[:])
}

func (s *Service) sealRememberFragment(ctx context.Context, in RememberInput, hdp, data []byte, useCLKA bool, rec *store.FragmentRecord) error {
	sealTarget := data
	if len(in.Blob) > 0 {
		sealTarget = in.Blob
	}
	var contentID [32]byte
	copy(contentID[:], hdp)

	if in.BorgGroup != "" {
		return s.sealBorgFragment(in, contentID, sealTarget, rec)
	}
	if !useCLKA {
		return nil
	}
	// Private-by-default Cryptographic Lattice Key Assignment (CLKA v3): Two-Party BRC-42 ECDH root K_{U,A}
	// + full Paper §6 Eq. (316) context (t_i, psi_i, rho_i, pi_i, l) + provenance HDP bound into HKDF fragment keys.
	sctx := s.buildLatticeSealContext(in.Shard, "fragment:"+rec.Class, rec.CreatedAt)
	var (
		env        *lattice.SealedEnvelope
		contentKey [32]byte
		err        error
	)
	if in.UseGGM {
		dom := strings.TrimSpace(in.Domain)
		if dom == "" {
			dom = lattice.DefaultDomain
		}
		env, contentKey, err = s.lattice.SealFragmentGGM(ctx, lattice.GGMSealInput{
			Shard:       in.Shard,
			Level:       in.Level,
			Domain:      dom,
			SealContext: sctx,
			ContentID:   contentID,
			Plaintext:   sealTarget,
		})
	} else {
		env, contentKey, err = s.lattice.SealFragmentWithContext(ctx, in.Shard, in.Level, rec.Class, sctx, contentID, sealTarget)
	}
	core.Zero32Array(&contentKey)
	if err != nil {
		return fmt.Errorf("memory: lattice seal fragment: %w", err)
	}
	metaBytes, err := json.Marshal(env)
	if err != nil {
		return err
	}
	rec.Data = nil // zero plaintext at rest
	rec.Ciphertext, err = hex.DecodeString(env.Ciphertext)
	if err != nil {
		return fmt.Errorf("memory: decode lattice ciphertext: %w", err)
	}
	if len(in.Blob) > 0 && rec.ChirpURL == "" {
		if s.objects != nil {
			// Store ONLY encrypted ciphertext bytes in CHIRP for volumetric blobs (never plaintext).
			u, _, _, cErr := bstack.StoreChirpWithHashes(s.objects, rec.Ciphertext)
			if cErr != nil {
				if len(in.Blob) > memrepo.InlineBlobMaxBytes {
					return fmt.Errorf("memory: store encrypted volumetric chirp blob: %w", cErr)
				}
			} else {
				rec.ChirpURL = u
			}
		} else if len(in.Blob) > memrepo.InlineBlobMaxBytes {
			return errors.New("memory: encrypted volumetric blob (>64 KiB) requires configured CHIRP object store")
		}
	}
	rec.KeyedMeta = metaBytes
	rec.LatticeEpoch = env.Epoch
	return nil
}

func populateRememberTriplesJSON(in RememberInput, isEncrypted bool, rec *store.FragmentRecord) {
	// Never persist plaintext triples_json in SQLite for CLKA- or Borg-encrypted fragments!
	if isEncrypted || len(in.Triples) == 0 {
		return
	}
	if rawTriples, tErr := json.Marshal(in.Triples); tErr == nil {
		rec.TriplesJSON = rawTriples
	}
}

func (s *Service) prepareRememberRepoMeta(
	ctx context.Context,
	in RememberInput,
	normPath string,
	data []byte,
	rec store.FragmentRecord,
) (genPub, genID string, preBuiltBlob *memrepo.BlobObject, err error) {
	if IsSystemShard(in.Shard) {
		return "", "", nil, nil
	}
	if br, bErr := s.db.GetMemBranch(in.Shard, "main"); bErr == nil && br.GenesisPub != "" && br.GenesisShardID != "" {
		genPub, genID = br.GenesisPub, br.GenesisShardID
	} else {
		anchors, _ := s.db.ListAnchors(in.Shard)
		if gp, gid, gErr := s.resolveRepoGenesis(ctx, in.Shard, anchors); gErr == nil {
			genPub, genID = gp, gid
		}
	}
	if normPath == "" || in.PreserveTree {
		return genPub, genID, nil, nil
	}
	if len(in.TreeFileBytes) > 0 {
		b, tbErr := s.buildFullFileTreeBlob(ctx, in, normPath, rec)
		if tbErr != nil {
			return "", "", nil, tbErr
		}
		return genPub, genID, b, nil
	}
	b, bErr := s.buildFragmentBlob(fragmentBlobSpec{
		shard:         in.Shard,
		relPath:       normPath,
		mediaType:     rec.MediaType,
		data:          data,
		rawBlob:       in.Blob,
		chirpURL:      rec.ChirpURL,
		contentSHAHex: rec.ContentSHA256,
		borgGroup:     rec.BorgGroup,
		borgEpoch:     rec.BorgEpoch,
		latticeEpoch:  rec.LatticeEpoch,
		keyedMeta:     rec.KeyedMeta,
		level:         in.Level,
		class:         rec.Class,
	})
	if bErr != nil {
		return "", "", nil, fmt.Errorf("memory: build repo blob: %w", bErr)
	}
	return genPub, genID, b, nil
}

func (s *Service) buildFullFileTreeBlob(ctx context.Context, in RememberInput, normPath string, rec store.FragmentRecord) (*memrepo.BlobObject, error) {
	mt := strings.TrimSpace(in.TreeFileMediaType)
	if mt == "" {
		mt = rec.MediaType
	}
	fileSum := sha256.Sum256(in.TreeFileBytes)
	fileSHAHex := hex.EncodeToString(fileSum[:])

	if rec.BorgGroup != "" {
		var tmpRec store.FragmentRecord
		if err := s.sealBorgFragment(in, fileSum, in.TreeFileBytes, &tmpRec); err != nil {
			return nil, fmt.Errorf("memory: borg seal tree file %s: %w", normPath, err)
		}
		var chirpURL string
		if len(in.TreeFileBytes) > memrepo.InlineBlobMaxBytes && s.objects != nil {
			if u, _, _, cErr := bstack.StoreChirpWithHashes(s.objects, tmpRec.Ciphertext); cErr == nil {
				chirpURL = u
			}
		}
		return memrepo.BuildEncryptedBlobWithMeta(
			normPath, mt, int64(len(in.TreeFileBytes)), fileSHAHex,
			chirpURL, tmpRec.BorgGroup, tmpRec.BorgEpoch, 0, tmpRec.KeyedMeta, in.Level, rec.Class,
		)
	}
	if rec.LatticeEpoch > 0 {
		sctx := s.buildLatticeSealContext(in.Shard, "gitblob:"+normPath, rec.CreatedAt)
		env, ck, err := s.lattice.SealFragmentWithContext(ctx, in.Shard, in.Level, rec.Class, sctx, fileSum, in.TreeFileBytes)
		core.Zero32Array(&ck)
		if err != nil {
			return nil, fmt.Errorf("memory: lattice seal tree file %s: %w", normPath, err)
		}
		metaBytes, err := json.Marshal(env)
		if err != nil {
			return nil, err
		}
		var chirpURL string
		if len(in.TreeFileBytes) > memrepo.InlineBlobMaxBytes && s.objects != nil {
			if ct, dErr := hex.DecodeString(env.Ciphertext); dErr == nil {
				if u, _, _, cErr := bstack.StoreChirpWithHashes(s.objects, ct); cErr == nil {
					chirpURL = u
				}
			}
		}
		privDigest := s.computePrivateContentDigest(ctx, in.Shard, env.Epoch, in.Level, in.TreeFileBytes)
		return memrepo.BuildEncryptedBlobWithMeta(
			normPath, mt, int64(len(in.TreeFileBytes)), privDigest,
			chirpURL, "", 0, env.Epoch, metaBytes, in.Level, rec.Class,
		)
	}
	b, _, err := memrepo.BuildBlobWithMeta(
		s.objects, normPath, mt, in.TreeFileBytes,
		len(in.TreeFileBytes) > memrepo.InlineBlobMaxBytes, in.Level, rec.Class,
	)
	if err != nil {
		return nil, fmt.Errorf("memory: build public tree file %s: %w", normPath, err)
	}
	return b, nil
}

type rememberTxParams struct {
	in              RememberInput
	branch          string
	normPath        string
	mediaType       string
	commitMsg       string
	isEncrypted     bool
	now             int64
	data            []byte
	contentSHA      []byte
	prov            core.Provenance
	hdp             []byte
	hdpHex          string
	mpeRootBytes    []byte
	rec             store.FragmentRecord
	preBuiltBlob    *memrepo.BlobObject
	genPub          string
	genID           string
	authorPubHex    string
	policyHashHex   string
	ontologyHashHex string
	claims          []core.AtomicClaim
}

type rememberTxOutcome struct {
	stored         store.FragmentRecord
	dedup          bool
	commitHash     string
	treeHash       string
	transitionHash string
	stateQHex      string
	finalPath      string
}

func (s *Service) buildRememberCommitBlobs(relPath string, p rememberTxParams) (*memrepo.BlobObject, []*memrepo.BlobObject, string, error) {
	rec := p.rec
	msg := p.commitMsg
	if msg == "" {
		switch {
		case rec.BorgGroup != "":
			msg = fmt.Sprintf("borg: encrypted commit (%s)", relPath)
		case rec.LatticeEpoch > 0:
			msg = fmt.Sprintf("lattice: encrypted commit (%s)", relPath)
		default:
			msg = summarizeCommitText(p.in.Text, relPath)
		}
	}
	if p.in.PreserveTree {
		return nil, nil, msg, nil
	}
	blobObj := p.preBuiltBlob
	if blobObj == nil {
		var bErr error
		blobObj, bErr = s.buildFragmentBlob(fragmentBlobSpec{
			shard:         rec.Shard,
			relPath:       relPath,
			mediaType:     p.mediaType,
			data:          p.data,
			rawBlob:       p.in.Blob,
			chirpURL:      rec.ChirpURL,
			contentSHAHex: rec.ContentSHA256,
			borgGroup:     rec.BorgGroup,
			borgEpoch:     rec.BorgEpoch,
			latticeEpoch:  rec.LatticeEpoch,
			keyedMeta:     rec.KeyedMeta,
			level:         rec.Level,
			class:         rec.Class,
		})
		if bErr != nil {
			return nil, nil, "", fmt.Errorf("memory: build repo blob: %w", bErr)
		}
	}
	return blobObj, nil, msg, nil
}

func persistRememberSystemShardTx(rtx *store.RepoTx, p rememberTxParams) (rememberTxOutcome, error) {
	rec := p.rec
	leaf := core.ComputeLeaf(core.Fragment{
		Data:          p.data,
		Provenance:    p.prov,
		HDP:           p.hdp,
		Ciphertext:    rec.Ciphertext,
		Path:          p.normPath,
		MediaType:     p.mediaType,
		ChirpURL:      rec.ChirpURL,
		ContentSHA256: p.contentSHA,
		MPERoot:       p.mpeRootBytes,
	})
	rec.Leaf = core.ToHex(leaf)
	stored, dedup, aErr := rtx.AppendFragment(rec)
	return rememberTxOutcome{stored: stored, dedup: dedup, finalPath: stored.Path}, aErr
}

func (s *Service) persistRememberTx(ctx context.Context, rtx *store.RepoTx, p rememberTxParams) (rememberTxOutcome, error) {
	if existing, gErr := rtx.GetFragmentByHDP(p.in.Shard, p.hdpHex); gErr == nil {
		return rememberTxOutcome{
			stored:         existing,
			dedup:          true,
			commitHash:     existing.CommitHash,
			transitionHash: existing.TransitionHash,
			finalPath:      existing.Path,
		}, nil
	} else if !errors.Is(gErr, sql.ErrNoRows) {
		return rememberTxOutcome{}, gErr
	}
	if IsSystemShard(p.in.Shard) {
		return persistRememberSystemShardTx(rtx, p)
	}

	nextSeq, sErr := rtx.NextFragmentSeq(p.in.Shard)
	if sErr != nil {
		return rememberTxOutcome{}, sErr
	}
	prevQHex, prevTrBody, qErr := rtx.LatestTransitionState(p.in.Shard)
	if qErr != nil {
		return rememberTxOutcome{}, qErr
	}
	prevQBytes := core.Zero32Bytes()
	if qb := decodeHex32(prevQHex); qb != nil {
		prevQBytes = qb
	}
	remSym := core.AutomatonSymRemember
	if p.in.Supersedes > 0 || len(p.in.Refines) > 0 {
		for _, re := range p.in.Refines {
			if re.Kind == core.RefinementSupersedes || re.Kind == core.RefinementContradicts {
				remSym = core.AutomatonSymRevise
				break
			}
		}
		if p.in.Supersedes > 0 {
			remSym = core.AutomatonSymRevise
		}
	}

	relPath := p.normPath
	if relPath == "" {
		relPath = fmt.Sprintf("facts/%04d.md", nextSeq)
	}
	blobObj, extraBlobs, msg, bErr := s.buildRememberCommitBlobs(relPath, p)
	if bErr != nil {
		return rememberTxOutcome{}, bErr
	}

	rec := p.rec
	if blobObj != nil {
		rec.BlobHash = blobObj.BlobHash
	}
	cObj, expectedHead, cErr := s.prepareFragmentCommitWithExtrasTx(ctx, rtx, fragmentCommitReq{
		shard:          p.in.Shard,
		seq:            nextSeq,
		now:            p.now,
		blob:           blobObj,
		extraBlobs:     extraBlobs,
		branch:         p.branch,
		message:        msg,
		extraParents:   p.in.ExtraParents,
		authorPubHex:   p.authorPubHex,
		policyCommit:   p.policyHashHex,
		ontologyCommit: p.ontologyHashHex,
	})
	if cErr != nil {
		return rememberTxOutcome{}, cErr
	}

	nextTrSeq, trSeqErr := rtx.NextTransitionSeq(p.in.Shard)
	if trSeqErr != nil {
		return rememberTxOutcome{}, trSeqErr
	}
	trRow, trHashBytes, trErr := buildStepTransition(stepTransitionSpec{
		shard:        p.in.Shard,
		nextTrSeq:    nextTrSeq,
		prevQBytes:   prevQBytes,
		fromPhase:    resolvePrevAutomatonPhase(prevTrBody),
		symbol:       remSym,
		inputDigest:  p.hdp,
		commitHash:   cObj.CommitHash,
		treeHash:     cObj.TreeHash,
		policyHash:   p.policyHashHex,
		ontologyHash: p.ontologyHashHex,
		now:          p.now,
	})
	if trErr != nil {
		return rememberTxOutcome{}, trErr
	}
	commitHashBytes, _ := hex.DecodeString(cObj.CommitHash)
	rec.Leaf = core.ToHex(core.ComputeLeaf(core.Fragment{
		Data:           p.data,
		Provenance:     p.prov,
		HDP:            p.hdp,
		Ciphertext:     rec.Ciphertext,
		Path:           p.normPath,
		MediaType:      p.mediaType,
		ChirpURL:       rec.ChirpURL,
		ContentSHA256:  p.contentSHA,
		MPERoot:        p.mpeRootBytes,
		CommitHash:     commitHashBytes,
		TransitionHash: trHashBytes,
	}))
	rec.CommitHash = cObj.CommitHash
	rec.TransitionHash = trRow.Hash
	cObj.FragmentLeaf = rec.Leaf

	if err := rtx.SaveMemCommit(rowFromCommit(cObj)); err != nil {
		return rememberTxOutcome{}, err
	}
	if err := rtx.CompareAndSwapMemBranch(store.MemBranchRow{
		Repo: cObj.Repo, Branch: cObj.Branch, HeadCommit: cObj.CommitHash,
		GenesisPub: p.genPub, GenesisShardID: p.genID, UpdatedAt: cObj.Timestamp,
	}, expectedHead); err != nil {
		return rememberTxOutcome{}, err
	}
	if err := rtx.SaveTransition(trRow); err != nil {
		return rememberTxOutcome{}, err
	}
	stored, dedup, aErr := rtx.AppendFragment(rec)
	if aErr != nil {
		return rememberTxOutcome{}, aErr
	}
	if !dedup {
		if len(p.claims) > 0 {
			claimsWithRefs := attachShardSeqEvidenceRefs(stored.Shard, stored.Seq, p.claims)
			if cErr := rtx.SaveFragmentClaims(stored.Shard, stored.Seq, claimsWithRefs, p.isEncrypted, p.now); cErr != nil {
				return rememberTxOutcome{}, cErr
			}
		}
		if err := persistRememberLocalEdgesTx(rtx, stored, p); err != nil {
			return rememberTxOutcome{}, err
		}
	}
	return rememberTxOutcome{
		stored: stored, dedup: dedup, commitHash: cObj.CommitHash,
		treeHash: cObj.TreeHash, transitionHash: trRow.Hash, stateQHex: trRow.NextQ, finalPath: relPath,
	}, nil
}

func persistRememberLocalEdgesTx(_ *store.RepoTx, _ store.FragmentRecord, _ rememberTxParams) error {
	return nil
}

func (s *Service) notifyRememberCommitAndSupersessions(
	ctx context.Context,
	in RememberInput,
	stored store.FragmentRecord,
	resolvedRefines []core.RefinementEdge,
	now int64,
) []string {
	s.mu.RLock()
	supHook := s.onSupersede
	bus := s.bus
	s.mu.RUnlock()

	if bus != nil && !IsSystemShard(in.Shard) {
		bus.Publish("shard:"+in.Shard, "fragment_committed", map[string]any{
			"shard":     stored.Shard,
			"seq":       stored.Seq,
			"level":     stored.Level,
			"leaf":      stored.Leaf,
			"hdp":       stored.HDP,
			"distilled": stored.Distilled,
		})
	}
	fireSup := func(targetShard string, targetSeq int64, reason string) {
		if IsSystemShard(targetShard) || (supHook == nil && bus == nil) {
			return
		}
		ev := SupersessionEvent{
			Shard:         targetShard,
			NewSeq:        stored.Seq,
			NewLeaf:       stored.Leaf,
			NewHDP:        stored.HDP,
			SupersededSeq: targetSeq,
			Reason:        reason,
			Timestamp:     now,
		}
		if bus != nil {
			bus.Publish("shard:"+targetShard, "fragment_superseded", ev)
		}
		if supHook != nil {
			s.hookWG.Add(1)
			go func(e SupersessionEvent) {
				defer s.hookWG.Done()
				supHook(e)
			}(ev)
		}
	}
	var impacted []string
	seenSup := make(map[string]bool)
	if in.Supersedes > 0 {
		seenSup[fmt.Sprintf("%s#%d", in.Shard, in.Supersedes)] = true
		if imp, err := s.OnRevision(ctx, in.Shard, in.Supersedes); err == nil {
			impacted = append(impacted, imp...)
		}
		fireSup(in.Shard, in.Supersedes, "superseded")
	}
	for _, e := range resolvedRefines {
		if (e.Kind != core.RefinementSupersedes && e.Kind != core.RefinementContradicts) || e.TargetSeq <= 0 {
			continue
		}
		k := fmt.Sprintf("%s#%d", e.TargetShard, e.TargetSeq)
		if seenSup[k] {
			continue
		}
		seenSup[k] = true
		if imp, err := s.OnRevision(ctx, e.TargetShard, e.TargetSeq); err == nil {
			impacted = append(impacted, imp...)
		}
		if e.Kind == core.RefinementSupersedes {
			fireSup(e.TargetShard, e.TargetSeq, e.Reason)
		}
	}
	return impacted
}

func (s *Service) validateAndAuthorizeRemember(in *RememberInput) (branch, normPath string, err error) {
	if strings.TrimSpace(in.Shard) == "" {
		in.Shard = "default"
	}
	if err := ValidateShardName(in.Shard, false); err != nil {
		return "", "", err
	}
	branch, err = memrepo.NormalizeBranch(in.Branch)
	if err != nil {
		return "", "", err
	}
	if err := appendRememberTriples(in); err != nil {
		return "", "", err
	}
	if in.Text == "" && len(in.Blob) == 0 && strings.TrimSpace(in.ChirpURL) == "" {
		return "", "", errors.New("memory: text, triples, blob, or chirpUrl is required")
	}
	if strings.TrimSpace(in.Path) != "" {
		normPath, err = memrepo.NormalizePath(in.Path)
		if err != nil {
			return "", "", err
		}
	}
	writePrincipal := ownerPrincipal()
	if in.Principal != nil && in.Principal.ID != "" {
		writePrincipal = *in.Principal
	}
	if dec, aErr := s.AuthorizeAction(writePrincipal, "write", policy.Resource{
		Type:  "Fragment",
		ID:    in.Shard + "#new",
		Level: int64(in.Level),
		Shard: in.Shard,
		Class: in.Class,
	}); aErr != nil || !dec.Allow {
		if aErr != nil {
			return "", "", fmt.Errorf("memory: cedar write policy error: %w", aErr)
		}
		return "", "", fmt.Errorf("memory: cedar policy denied write to shard %q (level %d > principal level %d)", in.Shard, in.Level, writePrincipal.Level)
	}
	return branch, normPath, nil
}

func (s *Service) checkRememberOntologyConsistency(
	ctx context.Context,
	in RememberInput,
	resolvedRefines []core.RefinementEdge,
) error {
	if h := s.currentHooks(); h.CheckRememberConsistency != nil {
		return h.CheckRememberConsistency(ctx, in, resolvedRefines)
	}
	return nil
}

func (s *Service) enforcePremiseLevelFloor(in *RememberInput, resolvedRefines []core.RefinementEdge) error {
	minFloor := in.Level
	derivedFloor := 0
	if in.Supersedes > 0 {
		if tgt, err := s.db.GetFragment(in.Shard, in.Supersedes); err == nil {
			if !in.AllowOperatorReclassify && tgt.Level > minFloor {
				minFloor = tgt.Level
			}
			if tgt.Tainted {
				in.Tainted = true
			}
		}
	}
	for _, e := range resolvedRefines {
		sh := e.TargetShard
		if sh == "" {
			sh = in.Shard
		}
		if e.TargetSeq > 0 {
			if tgt, err := s.db.GetFragment(sh, e.TargetSeq); err == nil {
				isSupersedeOnly := e.Kind == core.RefinementSupersedes && in.AllowOperatorReclassify
				if !isSupersedeOnly && tgt.Level > minFloor {
					minFloor = tgt.Level
				}
				if e.Kind == core.RefinementDerivedFrom && tgt.Level > derivedFloor {
					derivedFloor = tgt.Level
				}
				if tgt.Tainted && e.Kind != core.RefinementContradicts {
					in.Tainted = true
				}
			}
		}
	}
	for _, pr := range in.PremiseRefs {
		sh := strings.TrimSpace(pr.Shard)
		if sh == "" {
			sh = in.Shard
		}
		if pr.Seq > 0 {
			if tgt, err := s.db.GetFragment(sh, pr.Seq); err == nil {
				if tgt.Level > minFloor {
					minFloor = tgt.Level
				}
				if tgt.Level > derivedFloor {
					derivedFloor = tgt.Level
				}
				if tgt.Tainted {
					in.Tainted = true
				}
			}
		}
	}
	if in.AllowOperatorReclassify && derivedFloor > in.Level {
		return fmt.Errorf("cannot lower access below source note level (L%d) — change the linked source note's access first", derivedFloor)
	}
	if minFloor <= in.Level {
		return nil
	}
	in.Level = minFloor
	writePrincipal := ownerPrincipal()
	if in.Principal != nil && in.Principal.ID != "" {
		writePrincipal = *in.Principal
	}
	if dec, aErr := s.AuthorizeAction(writePrincipal, "write", policy.Resource{
		Type:  "Fragment",
		ID:    in.Shard + "#new",
		Level: int64(in.Level),
		Shard: in.Shard,
		Class: in.Class,
	}); aErr != nil || !dec.Allow {
		if aErr != nil {
			return fmt.Errorf("memory: cedar write policy error at premise floor %d: %w", in.Level, aErr)
		}
		return fmt.Errorf("memory: premise level floor %d exceeds principal write clearance %d", in.Level, writePrincipal.Level)
	}
	return nil
}

// ReclassifyFragmentOperator appends a new operator-authorized revision of (shard, seq) at newLevel
// (0 = Shareable, 25 = My AI Apps, 80 = Only Me), preserving derived-premise level floors so a derived
// note can never be downgraded below an active higher-clearance premise.
func (s *Service) ReclassifyFragmentOperator(ctx context.Context, shard string, seq int64, newLevel int) (*RememberResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("memory: service unavailable")
	}
	if newLevel < 0 || newLevel > 100 {
		return nil, fmt.Errorf("memory: invalid access level %d (must be 0..100)", newLevel)
	}
	if err := ValidateShardName(shard, false); err != nil {
		return nil, err
	}
	rec, err := s.db.GetFragment(shard, seq)
	if err != nil {
		return nil, fmt.Errorf("memory: fragment %s#%d not found: %w", shard, seq, err)
	}
	if rec.Forgotten {
		return nil, fmt.Errorf("memory: fragment %s#%d is forgotten", shard, seq)
	}
	var rawPlain string
	if rec.LatticeEpoch > 0 {
		p, ok := s.OpenLocalFragmentPreview(ctx, rec)
		if !ok || strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("memory: could not decrypt fragment %s#%d for reclassification", shard, seq)
		}
		rawPlain = p
	} else {
		rawPlain = string(rec.Data)
	}
	_, _, refines, projectedPlain := s.InspectDashboardFragmentClaims(rec, rawPlain)
	text := strings.TrimSpace(projectedPlain)
	if text == "" {
		text = strings.TrimSpace(rawPlain)
	}
	if text == "" {
		return nil, fmt.Errorf("memory: fragment %s#%d has no active text to reclassify", shard, seq)
	}

	var keepDerived []core.RefinementEdge
	for _, e := range refines {
		if e.Kind != core.RefinementDerivedFrom {
			continue
		}
		tSh := e.TargetShard
		if tSh == "" {
			tSh = shard
		}
		if e.TargetSeq > 0 {
			if parent, gErr := s.db.GetFragment(tSh, e.TargetSeq); gErr == nil && !parent.Forgotten && parent.Level > newLevel {
				return nil, fmt.Errorf("cannot lower access below linked source note %s#%d (L%d) — change the source note's access first", tSh, e.TargetSeq, parent.Level)
			}
		}
		keepDerived = append(keepDerived, e)
	}

	p := ownerPrincipal()
	res, err := s.Remember(ctx, RememberInput{
		Shard:                   shard,
		Path:                    rec.Path,
		MediaType:               rec.MediaType,
		Text:                    text,
		Level:                   newLevel,
		Class:                   rec.Class,
		BorgGroup:               rec.BorgGroup,
		Refines:                 keepDerived,
		Principal:               &p,
		Supersedes:              seq,
		Tainted:                 rec.Tainted,
		Distilled:               rec.Distilled,
		AllowOperatorReclassify: true,
		CommitMessage:           fmt.Sprintf("change access scope L%d -> L%d", rec.Level, newLevel),
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (s *Service) buildRememberTxParams(ctx context.Context, in RememberInput, branch, normPath string, resolvedRefines []core.RefinementEdge) (rememberTxParams, error) {
	src := in.Source
	if src == "" {
		src = "agent"
	}
	class := in.Class
	if class == "" {
		class = "general"
	}
	useCLKA := !in.Public && in.BorgGroup == "" && !IsSystemShard(in.Shard)
	isEncrypted := in.BorgGroup != "" || useCLKA

	if err := s.checkRememberOntologyConsistency(ctx, in, resolvedRefines); err != nil {
		return rememberTxParams{}, err
	}

	modelID := s.modelID.Provider + "/" + s.modelID.Release
	if override := strings.TrimSpace(in.ModelIDOverride); override != "" {
		if len(override) > 128 {
			override = override[:128]
		}
		modelID = override
	}
	signerPubHex, signerEpoch := s.activeSignerIdentity(ctx)
	if signerPubHex == "" {
		return rememberTxParams{}, errors.New("memory: signing public key unavailable for provenance")
	}
	now := time.Now().Unix()
	prov := core.Provenance{
		Source:      src,
		Time:        now,
		ModelID:     modelID,
		Modality:    in.Modality,
		Refines:     resolvedRefines,
		CodePins:    in.CodePins,
		SignerPub:   signerPubHex,
		SignerEpoch: signerEpoch,
	}

	mediaType := strings.TrimSpace(in.MediaType)
	data, contentSHA, chirpURL, err := s.prepareRememberPayload(in, normPath, isEncrypted)
	if err != nil {
		return rememberTxParams{}, err
	}

	sigBytes, err := s.port.SignDigest(ctx, core.ProvenanceDigest(data, prov))
	if err != nil {
		return rememberTxParams{}, fmt.Errorf("memory: sign provenance: %w", err)
	}
	prov.Signature = sigBytes
	hdp := core.ComputeHDPV2(data, prov)
	hdpHex := core.ToHex(hdp)

	rec := store.FragmentRecord{
		Shard:         in.Shard,
		HDP:           hdpHex,
		Data:          data,
		Provenance:    core.SerializeProvenance(prov),
		Level:         in.Level,
		Class:         class,
		Public:        !isEncrypted,
		Supersedes:    in.Supersedes,
		Tainted:       in.Tainted,
		CreatedAt:     now,
		Path:          normPath,
		MediaType:     mediaType,
		ChirpURL:      chirpURL,
		ContentSHA256: hex.EncodeToString(contentSHA),
	}
	if err := s.sealRememberFragment(ctx, in, hdp, data, useCLKA, &rec); err != nil {
		return rememberTxParams{}, err
	}
	dataHashHex := hex.EncodeToString(core.SHA256(data))
	if len(contentSHA) == 32 {
		dataHashHex = hex.EncodeToString(contentSHA)
	}
	var atomicClaims []core.AtomicClaim
	if !IsSystemShard(in.Shard) && len(in.Blob) == 0 && len(data) > 0 {
		if len(in.Claims) > 0 {
			explicit := make([]core.ExplicitClaimInput, len(in.Claims))
			for i, cs := range in.Claims {
				explicit[i] = core.ExplicitClaimInput{Text: cs.Text, Literal: cs.Literal, Assertion: cs.Assertion}
			}
			atomicClaims = populateCompiledAssertions(core.BuildExplicitAtomicClaims(string(data), explicit))
		} else {
			atomicClaims = populateCompiledAssertions(core.SegmentAtomicClaims(string(data)))
		}
	}

	mpe, mErr := buildCommittedFragmentMPE(fragmentMPESpec{
		shard:       in.Shard,
		hdpHex:      hdpHex,
		hdpBytes:    hdp,
		prov:        prov,
		level:       in.Level,
		class:       class,
		relPath:     normPath,
		mediaType:   mediaType,
		chirpURL:    rec.ChirpURL,
		dataHashHex: dataHashHex,
		claims:      atomicClaims,
		encrypted:   isEncrypted,
		data:        data,
	})
	if mErr != nil || mpe == nil {
		return rememberTxParams{}, fmt.Errorf("memory: build L1 MPE commitment: %w", mErr)
	}
	rec.MPERoot = mpe.RootHex
	rec.Distilled = in.Distilled
	rec.RecordClass = core.RecordClassNote
	rec.SessionID = strings.TrimSpace(in.SessionID)
	if len(in.DerivedFromIDs) > 0 {
		rec.DerivedFromIDs = append([]string(nil), in.DerivedFromIDs...)
	} else if rec.SessionID != "" && s.db != nil {
		if sessTraces, tErr := s.db.ListSessionTraces(in.Shard, rec.SessionID, 8); tErr == nil && len(sessTraces) > 0 {
			tip := sessTraces[len(sessTraces)-1]
			if tip.TraceID != "" {
				rec.DerivedFromIDs = []string{tip.TraceID}
			}
		}
	}
	if in.Extra != nil && strings.TrimSpace(in.Extra["ontologyId"]) != "" {
		rec.OntologyID = strings.ToLower(strings.TrimSpace(in.Extra["ontologyId"]))
	}
	populateRememberTriplesJSON(in, isEncrypted, &rec)

	genPub, genID, preBuiltBlob, err := s.prepareRememberRepoMeta(ctx, in, normPath, data, rec)
	if err != nil {
		return rememberTxParams{}, err
	}

	policyHashHex := ""
	if pc := s.PolicyCommit(); pc != nil {
		policyHashHex = pc.Hash
	}
	return rememberTxParams{
		in: in, branch: branch, normPath: normPath, mediaType: mediaType,
		commitMsg: strings.TrimSpace(in.CommitMessage), isEncrypted: isEncrypted, now: now,
		data: data, contentSHA: contentSHA, prov: prov, hdp: hdp, hdpHex: hdpHex,
		mpeRootBytes: mpe.Root, rec: rec,
		preBuiltBlob: preBuiltBlob, genPub: genPub, genID: genID,
		authorPubHex: s.commitAuthorPubHex(ctx), policyHashHex: policyHashHex, ontologyHashHex: s.OntologyHead(),
		claims: atomicClaims,
	}, nil
}

// Remember commits a provenance-signed fragment (text, semantic triples, or volumetric blob) into a
// Memory Repo with private-by-default CLKA encryption, cryptographic Knowledge DAG refinement edges,
// an atomic Git/Metanet CommitObject + Merkle Automaton TransitionRecord + unified core.ComputeLeaf,
// and optional immediate BSV NektarAnchor.Append().
func (s *Service) Remember(ctx context.Context, in RememberInput) (*RememberResult, error) {
	prep, err := s.prepareRememberItem(ctx, in)
	if err != nil {
		return nil, err
	}
	out, txErr := s.coalescePersistRemember(ctx, prep.in.Shard, prep.txParams)
	if txErr != nil {
		return nil, txErr
	}
	return s.finalizeRememberOutcome(ctx, prep, out, false, false)
}
