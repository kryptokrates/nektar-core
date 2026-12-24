package memengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
	"strings"
	"time"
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
	Domain                  string                  `json:"domain,omitempty"`       // CLKA domain scope (defaults to "default")
	UseGGM                  bool                    `json:"useGgm,omitempty"`       // deprecated: GGM v4 is now the default unless LegacyV3CLKA is true
	LegacyV3CLKA            bool                    `json:"legacyV3Clka,omitempty"` // explicit opt-in to legacy SchemeV3 CLKA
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

func expandRememberClaimSpecs(in *RememberInput) error {
	if len(in.Claims) == 0 {
		return nil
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
			if len(in.Refines) >= 32 {
				return errors.New("memory: too many refinement premises (maximum 32 per fragment)")
			}
			in.Refines = append(in.Refines, prem)
		}
	}
	if strings.TrimSpace(in.Text) == "" && len(claimTexts) > 0 {
		in.Text = strings.Join(claimTexts, "\n")
	}
	return nil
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
	if err := expandRememberClaimSpecs(in); err != nil {
		return err
	}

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

func (s *Service) computePrivateContentDigest(ctx context.Context, shard string, epoch uint64, level int, plaintext []byte) (string, error) {
	if s == nil || s.lattice == nil {
		return "", errors.New("memory: lattice manager required for private tier content HMAC")
	}
	macHex, err := s.lattice.ComputeTierContentHMAC(ctx, shard, epoch, level, plaintext)
	if err != nil {
		return "", fmt.Errorf("memory: compute private tier content HMAC: %w", err)
	}
	if len(macHex) != 64 {
		return "", errors.New("memory: invalid private tier content HMAC length")
	}
	return macHex, nil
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
	if !in.LegacyV3CLKA {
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
		var (
			env *lattice.SealedEnvelope
			ck  [32]byte
			err error
		)
		if !in.LegacyV3CLKA {
			dom := strings.TrimSpace(in.Domain)
			if dom == "" {
				dom = lattice.DefaultDomain
			}
			env, ck, err = s.lattice.SealFragmentGGM(ctx, lattice.GGMSealInput{
				Shard:       in.Shard,
				Level:       in.Level,
				Domain:      dom,
				SealContext: sctx,
				ContentID:   fileSum,
				Plaintext:   in.TreeFileBytes,
			})
		} else {
			env, ck, err = s.lattice.SealFragmentWithContext(ctx, in.Shard, in.Level, rec.Class, sctx, fileSum, in.TreeFileBytes)
		}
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
		privDigest, err := s.computePrivateContentDigest(ctx, in.Shard, env.Epoch, in.Level, in.TreeFileBytes)
		if err != nil {
			return nil, err
		}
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
