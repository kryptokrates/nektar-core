package memengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
	"strings"
)

// RecallInput specifies a shard/repo recall query (omit Shard/Repo to search across all non-system repos).
// Optionally pass Branch or AtCommit (commit hash/prefix or tag name) for epistemic time-travel recall,
// or Clearance for strict offline CLKA cryptographic lattice decryption.
type RecallInput struct {
	Memory                   string             `json:"memory,omitempty"`   // canonical memory name
	Shard                    string             `json:"shard,omitempty"`    // backward-compatible alias for Memory
	Repo                     string             `json:"repo,omitempty"`     // backward-compatible alias for Memory
	Branch                   string             `json:"branch,omitempty"`   // optional branch (defaults to main)
	AtCommit                 string             `json:"atCommit,omitempty"` // optional historical commit SHA/prefix or tag for time-travel recall
	Query                    string             `json:"query,omitempty"`
	Principal                policy.Principal   `json:"principal"`
	Clearance                *lattice.Clearance `json:"clearance,omitempty"`
	CallerPub                string             `json:"callerPub,omitempty"`
	Action                   string             `json:"-"` // internal Cedar action ("read" default, or "disclose")
	DisallowBorg             bool               `json:"-"` // internal: when true, Borg-encrypted fragments are skipped
	DisallowPrivate          bool               `json:"-"` // internal: when true, CLKA-encrypted fragments are skipped
	ExcludeShardPrefixes     []string           `json:"-"` // internal: skip matching shard prefixes before scanning in RecallAllShards
	AllowShard               func(string) bool  `json:"-"` // internal: per-caller Space filter (DockGrant); nil allows all
	HidePaused               bool               `json:"-"` // internal: hide paused/archived Spaces and paused notes (AI-app callers)
	IncludeCode              bool               `json:"includeCode,omitempty"`
	IncludeSuperseded        bool               `json:"includeSuperseded,omitempty"`
	VerifySPV                bool               `json:"verifySpv,omitempty"`
	AllowUnanchoredDraft     bool               `json:"allowUnanchoredDraft,omitempty"` // explicit opt-in to inspect unanchored BatchN<0 staging drafts
	DeterministicLexicalOnly bool               `json:"deterministicLexicalOnly,omitempty"`
	Limit                    int                `json:"limit,omitempty"`
	AllowMarketFallback      bool               `json:"allowMarketFallback,omitempty"` // opt-in per_query 402 fallback on local recall miss
	MaxFallbackSats          uint64             `json:"maxFallbackSats,omitempty"`     // optional satoshi cap for per_query fallback
}

// RecalledFragment is one authorized, decrypted, optionally SPV-verified fragment.
type RecalledFragment struct {
	Shard          string                  `json:"shard"`
	Seq            int64                   `json:"seq"`
	AORGKind       core.AORGKind           `json:"aorgKind,omitempty"`
	Claims         []RecalledClaim         `json:"claims,omitempty"`
	Path           string                  `json:"path,omitempty"`
	CommitHash     string                  `json:"commitHash,omitempty"`
	TransitionHash string                  `json:"transitionHash,omitempty"`
	Text           string                  `json:"text"`
	HDP            string                  `json:"hdp"`
	Leaf           string                  `json:"leaf"`
	Level          int                     `json:"level"`
	Class          string                  `json:"class"`
	Public         bool                    `json:"public,omitempty"`
	LatticeEpoch   uint64                  `json:"latticeEpoch,omitempty"`
	BorgGroup      string                  `json:"borgGroup,omitempty"`
	BorgEpoch      int64                   `json:"borgEpoch,omitempty"`
	Modality       *core.Modality          `json:"modality,omitempty"`
	Refines        []core.RefinementEdge   `json:"refines,omitempty"`
	CodePins       []core.CodePinRef       `json:"codePins,omitempty"`
	AnchorTxID     string                  `json:"anchorTxid,omitempty"`
	AnchorState    string                  `json:"anchorState,omitempty"`
	Tainted        bool                    `json:"tainted,omitempty"`
	OriginTier     string                  `json:"originTier,omitempty"` // self | purchased | imported_capsule | external
	Distilled      bool                    `json:"distilled,omitempty"`
	OntologyID     string                  `json:"ontologyId,omitempty"`
	Score          float64                 `json:"score,omitempty"`
	VectorScore    float64                 `json:"vectorScore,omitempty"`
	MatchMode      string                  `json:"matchMode,omitempty"`
	SPV            *contracts.VerifyResult `json:"spv,omitempty"`
	CreatedAt      int64                   `json:"createdAt"`
}

type openPlaintextOpts struct {
	principal       policy.Principal
	callerPub       string
	clearance       *lattice.Clearance
	keyRing         *lattice.KeyRing
	disallowBorg    bool
	disallowPrivate bool
}

func (s *Service) openLatticeEnvelope(ctx context.Context, env *lattice.SealedEnvelope, opts openPlaintextOpts) ([]byte, error) {
	switch {
	case opts.keyRing != nil:
		var manifests map[string]*lattice.Manifest
		if s.lattice != nil {
			if man, err := s.lattice.BuildManifestGGM(ctx, env.Shard, env.Epoch); err == nil && man != nil {
				manifests = map[string]*lattice.Manifest{
					lattice.ManifestEpochKey(env.Shard, env.Epoch): man,
					env.Shard: man,
				}
			}
		}
		plain, ok, err := lattice.OpenWithKeyRing(env, opts.keyRing, manifests)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, lattice.ErrUpwardTraversal
		}
		return plain, nil
	case opts.clearance != nil:
		var man *lattice.Manifest
		if s.lattice != nil {
			man, _ = s.lattice.BuildManifest(ctx, env.Shard, env.Epoch)
		}
		return lattice.OpenWithClearance(env, opts.clearance, man)
	case s.lattice != nil:
		if env.Scheme == lattice.SchemeV4GGM {
			if !isOperatorPrincipal(opts.principal) && int64(env.Level) > opts.principal.Level {
				return nil, fmt.Errorf("%w: principal level %d < fragment level %d", lattice.ErrUpwardTraversal, opts.principal.Level, env.Level)
			}
			return s.lattice.OpenFragmentGGMForOwner(ctx, env)
		}
		return s.lattice.OpenFragmentForPrincipal(ctx, env, int(opts.principal.Level))
	default:
		return nil, fmt.Errorf("memory: lattice manager unavailable")
	}
}

func verifyContentSHA256(data []byte, wantHex string) bool {
	clean := strings.TrimSpace(wantHex)
	if len(clean) != 64 {
		return false
	}
	sum := sha256.Sum256(data)
	return strings.EqualFold(hex.EncodeToString(sum[:]), clean)
}

// openFragmentPlaintext decrypts a Borg- or CLKA-encrypted fragment (or returns public plaintext)
// and cryptographically verifies core.VerifyHDP(plaintext, r.Provenance, hdpBytes). Fails closed on any error.
func (s *Service) openFragmentPlaintext(ctx context.Context, r store.FragmentRecord, opts openPlaintextOpts) ([]byte, bool) {
	if r.Forgotten {
		return nil, false
	}
	hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(r.HDP))
	if hErr != nil || len(hdpBytes) != 32 {
		return nil, false
	}
	var plaintext []byte
	switch {
	case r.BorgGroup != "":
		if opts.disallowBorg || opts.callerPub == "" || len(r.KeyedMeta) == 0 {
			return nil, false
		}
		var env bstack.SealedEnvelope
		if err := json.Unmarshal(r.KeyedMeta, &env); err != nil {
			return nil, false
		}
		epochSym, _, err := s.groups.AuthorizeEpochKey(ctx, r.BorgGroup, opts.callerPub, "read", r.BorgEpoch)
		if err != nil {
			return nil, false
		}
		opened, err := bstack.OpenWithEpoch(&env, epochSym)
		core.Zero32Array(&epochSym)
		if err != nil {
			return nil, false
		}
		plaintext = opened
	case r.LatticeEpoch > 0:
		if opts.disallowPrivate || len(r.KeyedMeta) == 0 {
			return nil, false
		}
		var env lattice.SealedEnvelope
		if err := json.Unmarshal(r.KeyedMeta, &env); err != nil {
			return nil, false
		}
		opened, err := s.openLatticeEnvelope(ctx, &env, opts)
		if err != nil {
			return nil, false
		}
		plaintext = opened
	default:
		plaintext = r.Data
		if len(plaintext) == 0 && r.Public && r.Level == 0 {
			plaintext = r.Ciphertext
		}
	}

	if len(r.Provenance) == 0 || !core.VerifyHDP(plaintext, r.Provenance, hdpBytes) {
		return nil, false
	}
	if prov, pErr := core.ParseProvenance(r.Provenance); pErr != nil || !s.IsKeyValidAt(prov.SignerPub, prov.Time) {
		return nil, false
	}
	return plaintext, true
}

// OpenLocalFragmentPreview ephemerally decrypts a local CLKA-encrypted fragment for the
// authenticated operator dashboard timeline (never opening BorgGroup secrets, enforcing leaf & SPV Verify-Before-Decrypt on anchored batches).
func (s *Service) OpenLocalFragmentPreview(ctx context.Context, r store.FragmentRecord) (string, bool) {
	if s == nil || r.Forgotten || r.BorgGroup != "" {
		return "", false
	}
	if !verifyStoredFragmentLeaf(r) {
		return "", false
	}
	if r.BatchN >= 0 {
		st := &recallBuildState{
			allowUnanchoredDraft: true,
			spvMemos:             make(map[recallBatchKey]*contracts.AnchorBatchMemo),
		}
		if _, okSPV := s.verifyRecallRecordSPV(ctx, r, st); !okSPV {
			return "", false
		}
	}
	if r.LatticeEpoch == 0 {
		if len(r.Data) == 0 || len(r.Provenance) == 0 {
			return "", false
		}
		hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(r.HDP))
		if hErr != nil || len(hdpBytes) != 32 || !core.VerifyHDP(r.Data, r.Provenance, hdpBytes) {
			return "", false
		}
		return string(r.Data), true
	}
	plain, ok := s.openFragmentPlaintext(ctx, r, openPlaintextOpts{
		disallowBorg: true,
		principal:    policy.Principal{Type: "Agent", ID: "owner", Level: 100},
		callerPub:    s.port.IdentityPubHex(),
	})
	if !ok {
		return "", false
	}
	return string(plain), true
}

// OpenBlobAuthorized ephemerally decrypts an authorized CLKA BlobObject (or returns public blob bytes)
// for principal while never persisting plaintext to disk/SQLite/CHIRP. BorgGroup secrets require explicit group access.
func (s *Service) OpenBlobAuthorized(ctx context.Context, b memrepo.BlobObject, principal policy.Principal, disallowBorg bool) ([]byte, bool) {
	if principal.ID == "" {
		principal = ownerPrincipal()
	}
	return s.openBlobPlaintext(ctx, b, openPlaintextOpts{
		principal:    principal,
		disallowBorg: disallowBorg,
	})
}

func (s *Service) openUnencryptedBlob(b memrepo.BlobObject) ([]byte, bool) {
	if len(b.Inline) > 0 {
		if !verifyContentSHA256(b.Inline, b.ContentSHA256) {
			return nil, false
		}
		return b.Inline, true
	}
	if b.ChirpURL == "" || s.objects == nil {
		return nil, false
	}
	resolved, rErr := bstack.ResolveChirp(s.objects, b.ChirpURL)
	if rErr != nil || !verifyContentSHA256(resolved, b.ContentSHA256) {
		return nil, false
	}
	return resolved, true
}

func (s *Service) openEncryptedBlob(ctx context.Context, b memrepo.BlobObject, opts openPlaintextOpts) ([]byte, bool) {
	if len(b.KeyedMeta) == 0 {
		return nil, false
	}
	switch {
	case b.BorgGroup != "":
		if opts.disallowBorg || opts.callerPub == "" {
			return nil, false
		}
		var env bstack.SealedEnvelope
		if jErr := json.Unmarshal(b.KeyedMeta, &env); jErr != nil || env.GroupID != b.BorgGroup || env.Epoch != b.BorgEpoch {
			return nil, false
		}
		epochSym, _, kErr := s.groups.AuthorizeEpochKey(ctx, b.BorgGroup, opts.callerPub, "read", b.BorgEpoch)
		if kErr != nil {
			return nil, false
		}
		opened, oErr := bstack.OpenWithEpoch(&env, epochSym)
		core.Zero32Array(&epochSym)
		return opened, oErr == nil
	case b.LatticeEpoch > 0:
		if opts.disallowPrivate {
			return nil, false
		}
		var env lattice.SealedEnvelope
		if jErr := json.Unmarshal(b.KeyedMeta, &env); jErr != nil || env.Epoch != b.LatticeEpoch {
			return nil, false
		}
		opened, oErr := s.openLatticeEnvelope(ctx, &env, opts)
		return opened, oErr == nil
	default:
		return nil, false
	}
}

func (s *Service) verifyEncryptedBlobDigest(ctx context.Context, b memrepo.BlobObject, opened []byte) bool {
	if b.ContentSHA256 == "" || verifyContentSHA256(opened, b.ContentSHA256) {
		return true
	}
	if b.BorgGroup != "" && len(b.KeyedMeta) > 0 {
		return strings.EqualFold(computeBorgBlobContentMAC(b.KeyedMeta, opened), b.ContentSHA256)
	}
	if b.LatticeEpoch > 0 && len(b.KeyedMeta) > 0 {
		var env lattice.SealedEnvelope
		if json.Unmarshal(b.KeyedMeta, &env) == nil && env.Shard != "" {
			macHex, err := s.computePrivateContentDigest(ctx, env.Shard, b.LatticeEpoch, env.Level, opened)
			return err == nil && strings.EqualFold(macHex, b.ContentSHA256)
		}
	}
	return false
}

// openBlobPlaintext decrypts an encrypted BlobObject (BorgGroup or CLKA) ephemerally in memory
// and verifies ContentSHA256 (or tier-keyed content HMAC). Never writes plaintext to disk/SQLite/CHIRP.
func (s *Service) openBlobPlaintext(ctx context.Context, b memrepo.BlobObject, opts openPlaintextOpts) ([]byte, bool) {
	if b.Forgotten {
		return nil, false
	}
	if !b.Encrypted {
		return s.openUnencryptedBlob(b)
	}
	opened, ok := s.openEncryptedBlob(ctx, b, opts)
	if !ok || !s.verifyEncryptedBlobDigest(ctx, b, opened) {
		return nil, false
	}
	return opened, true
}

type recallBatchKey struct {
	shard string
	n     int64
}

type verifiedRecallBatch struct {
	vr     *contracts.VerifyResult
	leaves []string // hex leaves whose BuildTree root was proven equal to the SPV-verified anchor R_n
}

type recallBuildState struct {
	anchorSettled        map[int64]bool
	verifySPV            bool
	allowUnanchoredDraft bool
	includeSuperseded    bool
	spvMemos             map[recallBatchKey]*contracts.AnchorBatchMemo
	verifiedBatches      map[recallBatchKey]*verifiedRecallBatch
}

func (s *Service) buildRecalledFragment(ctx context.Context, r store.FragmentRecord, text string, st *recallBuildState) RecalledFragment {
	var mod *core.Modality
	var refines []core.RefinementEdge
	var codePins []core.CodePinRef
	var provSource string
	if len(r.Provenance) > 0 {
		if prov, pErr := core.ParseProvenance(r.Provenance); pErr == nil {
			mod = prov.Modality
			refines = prov.Refines
			codePins = prov.CodePins
			provSource = prov.Source
		}
	}
	originTier := classifyOriginTier(r, provSource)
	safeText := text
	if r.Tainted || originTier != "self" {
		safeText = policy.ScanInboundKnowledge(text).SanitizedText
	}
	val := s.EvaluateFragmentValidity(r.Shard, r.Seq)
	recalledClaims := s.buildRecalledClaims(r, []byte(safeText), val)
	projectedText := projectActiveRecalledText(safeText, recalledClaims, val, st != nil && st.includeSuperseded)
	item := RecalledFragment{
		Shard:          r.Shard,
		Seq:            r.Seq,
		AORGKind:       core.ClassifyAORGKind(refines),
		Claims:         recalledClaims,
		Path:           r.Path,
		CommitHash:     r.CommitHash,
		TransitionHash: r.TransitionHash,
		Text:           projectedText,
		HDP:            r.HDP,
		Leaf:           r.Leaf,
		Level:          r.Level,
		Class:          r.Class,
		Public:         r.Public,
		LatticeEpoch:   r.LatticeEpoch,
		BorgGroup:      r.BorgGroup,
		BorgEpoch:      r.BorgEpoch,
		Modality:       mod,
		Refines:        refines,
		CodePins:       codePins,
		AnchorTxID:     r.AnchorTxID,
		Tainted:        r.Tainted,
		OriginTier:     originTier,
		Distilled:      r.Distilled,
		OntologyID:     r.OntologyID,
		CreatedAt:      r.CreatedAt,
	}
	switch {
	case r.BatchN < 0:
		item.AnchorState = "unanchored"
	case st.anchorSettled[r.BatchN]:
		item.AnchorState = "mined"
	default:
		item.AnchorState = "broadcast"
	}
	if st.verifySPV && r.BatchN >= 0 {
		bk := recallBatchKey{shard: r.Shard, n: r.BatchN}
		_, vr, nextMemo, pErr := s.proveWithMemo(ctx, r.Shard, r.Seq, policy.Principal{Type: "Agent", ID: "owner", Level: 100}, st.spvMemos[bk])
		if nextMemo != nil {
			st.spvMemos[bk] = nextMemo
		}
		if pErr == nil && vr != nil {
			item.SPV = vr
			if vr.AnchorState != "" {
				item.AnchorState = vr.AnchorState
			}
		}
	}
	return item
}

func (s *Service) loadRecallIndex(shard string) (anchorSettled map[int64]bool) {
	anchorSettled = make(map[int64]bool)
	if shardAnchors, aErr := s.db.ListAnchorSummaries(shard); aErr == nil {
		for _, a := range shardAnchors {
			anchorSettled[a.N] = a.Settled
		}
	}
	return anchorSettled
}

func (s *Service) normalizeRecallDefaults(in *RecallInput) (policy.Principal, string, string) {
	if in.Shard == "" && strings.TrimSpace(in.Memory) != "" {
		in.Shard = strings.TrimSpace(in.Memory)
	}
	if in.Shard == "" && strings.TrimSpace(in.Repo) != "" {
		in.Shard = strings.TrimSpace(in.Repo)
	}
	if in.Shard == "" {
		in.Shard = "default"
	}
	principal := in.Principal
	if principal.ID == "" {
		principal = policy.Principal{Type: "Agent", ID: "owner", Level: 100}
	}
	action := strings.TrimSpace(in.Action)
	if action == "" {
		action = "read"
	}
	callerPub := in.CallerPub
	if callerPub == "" && !in.DisallowBorg {
		callerPub = s.port.IdentityPubHex()
	}
	return principal, action, callerPub
}

// Recall returns active, Cedar-authorized, CLKA/Borg-decrypted fragments from shard/repo.
// When AtCommit (or a non-main Branch) is specified, performs epistemic time-travel recall
// against the exact immutable TreeObject at that commit/branch.
func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func (s *Service) Recall(ctx context.Context, in RecallInput) ([]RecalledFragment, error) {
	if target := strings.TrimSpace(firstNonEmptyStr(in.Shard, in.Memory, in.Repo)); target != "" {
		if in.AllowShard != nil && !in.AllowShard(target) {
			return nil, nil
		}
	}
	return s.recallUnscoped(ctx, in)
}

func (s *Service) recallUnscoped(ctx context.Context, in RecallInput) ([]RecalledFragment, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	principal, action, callerPub := s.normalizeRecallDefaults(&in)
	if err := ValidateShardName(in.Shard, false); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.AtCommit) != "" || (strings.TrimSpace(in.Branch) != "" && strings.TrimSpace(in.Branch) != "main") {
		return s.recallAtCommit(ctx, in)
	}

	rawRecords, err := s.db.ListFragments(in.Shard)
	if err != nil {
		return nil, err
	}
	allowedBlobs, allowedPathSHA, ancestrySeqs, hasMainTree, _ := s.ActiveBranchFilter(ctx, in.Shard, memrepo.DefaultBranch)
	records := make([]store.FragmentRecord, 0, len(rawRecords))
	if hasMainTree {
		if in.IncludeSuperseded {
			for _, r := range rawRecords {
				if core.NormalizeRecordClass(r.RecordClass) == core.RecordClassTrace {
					continue
				}
				if len(ancestrySeqs) > 0 && !ancestrySeqs[r.Seq] {
					continue
				}
				records = append(records, r)
			}
		} else {
			// Match each active TreeEntry on main to its latest corresponding fragment (preferring ancestry seqs),
			// preventing unmerged side-branch fragments from leaking into main recall.
			bestByBlob := make(map[string]store.FragmentRecord, len(allowedBlobs))
			bestByPathSHA := make(map[string]store.FragmentRecord, len(allowedPathSHA))
			for _, r := range rawRecords {
				if core.NormalizeRecordClass(r.RecordClass) == core.RecordClassTrace || r.Forgotten {
					continue
				}
				if r.BlobHash != "" && allowedBlobs[r.BlobHash] {
					prev, ok := bestByBlob[r.BlobHash]
					if !ok || (ancestrySeqs[r.Seq] && !ancestrySeqs[prev.Seq]) || (ancestrySeqs[r.Seq] == ancestrySeqs[prev.Seq] && r.Seq > prev.Seq) {
						bestByBlob[r.BlobHash] = r
					}
					continue
				}
				if r.Path != "" && r.ContentSHA256 != "" {
					k := r.Path + "\x00" + strings.ToLower(r.ContentSHA256)
					if allowedPathSHA[k] {
						prev, ok := bestByPathSHA[k]
						if !ok || (ancestrySeqs[r.Seq] && !ancestrySeqs[prev.Seq]) || (ancestrySeqs[r.Seq] == ancestrySeqs[prev.Seq] && r.Seq > prev.Seq) {
							bestByPathSHA[k] = r
						}
					}
					continue
				}
				// Pathless episode fragments explicitly merged into the target branch ancestry
				// (e.g. capsule imports whose default notes/000001.md collided on merge) remain visible.
				if r.Path == "" && ancestrySeqs[r.Seq] {
					records = append(records, r)
				}
			}
			seenSeq := make(map[int64]bool, len(bestByBlob)+len(records))
			for _, r := range records {
				seenSeq[r.Seq] = true
			}
			for _, r := range bestByBlob {
				if !seenSeq[r.Seq] {
					seenSeq[r.Seq] = true
					records = append(records, r)
				}
			}
			for _, r := range bestByPathSHA {
				if !seenSeq[r.Seq] {
					seenSeq[r.Seq] = true
					records = append(records, r)
				}
			}
			// Preserve deterministic ascending Seq order (same as ListFragments).
			for i := 1; i < len(records); i++ {
				for j := i; j > 0 && records[j].Seq < records[j-1].Seq; j-- {
					records[j], records[j-1] = records[j-1], records[j]
				}
			}
		}
	} else {
		for _, r := range rawRecords {
			if core.NormalizeRecordClass(r.RecordClass) == core.RecordClassTrace {
				continue
			}
			records = append(records, r)
		}
	}
	superseded := s.CollectSupersededSeqs(in.Shard)
	if hasMainTree && len(ancestrySeqs) > 0 && len(superseded) > 0 {
		// Ignore supersedes edges authored on unmerged side branches so they never hide active main fragments.
		filteredSup := make(map[int64]int64, len(superseded))
		for targetSeq, supSeq := range superseded {
			if supSeq < 0 || ancestrySeqs[supSeq] {
				filteredSup[targetSeq] = supSeq
			}
		}
		superseded = filteredSup
	}

	s.mu.RLock()
	polText := s.policyText
	s.mu.RUnlock()

	qLower := strings.ToLower(strings.TrimSpace(in.Query))
	anchorSettled := s.loadRecallIndex(in.Shard)
	buildState := &recallBuildState{
		anchorSettled:        anchorSettled,
		verifySPV:            in.VerifySPV,
		allowUnanchoredDraft: in.AllowUnanchoredDraft,
		includeSuperseded:    in.IncludeSuperseded,
		spvMemos:             make(map[recallBatchKey]*contracts.AnchorBatchMemo),
		verifiedBatches:      make(map[recallBatchKey]*verifiedRecallBatch),
	}
	openOpts := openPlaintextOpts{
		principal:       principal,
		callerPub:       callerPub,
		clearance:       in.Clearance,
		disallowBorg:    in.DisallowBorg,
		disallowPrivate: in.DisallowPrivate,
	}

	if qLower != "" {
		return s.recallKeywordQuery(ctx, in, recallQueryCtx{
			principal:  principal,
			action:     action,
			polText:    polText,
			qLower:     qLower,
			records:    records,
			superseded: superseded,
			buildState: buildState,
			openOpts:   openOpts,
		}), nil
	}

	var out []RecalledFragment
	for i, r := range records {
		if i&31 == 0 && ctx.Err() != nil {
			return out, ctx.Err()
		}
		if r.Forgotten || (!in.IncludeSuperseded && (superseded[r.Seq] != 0 || r.Class == "retraction")) {
			continue
		}
		if !s.authorizeRecallRecord(polText, principal, action, r) {
			s.logAccessEvent(ctx, action, r.Shard, r.Seq, principal, false)
			continue
		}
		if !verifyStoredFragmentLeaf(r) {
			continue
		}
		var preSPV *contracts.VerifyResult
		if r.BatchN < 0 {
			if !in.AllowUnanchoredDraft {
				continue
			}
		} else {
			// Paper §6 & §13 Verify-Before-Decrypt: anchored fragments MUST pass VerifyFragment SPV before decryption.
			var okSPV bool
			preSPV, okSPV = s.verifyRecallRecordSPV(ctx, r, buildState)
			if !okSPV {
				continue
			}
		}
		plaintext, ok := s.openFragmentPlaintext(ctx, r, openOpts)
		if !ok {
			continue
		}
		noSPV := *buildState
		noSPV.verifySPV = false
		item := s.buildRecalledFragment(ctx, r, string(plaintext), &noSPV)
		if preSPV != nil {
			item.SPV = preSPV
			if preSPV.AnchorState != "" {
				item.AnchorState = preSPV.AnchorState
			}
		}
		out = append(out, item)
		s.logAccessEvent(ctx, action, r.Shard, r.Seq, principal, true)
		if in.Limit > 0 && len(out) >= in.Limit {
			break
		}
	}
	return out, nil
}
