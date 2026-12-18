package memengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/store"
)

// RecallInput specifies a shard/repo recall query (omit Shard/Repo to search across all non-system repos).
// Optionally pass Branch or AtCommit (commit hash/prefix or tag name) for epistemic time-travel recall,
// or Clearance for strict offline CLKA cryptographic lattice decryption.
type RecallInput struct {
	Memory              string             `json:"memory,omitempty"`   // canonical memory name
	Shard               string             `json:"shard,omitempty"`    // backward-compatible alias for Memory
	Repo                string             `json:"repo,omitempty"`     // backward-compatible alias for Memory
	Branch              string             `json:"branch,omitempty"`   // optional branch (defaults to main)
	AtCommit            string             `json:"atCommit,omitempty"` // optional historical commit SHA/prefix or tag for time-travel recall
	Query               string             `json:"query,omitempty"`
	Principal           policy.Principal   `json:"principal,omitempty"`
	Clearance           *lattice.Clearance `json:"clearance,omitempty"`
	CallerPub           string             `json:"callerPub,omitempty"`
	Action               string             `json:"-"` // internal Cedar action ("read" default, or "disclose")
	DisallowBorg         bool               `json:"-"` // internal: when true, Borg-encrypted fragments are skipped
	DisallowPrivate      bool               `json:"-"` // internal: when true, CLKA-encrypted fragments are skipped
	ExcludeShardPrefixes []string           `json:"-"` // internal: skip matching shard prefixes before scanning in RecallAllShards
	AllowShard           func(string) bool  `json:"-"` // internal: per-caller Space filter (DockGrant); nil allows all
	HidePaused           bool               `json:"-"` // internal: hide paused/archived Spaces and paused notes (AI-app callers)
	excludeExact         map[string]bool    // internal: exact Space names removed by recallAllShardsFiltered
	IncludeCode          bool               `json:"includeCode,omitempty"`
	IncludeSuperseded    bool               `json:"includeSuperseded,omitempty"`
	VerifySPV                bool               `json:"verifySpv,omitempty"`
	AllowUnanchoredDraft     bool               `json:"allowUnanchoredDraft,omitempty"` // explicit opt-in to inspect unanchored BatchN<0 staging drafts
	DeterministicLexicalOnly bool               `json:"deterministicLexicalOnly,omitempty"`
	Limit                    int                `json:"limit,omitempty"`
	AllowMarketFallback bool               `json:"allowMarketFallback,omitempty"` // opt-in per_query 402 fallback on local recall miss
	MaxFallbackSats     uint64             `json:"maxFallbackSats,omitempty"`     // optional satoshi cap for per_query fallback
}

// RecalledFragment is one authorized, decrypted, optionally SPV-verified fragment.
type RecalledFragment struct {
	Shard            string                   `json:"shard"`
	Seq              int64                    `json:"seq"`
	AORGKind         core.AORGKind            `json:"aorgKind,omitempty"`
	Claims           []RecalledClaim          `json:"claims,omitempty"`
	Path             string                   `json:"path,omitempty"`
	CommitHash       string                   `json:"commitHash,omitempty"`
	TransitionHash   string                   `json:"transitionHash,omitempty"`
	Text             string                   `json:"text"`
	HDP              string                   `json:"hdp"`
	Leaf             string                   `json:"leaf"`
	Level            int                      `json:"level"`
	Class            string                   `json:"class"`
	Public           bool                     `json:"public,omitempty"`
	LatticeEpoch     uint64                   `json:"latticeEpoch,omitempty"`
	BorgGroup        string                   `json:"borgGroup,omitempty"`
	BorgEpoch        int64                    `json:"borgEpoch,omitempty"`
	Modality         *core.Modality           `json:"modality,omitempty"`
	Refines          []core.RefinementEdge   `json:"refines,omitempty"`
	CodePins         []core.CodePinRef       `json:"codePins,omitempty"`
	AnchorTxID       string                  `json:"anchorTxid,omitempty"`
	AnchorState      string                  `json:"anchorState,omitempty"`
	Tainted          bool                    `json:"tainted,omitempty"`
	OriginTier       string                  `json:"originTier,omitempty"` // self | purchased | imported_capsule | external
	Distilled        bool                    `json:"distilled,omitempty"`
	OntologyID       string                  `json:"ontologyId,omitempty"`
	Score            float64                 `json:"score,omitempty"`
	VectorScore      float64                  `json:"vectorScore,omitempty"`
	MatchMode        string                   `json:"matchMode,omitempty"`
	SPV              *contracts.VerifyResult  `json:"spv,omitempty"`
	CreatedAt        int64                    `json:"createdAt"`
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
			if man, err := s.lattice.BuildManifest(ctx, env.Shard, env.Epoch); err == nil && man != nil {
				manifests = map[string]*lattice.Manifest{env.Shard: man}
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
	if wantHex == "" {
		return true
	}
	sum := sha256.Sum256(data)
	return strings.EqualFold(hex.EncodeToString(sum[:]), wantHex)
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
		return string(r.Data), len(r.Data) > 0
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
			return strings.EqualFold(s.computePrivateContentDigest(ctx, env.Shard, b.LatticeEpoch, env.Level, opened), b.ContentSHA256)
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

func (s *Service) loadRecallIndex(shard, query string) (ftsRank map[int64]int, anchorSettled map[int64]bool) {
	if strings.TrimSpace(query) != "" {
		if hits, err := s.db.SearchFTS(shard, query, 200); err == nil && len(hits) > 0 {
			ftsRank = make(map[int64]int, len(hits))
			for idx, h := range hits {
				ftsRank[h.Seq] = idx
			}
		}
	}
	anchorSettled = make(map[int64]bool)
	if shardAnchors, aErr := s.db.ListAnchorSummaries(shard); aErr == nil {
		for _, a := range shardAnchors {
			anchorSettled[a.N] = a.Settled
		}
	}
	return ftsRank, anchorSettled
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
				}
				if r.Path != "" && r.ContentSHA256 != "" {
					k := r.Path + "\x00" + strings.ToLower(r.ContentSHA256)
					if allowedPathSHA[k] {
						prev, ok := bestByPathSHA[k]
						if !ok || (ancestrySeqs[r.Seq] && !ancestrySeqs[prev.Seq]) || (ancestrySeqs[r.Seq] == ancestrySeqs[prev.Seq] && r.Seq > prev.Seq) {
							bestByPathSHA[k] = r
						}
					}
				}
			}
			seenSeq := make(map[int64]bool, len(bestByBlob))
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
			if ancestrySeqs[supSeq] {
				filteredSup[targetSeq] = supSeq
			}
		}
		superseded = filteredSup
	}

	s.mu.RLock()
	polText := s.policyText
	s.mu.RUnlock()

	qLower := strings.ToLower(strings.TrimSpace(in.Query))
	ftsRank, anchorSettled := s.loadRecallIndex(in.Shard, in.Query)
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
			ftsRank:    ftsRank,
			buildState: buildState,
			openOpts:   openOpts,
		}), nil
	}

	var out []RecalledFragment
	for i, r := range records {
		if i&31 == 0 && ctx.Err() != nil {
			return out, ctx.Err()
		}
		if r.Forgotten || (!in.IncludeSuperseded && (superseded[r.Seq] > 0 || r.Class == "retraction")) {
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

// logAccessEvent records access-audit telemetry in memory / LightBSV `blogs`, and persists a signed
// `__access__` vertex on clearance denials (`!allowed`) or when verbose read-auditing is explicitly
// enabled via `NEKTAR_ACCESS_LOG=1` (preventing unbounded SQLite fragment growth on routine reads).
func (s *Service) logAccessEvent(ctx context.Context, action, shard string, seq int64, principal policy.Principal, allowed bool) {
	if s == nil || s.db == nil || s.port == nil || IsSystemShard(shard) {
		return
	}
	accessEnv := strings.TrimSpace(os.Getenv("NEKTAR_ACCESS_LOG"))
	if accessEnv == "0" {
		return
	}
	now := time.Now().UnixNano()
	evPayload := map[string]any{
		"kind":           "access_audit",
		"action":         action,
		"shard":          shard,
		"seq":            seq,
		"principalId":    principal.ID,
		"principalLevel": principal.Level,
		"allowed":        allowed,
		"timestampNs":    now,
	}
	_ = s.EnqueueAuditEvent(ctx, evPayload)
	if allowed && accessEnv != "1" {
		return
	}
	bodyJSON, err := core.CanonicalJSON(evPayload)
	if err != nil {
		return
	}
	signerPub, signerEpoch := s.activeSignerIdentity(ctx)
	if signerPub == "" {
		return
	}
	nowSec := now / 1e9
	prov := core.Provenance{
		Source:      "access_audit",
		Time:        nowSec,
		ModelID:     s.modelID.Provider + "/" + s.modelID.Release,
		SignerPub:   signerPub,
		SignerEpoch: signerEpoch,
	}
	sigBytes, sErr := s.port.SignDigest(ctx, core.ProvenanceDigest(bodyJSON, prov))
	if sErr != nil {
		return
	}
	prov.Signature = sigBytes
	provBytes := core.SerializeProvenance(prov)
	hdp := core.ComputeHDPV2(bodyJSON, prov)
	hdpHex := core.ToHex(hdp)
	mpe, mErr := buildCommittedFragmentMPE(fragmentMPESpec{
		shard:       AccessLogShard,
		hdpHex:      hdpHex,
		prov:        prov,
		level:       0,
		class:       "access_audit",
		dataHashHex: core.ToHex(core.SHA256(bodyJSON)),
	})
	if mErr != nil || mpe == nil {
		return
	}
	leaf := core.ComputeLeaf(core.Fragment{
		Data:       bodyJSON,
		Provenance: prov,
		HDP:        hdp,
		MPERoot:    mpe.Root,
	})
	if _, dedup, aErr := s.db.AppendFragment(store.FragmentRecord{
		Shard:      AccessLogShard,
		HDP:        hdpHex,
		Leaf:       core.ToHex(leaf),
		MPERoot:    mpe.RootHex,
		Data:       bodyJSON,
		Provenance: provBytes,
		Class:      "access_audit",
		Public:     true,
		BatchN:     -1,
		LeafIndex:  -1,
		CreatedAt:  nowSec,
	}); aErr == nil && !dedup {
		s.notifyRemember(AccessLogShard)
	}
}

type cachedVerifiedRecallBatch struct {
	vb        *verifiedRecallBatch
	rejected  bool
	expiresAt time.Time
}

const (
	spvRecallBatchCacheTTL    = 15 * time.Second
	spvRecallBatchRejectTTL   = 5 * time.Second
)

func (s *Service) lookupSharedVerifiedBatch(cacheKey string) (*verifiedRecallBatch, bool) {
	s.spvBatchCacheMu.RLock()
	defer s.spvBatchCacheMu.RUnlock()
	if s.spvBatchCache == nil {
		return nil, false
	}
	ent := s.spvBatchCache[cacheKey]
	if ent == nil || time.Now().After(ent.expiresAt) {
		return nil, false
	}
	if ent.rejected {
		return nil, true
	}
	return ent.vb, true
}

func (s *Service) storeSharedVerifiedBatch(cacheKey string, vb *verifiedRecallBatch, rejected bool) {
	if !rejected && vb == nil {
		return
	}
	now := time.Now()
	ttl := spvRecallBatchCacheTTL
	if rejected {
		ttl = spvRecallBatchRejectTTL
	}
	s.spvBatchCacheMu.Lock()
	if s.spvBatchCache == nil {
		s.spvBatchCache = make(map[string]*cachedVerifiedRecallBatch, 32)
	}
	if len(s.spvBatchCache) >= 128 {
		for k, v := range s.spvBatchCache {
			if now.After(v.expiresAt) {
				delete(s.spvBatchCache, k)
			}
		}
	}
	s.spvBatchCache[cacheKey] = &cachedVerifiedRecallBatch{
		vb:        vb,
		rejected:  rejected,
		expiresAt: now.Add(ttl),
	}
	s.spvBatchCacheMu.Unlock()
}

func (s *Service) verifyRecallRecordSPV(ctx context.Context, r store.FragmentRecord, st *recallBuildState) (*contracts.VerifyResult, bool) {
	if r.BatchN < 0 {
		return nil, false
	}
	bk := recallBatchKey{shard: r.Shard, n: r.BatchN}
	// Fast O(1) Merkle-batch verification: once this Recall call (or a sibling within 15s for the
	// identical shard, batchN, AnchorTxID, and draft flag) has fully SPV-verified batch bk
	// (anchor script + UTXO lineage + BUMP + header) AND verified that BuildTree(vb.leaves).Root == R_n,
	// any subsequent leaf matching vb.leaves[r.LeafIndex] is cryptographically proven before decryption.
	if st != nil && st.verifiedBatches != nil {
		if vb, ok := st.verifiedBatches[bk]; ok {
			if vb == nil {
				return nil, false // batch already rejected (e.g. unsettled 0-conf) in this Recall call
			}
			if r.LeafIndex >= 0 && r.LeafIndex < len(vb.leaves) && strings.EqualFold(vb.leaves[r.LeafIndex], strings.TrimSpace(r.Leaf)) {
				return vb.vr, true
			}
			return nil, false
		}
	}
	allowDraft := st != nil && st.allowUnanchoredDraft
	sharedKey := fmt.Sprintf("%s\x00%d\x00%s\x00%v", r.Shard, r.BatchN, strings.TrimSpace(r.AnchorTxID), allowDraft)
	if vb, hit := s.lookupSharedVerifiedBatch(sharedKey); hit {
		if st != nil && st.verifiedBatches != nil {
			st.verifiedBatches[bk] = vb
		}
		if vb == nil {
			return nil, false
		}
		if r.LeafIndex >= 0 && r.LeafIndex < len(vb.leaves) && strings.EqualFold(vb.leaves[r.LeafIndex], strings.TrimSpace(r.Leaf)) {
			return vb.vr, true
		}
		return nil, false
	}

	valAny, _, _ := s.spvBatchSF.Do(sharedKey, func() (any, error) {
		if vb, hit := s.lookupSharedVerifiedBatch(sharedKey); hit {
			return vb, nil
		}
		spvCtx := context.WithoutCancel(ctx)
		var cancel context.CancelFunc
		if allowDraft {
			spvCtx, cancel = context.WithTimeout(spvCtx, 600*time.Millisecond)
			defer cancel()
		}
		var memo *contracts.AnchorBatchMemo
		if st != nil {
			memo = st.spvMemos[bk]
		}
		bundle, vr, nextMemo, pErr := s.proveWithMemo(spvCtx, r.Shard, r.Seq, policy.Principal{Type: "Agent", ID: "owner", Level: 100}, memo)
		if st != nil && nextMemo != nil {
			st.spvMemos[bk] = nextMemo
		}
		if pErr != nil || vr == nil {
			s.storeSharedVerifiedBatch(sharedKey, nil, true)
			return (*verifiedRecallBatch)(nil), nil
		}
		accepted := vr.OK || (allowDraft && (vr.Reason == "Unsettled" || vr.Reason == "InsufficientDepth" || (vr.Reason == "TrackerUnavailable" && vr.AncestryVerified)))
		if !accepted {
			s.storeSharedVerifiedBatch(sharedKey, nil, true)
			return (*verifiedRecallBatch)(nil), nil
		}
		if bundle != nil && bundle.Anchor.R != "" {
			if vb := s.buildVerifiedRecallBatch(bk, bundle.Anchor.R, vr); vb != nil {
				s.storeSharedVerifiedBatch(sharedKey, vb, false)
				return vb, nil
			}
		}
		return &verifiedRecallBatch{vr: vr}, nil
	})
	vb, _ := valAny.(*verifiedRecallBatch)
	if vb == nil || vb.vr == nil {
		if st != nil && st.verifiedBatches != nil {
			st.verifiedBatches[bk] = nil
		}
		return nil, false
	}
	if len(vb.leaves) > 0 {
		if st != nil && st.verifiedBatches != nil {
			st.verifiedBatches[bk] = vb
		}
		if r.LeafIndex >= 0 && r.LeafIndex < len(vb.leaves) && strings.EqualFold(vb.leaves[r.LeafIndex], strings.TrimSpace(r.Leaf)) {
			return vb.vr, true
		}
		return nil, false
	}
	return vb.vr, true
}

func (s *Service) buildVerifiedRecallBatch(bk recallBatchKey, wantRootHex string, vr *contracts.VerifyResult) *verifiedRecallBatch {
	leafHashes, err := s.db.ListBatchLeafHashes(bk.shard, bk.n)
	if err != nil || len(leafHashes) == 0 {
		return nil
	}
	leavesBytes := make([][]byte, 0, len(leafHashes))
	for _, lh := range leafHashes {
		lb, dErr := hex.DecodeString(lh)
		if dErr != nil {
			return nil
		}
		leavesBytes = append(leavesBytes, lb)
	}
	tree, err := core.BuildTree(leavesBytes)
	if err != nil || !strings.EqualFold(core.ToHex(tree.Root), wantRootHex) {
		return nil
	}
	return &verifiedRecallBatch{
		vr:     vr,
		leaves: leafHashes,
	}
}

type recallQueryCtx struct {
	principal  policy.Principal
	action     string
	polText    string
	qLower     string
	records    []store.FragmentRecord
	superseded map[int64]int64
	ftsRank    map[int64]int
	buildState *recallBuildState
	openOpts   openPlaintextOpts
}

type authorizedRecallRecord struct {
	rec       store.FragmentRecord
	rawText   string
	matchText string
	preSPV    *contracts.VerifyResult
}

func (s *Service) authorizeRecallRecord(_ string, principal policy.Principal, action string, r store.FragmentRecord) bool {
	dec, err := s.AuthorizeAction(principal, action, policy.Resource{
		Type:      "Fragment",
		ID:        fmt.Sprintf("%s#%d", r.Shard, r.Seq),
		Level:     int64(r.Level),
		Shard:     r.Shard,
		Class:     r.Class,
		Distilled: r.Distilled,
	})
	return err == nil && dec.Allow
}

func hasBM25TermOverlap(query, text string) bool {
	qTerms := tokenizeBM25(query)
	if len(qTerms) == 0 {
		return false
	}
	dTerms := tokenizeBM25(text)
	if len(dTerms) == 0 {
		return false
	}
	dSet := make(map[string]bool, len(dTerms))
	for _, t := range dTerms {
		dSet[t] = true
	}
	for _, qt := range qTerms {
		if dSet[qt] {
			return true
		}
	}
	return false
}

func (s *Service) projectQueryMatchText(r store.FragmentRecord, plaintext []byte, includeSuperseded bool, query string) (string, bool) {
	rawText := string(plaintext)
	if includeSuperseded {
		return rawText, true
	}
	val := s.EvaluateFragmentValidity(r.Shard, r.Seq)
	if !val.HasPartialClaimInvalidation() {
		return rawText, true
	}
	rc := s.buildRecalledClaims(r, plaintext, val)
	activeText := projectActiveRecalledText(rawText, rc, val, false)
	return activeText, hasBM25TermOverlap(query, activeText)
}

func tokenizeBM25(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 2 {
			out = append(out, cur.String())
		}
		cur.Reset()
	}
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func scoreBM25Batch(query string, texts []string) []float64 {
	scores := make([]float64, len(texts))
	qTerms := tokenizeBM25(query)
	if len(qTerms) == 0 || len(texts) == 0 {
		return scores
	}
	docTF := make([]map[string]int, len(texts))
	docLen := make([]int, len(texts))
	df := make(map[string]int, len(qTerms))
	totalLen := 0
	for i, txt := range texts {
		toks := tokenizeBM25(txt)
		docLen[i] = len(toks)
		totalLen += len(toks)
		tf := make(map[string]int, len(toks))
		for _, t := range toks {
			tf[t]++
		}
		docTF[i] = tf
		for _, qt := range qTerms {
			if tf[qt] > 0 {
				df[qt]++
			}
		}
	}
	avgDL := float64(totalLen) / float64(len(texts))
	if avgDL < 1 {
		avgDL = 1
	}
	const k1, b = 1.2, 0.75
	nDocs := float64(len(texts))
	for i := range texts {
		tf := docTF[i]
		dl := float64(docLen[i])
		var sum float64
		for _, qt := range qTerms {
			f := float64(tf[qt])
			if f == 0 {
				continue
			}
			nq := float64(df[qt])
			idf := math.Log(1.0 + (nDocs-nq+0.5)/(nq+0.5))
			sum += idf * (f * (k1 + 1.0)) / (f + k1*(1.0-b+b*(dl/avgDL)))
		}
		scores[i] = sum
	}
	return scores
}

func (s *Service) recallKeywordQuery(ctx context.Context, in RecallInput, qctx recallQueryCtx) []RecalledFragment {
	var matched []authorizedRecallRecord
	for i, r := range qctx.records {
		if i&31 == 0 && ctx.Err() != nil {
			break
		}
		if r.Forgotten || (!in.IncludeSuperseded && (qctx.superseded[r.Seq] > 0 || r.Class == "retraction")) {
			continue
		}
		if !s.authorizeRecallRecord(qctx.polText, qctx.principal, qctx.action, r) {
			s.logAccessEvent(ctx, qctx.action, r.Shard, r.Seq, qctx.principal, false)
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
			var okSPV bool
			preSPV, okSPV = s.verifyRecallRecordSPV(ctx, r, qctx.buildState)
			if !okSPV {
				continue
			}
		}
		plaintext, ok := s.openFragmentPlaintext(ctx, r, qctx.openOpts)
		if !ok {
			continue
		}
		rawText := string(plaintext)
		matchText, _ := s.projectQueryMatchText(r, plaintext, in.IncludeSuperseded, in.Query)
		subHit := strings.Contains(strings.ToLower(matchText), qctx.qLower) ||
			strings.Contains(strings.ToLower(r.Path), qctx.qLower)
		if subHit || hasBM25TermOverlap(in.Query, matchText) {
			matched = append(matched, authorizedRecallRecord{rec: r, rawText: rawText, matchText: matchText, preSPV: preSPV})
		}
	}
	if len(matched) == 0 {
		return nil
	}

	texts := make([]string, len(matched))
	for i, m := range matched {
		texts[i] = strings.TrimSpace(m.rec.Path + " " + m.rec.Class + " " + m.matchText)
	}
	bm25Scores := scoreBM25Batch(in.Query, texts)

	type scoredMatch struct {
		ar    authorizedRecallRecord
		exact bool
		score float64
	}
	scored := make([]scoredMatch, 0, len(matched))
	for i, m := range matched {
		exact := strings.Contains(strings.ToLower(m.matchText), qctx.qLower) ||
			strings.Contains(strings.ToLower(m.rec.Path), qctx.qLower)
		sc := bm25Scores[i]
		if !exact && sc <= 0 {
			continue
		}
		if exact {
			sc += 1.0
		}
		scored = append(scored, scoredMatch{ar: m, exact: exact, score: sc})
	}
	if len(scored) == 0 {
		return nil
	}
	for i := 1; i < len(scored); i++ {
		for j := i; j > 0; j-- {
			a, b := scored[j-1], scored[j]
			less := false
			if a.exact != b.exact {
				less = b.exact
			} else if a.score != b.score {
				less = b.score > a.score
			} else {
				less = b.ar.rec.Seq > a.ar.rec.Seq
			}
			if !less {
				break
			}
			scored[j-1], scored[j] = scored[j], scored[j-1]
		}
	}
	if in.Limit > 0 && len(scored) > in.Limit {
		scored = scored[:in.Limit]
	}

	noSPVState := *qctx.buildState
	noSPVState.verifySPV = false
	items := make([]RecalledFragment, 0, len(scored))
	for _, sm := range scored {
		ar := sm.ar
		it := s.buildRecalledFragment(ctx, ar.rec, ar.rawText, &noSPVState)
		it.Score = sm.score
		it.MatchMode = "keyword"
		if ar.preSPV != nil {
			it.SPV = ar.preSPV
			if ar.preSPV.AnchorState != "" {
				it.AnchorState = ar.preSPV.AnchorState
			}
		}
		items = append(items, it)
		s.logAccessEvent(ctx, qctx.action, ar.rec.Shard, ar.rec.Seq, qctx.principal, true)
		s.recordConsumedDealFromFragment(ar.rec)
	}
	return items
}

func (s *Service) recordConsumedDealFromFragment(rec store.FragmentRecord) {
	if s == nil || s.db == nil {
		return
	}
	dealID := ""
	sellerPub := ""
	if len(rec.Provenance) > 0 {
		if prov, err := core.ParseProvenance(rec.Provenance); err == nil {
			sellerPub = prov.SignerPub
			if strings.HasPrefix(prov.Source, "market:") {
				dealID = strings.TrimSpace(strings.TrimPrefix(prov.Source, "market:"))
			} else if strings.HasPrefix(prov.Source, "deal:") {
				dealID = strings.TrimSpace(strings.TrimPrefix(prov.Source, "deal:"))
			}
		}
	}
	fragKey := fmt.Sprintf("%s:%d", rec.Shard, rec.Seq)
	if dealID == "" {
		if kvDeal, ok, _ := s.db.GetKV("frag_deal:" + fragKey); ok && strings.TrimSpace(kvDeal) != "" {
			dealID = strings.TrimSpace(kvDeal)
		}
	}
	if kvSeller, ok, _ := s.db.GetKV("frag_seller:" + fragKey); ok && strings.TrimSpace(kvSeller) != "" {
		sellerPub = strings.TrimSpace(kvSeller)
	}
	if dealID == "" {
		return
	}
	_ = dealID
	_ = sellerPub
}

// Prove constructs a self-contained ProofBundle for (shard, seq) and runs full offline SPV verification.
func (s *Service) Prove(ctx context.Context, shard string, seq int64) (*contracts.ProofBundle, *contracts.VerifyResult, error) {
	return s.ProveAuthorized(ctx, shard, seq, policy.Principal{Type: "Agent", ID: "owner", Level: 100})
}

// ProveAuthorized enforces Cedar read authorization before constructing a ProofBundle for (shard, seq).
func (s *Service) ProveAuthorized(ctx context.Context, shard string, seq int64, principal policy.Principal) (*contracts.ProofBundle, *contracts.VerifyResult, error) {
	bundle, vr, _, err := s.proveWithMemo(ctx, shard, seq, principal, nil)
	return bundle, vr, err
}

func (s *Service) proveWithMemo(ctx context.Context, shard string, seq int64, principal policy.Principal, memo *contracts.AnchorBatchMemo) (*contracts.ProofBundle, *contracts.VerifyResult, *contracts.AnchorBatchMemo, error) {
	if err := ValidateShardName(shard, true); err != nil {
		return nil, nil, memo, err
	}
	rec, err := s.db.GetFragment(shard, seq)
	if err != nil {
		return nil, nil, memo, err
	}
	if principal.ID == "" {
		principal = policy.Principal{Type: "Agent", ID: "owner", Level: 100}
	}
	if dec, aErr := s.AuthorizeAction(principal, "read", policy.Resource{
		Type:  "Fragment",
		ID:    fmt.Sprintf("%s#%d", rec.Shard, rec.Seq),
		Level: int64(rec.Level),
		Shard: rec.Shard,
		Class: rec.Class,
	}); aErr != nil || !dec.Allow {
		if aErr != nil {
			return nil, nil, memo, fmt.Errorf("memory: cedar prove policy error: %w", aErr)
		}
		return nil, nil, memo, fmt.Errorf("memory: cedar policy denied prove on %s#%d", rec.Shard, rec.Seq)
	}
	if rec.BatchN < 0 {
		return nil, &contracts.VerifyResult{OK: false, AnchorState: "unanchored", Reason: "fragment not yet anchored"}, memo, nil
	}
	leafHashes, err := s.db.ListBatchLeafHashes(shard, rec.BatchN)
	if err != nil {
		return nil, nil, memo, err
	}
	leaves := make([][]byte, len(leafHashes))
	for i, lh := range leafHashes {
		lb, err := hex.DecodeString(lh)
		if err != nil {
			return nil, nil, memo, err
		}
		leaves[i] = lb
	}
	mp, err := core.ComputeMerkleProof(leaves, rec.LeafIndex)
	if err != nil {
		return nil, nil, memo, err
	}
	pathHex := make([]string, len(mp.Siblings))
	for i, p := range mp.Siblings {
		pathHex[i] = core.ToHex(p)
	}
	anchors, err := s.db.ListAnchors(shard)
	if err != nil {
		return nil, nil, memo, err
	}
	var target *store.BatchAnchor
	var tail []contracts.AnchorLink
	for i := range anchors {
		a := anchors[i]
		var metaHex string
		if mh, ok := store.RecomputeBatchMetaHash(a.BatchMetaJSON); ok {
			metaHex = core.ToHex(mh)
		}
		hdrHex, hdrTime := extractAnchorHeaderFields(a.BatchMetaJSON)
		_, isSponsored := decodeSponsoredBatchEnvelope(a.BatchMetaJSON)
		var metaReanchor string
		if len(a.BatchMetaJSON) > 0 {
			var bm store.BatchAnchorMeta
			if json.Unmarshal(a.BatchMetaJSON, &bm) == nil {
				metaReanchor = bm.ReanchorReason
			}
		}
		link := contracts.AnchorLink{
			TxID:           a.TxID,
			OutputIndex:    0,
			N:              uint64(max(a.N, 0)),    //nolint:gosec // clamped >= 0
			Size:           uint64(max(a.Size, 0)), //nolint:gosec // clamped >= 0
			R:              a.RootHex,
			Rp:             a.ChainedHex,
			StateHash:      a.StateHash,
			BatchMetaHash:  metaHex,
			MmrRoot:        a.MmrRoot,
			BlockHeaderHex: hdrHex,
			HeaderTimeUnix: hdrTime,
			AnchorBEEF:     a.Beef,
			Sponsored:      isSponsored,
			ReanchorReason: metaReanchor,
		}
		if a.N <= rec.BatchN {
			tail = append(tail, link)
		}
		if a.N == rec.BatchN {
			cp := a
			target = &cp
		}
	}
	if target == nil {
		return nil, nil, memo, fmt.Errorf("memory: missing anchor batch %d for shard %q", rec.BatchN, shard)
	}
	if env, sponsored := decodeSponsoredBatchEnvelope(target.BatchMetaJSON); sponsored {
		cpProof, vr := s.verifySponsoredTargetForRecall(ctx, rec, pathHex, target, env)
		return cpProof, vr, memo, nil
	}
	var targetMetaHex string
	if mh, ok := store.RecomputeBatchMetaHash(target.BatchMetaJSON); ok {
		targetMetaHex = core.ToHex(mh)
	}
	targetHdrHex, targetHdrTime := extractAnchorHeaderFields(target.BatchMetaJSON)
	bundle := &contracts.ProofBundle{
		Version:   1,
		Shard:     target.ShardID,
		N:         uint64(target.N),
		Size:      uint64(target.Size),
		Leaf:      rec.Leaf,
		LeafIndex: rec.LeafIndex,
		Path:      pathHex,
		Anchor: contracts.AnchorLink{
			TxID:           target.TxID,
			OutputIndex:    0,
			N:              uint64(max(target.N, 0)),    //nolint:gosec // clamped >= 0
			Size:           uint64(max(target.Size, 0)), //nolint:gosec // clamped >= 0
			R:              target.RootHex,
			Rp:             target.ChainedHex,
			StateHash:      target.StateHash,
			BatchMetaHash:  targetMetaHex,
			MmrRoot:        target.MmrRoot,
			BlockHeaderHex: targetHdrHex,
			HeaderTimeUnix: targetHdrTime,
		},
		ChainTail:  tail,
		AnchorBEEF: target.Beef,
	}
	minDepth := 1
	if s.port != nil && s.port.SettleDepth() > 0 {
		minDepth = s.port.SettleDepth()
	}
	vr, outMemo := contracts.VerifyFragmentWithMemo(ctx, *bundle, s.port.Tracker(), minDepth, memo)
	if !vr.OK && vr.Reason == "BEEFInvalid" && s.port != nil && s.port.Network() == "memory" {
		// Isolated ephemeral in-memory testchains do not share RAM block headers across separate test nodes;
		// VerifyFragmentStructural still enforces Merkle leaf->R_n, NektarAnchor script, R'/Q_n/MMR, and UTXO Script VM lineage.
		svr := contracts.VerifyFragmentStructural(*bundle)
		if svr.OK {
			svr.Settled = true
			svr.AnchorState = "mined"
			vr = svr
		}
	}
	return bundle, &vr, outMemo, nil
}
