package core

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/lightwebinc/bcommon/cbor"
)

// Modality qualifies a fragment's epistemic, deontic, or temporal scope.
type Modality struct {
	Kind      string `json:"kind"` // deontic | epistemic | temporal
	Qualifier string `json:"qualifier"`
}

// RefinementKind classifies a cryptographically committed refinement edge (K_i -> K_j) in the Knowledge DAG.
type RefinementKind string

const (
	RefinementRefines      RefinementKind = "refines"
	RefinementSupersedes   RefinementKind = "supersedes"
	RefinementQualifies    RefinementKind = "qualifies"
	RefinementContradicts  RefinementKind = "contradicts"
	RefinementCorroborates RefinementKind = "corroborates"
	RefinementDerivedFrom  RefinementKind = "derived_from"
)

// ValidRefinementKind reports whether k is one of the canonical DAG refinement edge kinds.
func ValidRefinementKind(k RefinementKind) bool {
	switch k {
	case RefinementRefines, RefinementSupersedes, RefinementQualifies, RefinementContradicts, RefinementCorroborates, RefinementDerivedFrom:
		return true
	default:
		return false
	}
}

// RefinementEdge cryptographically binds a new fragment K_j (or one of its atomic claims) to an existing
// committed fragment K_i (or a specific atomic claim inside K_i) via K_i's 32-byte HDP and Leaf digests,
// making Knowledge DAG / AORG lineage L1-immutable (arXiv:2506.13246 §7, AORG.tla).
type RefinementEdge struct {
	TargetShard     string         `json:"targetShard"`
	TargetSeq       int64          `json:"targetSeq,omitempty"`
	TargetHDP       string         `json:"targetHdp"`                 // 32-byte lowercase hex H(d_i || p_i)
	TargetLeaf      string         `json:"targetLeaf"`                // 32-byte lowercase hex Leaf_i
	Kind            RefinementKind `json:"kind"`
	Reason          string         `json:"reason,omitempty"`
	TargetClaim     *int           `json:"targetClaim,omitempty"`     // optional 0-based claim index in target K_i (CBOR odd key 7)
	TargetClaimHash string         `json:"targetClaimHash,omitempty"` // optional 32-byte hex digest of target claim (CBOR odd key 9)
	SourceClaim     *int           `json:"sourceClaim,omitempty"`     // optional 0-based claim index in new K_j (CBOR odd key 11)
	Extra           []cbor.Pair    `json:"-"`                         // preserved non-critical odd CBOR extension keys
}

// Validate checks canonical formatting of a RefinementEdge before signing/committing.
func (e RefinementEdge) Validate() error {
	if strings.TrimSpace(e.TargetShard) == "" {
		return errors.New("core: refinement edge missing targetShard")
	}
	if !ValidRefinementKind(e.Kind) {
		return fmt.Errorf("core: invalid refinement kind %q", e.Kind)
	}
	if h, err := hex.DecodeString(strings.TrimSpace(e.TargetHDP)); err != nil || len(h) != 32 {
		return fmt.Errorf("core: refinement edge targetHdp must be 32-byte hex")
	}
	if l, err := hex.DecodeString(strings.TrimSpace(e.TargetLeaf)); err != nil || len(l) != 32 {
		return fmt.Errorf("core: refinement edge targetLeaf must be 32-byte hex")
	}
	if e.TargetClaim != nil && (*e.TargetClaim < 0 || *e.TargetClaim >= MaxClaimsPerFragment) {
		return fmt.Errorf("core: refinement edge targetClaim %d out of bounds [0, %d)", *e.TargetClaim, MaxClaimsPerFragment)
	}
	if strings.TrimSpace(e.TargetClaimHash) != "" {
		if ch, err := hex.DecodeString(strings.TrimSpace(e.TargetClaimHash)); err != nil || len(ch) != 32 {
			return fmt.Errorf("core: refinement edge targetClaimHash must be 32-byte hex")
		}
	}
	if e.SourceClaim != nil && (*e.SourceClaim < 0 || *e.SourceClaim >= MaxClaimsPerFragment) {
		return fmt.Errorf("core: refinement edge sourceClaim %d out of bounds [0, %d)", *e.SourceClaim, MaxClaimsPerFragment)
	}
	return nil
}

// CodePinRef cryptographically binds a fragment to a specific repository AST symbol and commit
// so commit-boundary AST drift triggers verifiable Merkle Automaton transitions.
type CodePinRef struct {
	RepoID    string      `json:"repoId"`
	CommitSHA string      `json:"commitSha"`
	RelPath   string      `json:"relPath"`
	SymbolID  string      `json:"symbolId"`
	ASTHash   string      `json:"astHash"` // 32-byte lowercase hex structural AST digest
	Language  string      `json:"language,omitempty"`
	Extra     []cbor.Pair `json:"-"` // preserved non-critical odd CBOR extension keys
}

// Validate checks canonical formatting of a CodePinRef before signing/committing.
func (c CodePinRef) Validate() error {
	if strings.TrimSpace(c.RepoID) == "" {
		return errors.New("core: code pin missing repoId")
	}
	if strings.TrimSpace(c.RelPath) == "" {
		return errors.New("core: code pin missing relPath")
	}
	if strings.TrimSpace(c.SymbolID) == "" {
		return errors.New("core: code pin missing symbolId")
	}
	if h, err := hex.DecodeString(strings.TrimSpace(c.ASTHash)); err != nil || len(h) != 32 {
		return errors.New("core: code pin astHash must be 32-byte hex")
	}
	return nil
}

// Provenance binds source identity, timestamp, originator signature, model ID,
// optional modality, cryptographically committed Knowledge DAG refinement edges,
// and optional AST code pins into H(d|p).
type Provenance struct {
	Source      string           `json:"source"`
	Time        int64            `json:"time"` // unix seconds
	Signature   []byte           `json:"signature"`
	ModelID     string           `json:"modelId"`
	Modality    *Modality        `json:"modality,omitempty"`
	Refines     []RefinementEdge `json:"refines,omitempty"`
	CodePins    []CodePinRef     `json:"codePins,omitempty"`
	SignerPub          string           `json:"signerPub,omitempty"`          // 33-byte compressed pubkey hex of originator
	SignerEpoch        uint64           `json:"signerEpoch,omitempty"`        // §19 key rotation epoch e_i (0 = genesis)
	NotBeforeHeight    uint32           `json:"notBeforeHeight,omitempty"`    // witnessed BSV tip height at creation (lower time bound)
	NotBeforeBlockHash string           `json:"notBeforeBlockHash,omitempty"` // 64-hex witnessed BSV tip hash at creation
}

// AutomatonPhase enumerates the finite control states Q of the Nektar Merkle Automaton (Paper §3).
type AutomatonPhase string

const (
	AutomatonPhaseGenesis  AutomatonPhase = "genesis"
	AutomatonPhaseIngested AutomatonPhase = "ingested"
	AutomatonPhaseAnchored AutomatonPhase = "anchored"
	AutomatonPhaseGrounded AutomatonPhase = "grounded"
	AutomatonPhaseRevised  AutomatonPhase = "revised"
	AutomatonPhaseHalted   AutomatonPhase = "halted"
)

// AutomatonSymbol enumerates the finite transition alphabet Sigma of the Nektar Merkle Automaton (Paper §3).
type AutomatonSymbol string

const (
	AutomatonSymRemember AutomatonSymbol = "remember"
	AutomatonSymSnapshot AutomatonSymbol = "snapshot"
	AutomatonSymAnchor   AutomatonSymbol = "anchor"
	AutomatonSymGround   AutomatonSymbol = "ground"
	AutomatonSymRevise   AutomatonSymbol = "revise"
	AutomatonSymForget   AutomatonSymbol = "forget"
	AutomatonSymHalt     AutomatonSymbol = "halt"
)

// IsAcceptingAutomatonPhase reports whether phase p belongs to the accepting final state set F subseteq Q.
func IsAcceptingAutomatonPhase(p AutomatonPhase) bool {
	switch p {
	case AutomatonPhaseAnchored, AutomatonPhaseGrounded, AutomatonPhaseHalted:
		return true
	default:
		return false
	}
}

// EvalAutomatonPhase evaluates the deterministic finite control transition delta(cur, sym) -> (next, ok).
func EvalAutomatonPhase(cur AutomatonPhase, sym AutomatonSymbol) (AutomatonPhase, bool) {
	if cur == "" {
		cur = AutomatonPhaseGenesis
	}
	if cur == AutomatonPhaseHalted {
		return "", false
	}
	switch cur {
	case AutomatonPhaseGenesis, AutomatonPhaseIngested, AutomatonPhaseAnchored, AutomatonPhaseGrounded, AutomatonPhaseRevised:
	default:
		return "", false
	}
	switch sym {
	case AutomatonSymRemember, AutomatonSymSnapshot:
		return AutomatonPhaseIngested, true
	case AutomatonSymAnchor:
		return AutomatonPhaseAnchored, true
	case AutomatonSymGround:
		return AutomatonPhaseGrounded, true
	case AutomatonSymRevise, AutomatonSymForget:
		return AutomatonPhaseRevised, true
	case AutomatonSymHalt:
		if cur == AutomatonPhaseAnchored || cur == AutomatonPhaseGrounded {
			return AutomatonPhaseHalted, true
		}
		return "", false
	default:
		return "", false
	}
}

// TransitionRecord encodes one deterministic step (q_i, sigma, q_j, t, h_i) of the extended
// Merkle Automaton A' = (Q, Sigma, delta, q_0, F, T) in canonical RFC 8949 CBOR (Paper §2–§3).
type TransitionRecord struct {
	Version      uint64      `json:"v"`
	Shard        string      `json:"shard"`
	Seq          int64       `json:"seq"`
	PrevStateQ   []byte      `json:"prevQ"`                  // 32B q_i
	InputDigest  []byte      `json:"inputDigest"`            // 32B H(sigma)
	NextStateQ   []byte      `json:"nextQ"`                  // 32B q_j
	CommitHash   []byte      `json:"commitHash,omitempty"`   // 32B Git CommitObject hash
	TreeHash     []byte      `json:"treeHash,omitempty"`     // 32B Git TreeObject hash
	PolicyHash   []byte      `json:"policyHash,omitempty"`   // 32B active Cedar PolicyCommitment hash
	OntologyHash []byte      `json:"ontologyHash,omitempty"` // 32B active __ontology__ head chain hash
	Timestamp    int64       `json:"t"`
	FromPhase    string      `json:"fromPhase,omitempty"`    // finite control state q_i in Q (v2+)
	Symbol       string      `json:"symbol,omitempty"`       // finite input symbol sigma in Sigma (v2+)
	ToPhase      string      `json:"toPhase,omitempty"`      // finite control target state q_j in Q (v2+)
	SignerPub    string      `json:"signerPub,omitempty"`    // 33B compressed signer pubkey hex (v3+)
	SignatureHex string      `json:"signatureHex,omitempty"` // strict low-S DER ECDSA signature hex (v3+)
	Hash         []byte      `json:"h,omitempty"`            // 32B DSHA256(TagTransitionV1 || CBOR(body))
	Extra        []cbor.Pair `json:"-"`                      // preserved non-critical odd CBOR extension keys
}

func (tr TransitionRecord) cborBody() (cbor.Map, error) {
	v := tr.Version
	if v == 0 {
		v = 1
	}
	m := cbor.Map{
		{Key: uint64(0), Val: v},
		{Key: uint64(1), Val: tr.Shard},
		{Key: uint64(2), Val: tr.Seq},
		{Key: uint64(3), Val: pad32(tr.PrevStateQ)},
		{Key: uint64(4), Val: pad32(tr.InputDigest)},
		{Key: uint64(5), Val: pad32(tr.NextStateQ)},
		{Key: uint64(6), Val: pad32(tr.CommitHash)},
		{Key: uint64(7), Val: pad32(tr.TreeHash)},
		{Key: uint64(8), Val: pad32(tr.PolicyHash)},
		{Key: uint64(9), Val: pad32(tr.OntologyHash)},
		{Key: uint64(10), Val: tr.Timestamp},
	}
	m = appendTransitionV3Pairs(m, v, tr)
	return AppendExtraPairs(m, transitionKnownKeys, tr.Extra)
}

// ComputeTransitionHash deterministically hashes tr using canonical RFC 8949 CBOR.
func ComputeTransitionHash(tr TransitionRecord) ([]byte, error) {
	body, err := tr.cborBody()
	if err != nil {
		return nil, err
	}
	return HashCBOR(TagTransitionV1, body)
}

// NextStepStateQDeterministic computes the pure wall-clock-free automaton state q_j = delta(q_i, sigma)
// for TransitionRecord v2+ (Timestamp stays strictly on the outer TransitionRecord, Paper §3).
//
//nolint:revive // exported API signature
func NextStepStateQDeterministic(prevQ, inputDigest, commitHash, treeHash, policyHash, ontologyHash []byte) ([]byte, error) {
	return HashCBOR(TagStateQ, cbor.Map{
		{Key: uint64(0), Val: pad32(prevQ)},
		{Key: uint64(1), Val: pad32(inputDigest)},
		{Key: uint64(2), Val: pad32(commitHash)},
		{Key: uint64(3), Val: pad32(treeHash)},
		{Key: uint64(4), Val: pad32(policyHash)},
		{Key: uint64(5), Val: pad32(ontologyHash)},
	})
}

// NextStepStateQ computes the legacy v1 per-transition automaton state q_j from q_i and inputs.
//
//nolint:revive // exported API signature
func NextStepStateQ(prevQ, inputDigest, commitHash, treeHash, policyHash, ontologyHash []byte, timestamp int64) ([]byte, error) {
	return HashCBOR(TagStateQ, cbor.Map{
		{Key: uint64(0), Val: pad32(prevQ)},
		{Key: uint64(1), Val: pad32(inputDigest)},
		{Key: uint64(2), Val: pad32(commitHash)},
		{Key: uint64(3), Val: pad32(treeHash)},
		{Key: uint64(4), Val: pad32(policyHash)},
		{Key: uint64(5), Val: pad32(ontologyHash)},
		{Key: uint64(6), Val: timestamp},
	})
}

// EncodeTransitionCBOR serializes tr (including its Hash and preserved odd Extra keys) into canonical RFC 8949 CBOR.
func EncodeTransitionCBOR(tr TransitionRecord) ([]byte, error) {
	body, err := tr.cborBody()
	if err != nil {
		return nil, err
	}
	h := tr.Hash
	if len(h) != 32 {
		h, err = HashCBOR(TagTransitionV1, body)
		if err != nil {
			return nil, err
		}
	}
	body = append(body, cbor.Pair{Key: uint64(11), Val: h})
	return EncodeCBOR(body)
}

var transitionKnownKeys = func() map[uint64]struct{} {
	m := KnownKeyRange(0, 11)
	m[13] = struct{}{}
	m[15] = struct{}{}
	m[17] = struct{}{}
	m[19] = struct{}{}
	m[21] = struct{}{}
	return m
}()

func cborOptionalText(m map[uint64]cbor.Value, key uint64) (string, error) {
	val, ok := m[key]
	if !ok {
		return "", nil
	}
	var raw any = val
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("cbor field %d expected string, got %T", key, val)
	}
	return s, nil
}

// DecodeTransitionCBOR strictly decodes and verifies a canonical CBOR TransitionRecord,
// enforcing Nektar's critical (even) / non-critical (odd) unknown-key evolution rule.
func DecodeTransitionCBOR(raw []byte) (TransitionRecord, error) {
	v, err := DecodeCBOR(raw)
	if err != nil {
		return TransitionRecord{}, fmt.Errorf("transition: decode cbor: %w", err)
	}
	m, extra, err := SplitCBORMap(v, transitionKnownKeys)
	if err != nil {
		return TransitionRecord{}, fmt.Errorf("transition: %w", err)
	}
	var tr TransitionRecord
	tr.Extra = extra
	if tr.Version, err = cborUint(m, 0); err != nil {
		return TransitionRecord{}, err
	}
	if tr.Shard, err = cborText(m, 1); err != nil {
		return TransitionRecord{}, err
	}
	if tr.Seq, err = cborInt(m, 2); err != nil {
		return TransitionRecord{}, err
	}
	if tr.PrevStateQ, err = cborBytes(m, 3); err != nil {
		return TransitionRecord{}, err
	}
	if tr.InputDigest, err = cborBytes(m, 4); err != nil {
		return TransitionRecord{}, err
	}
	if tr.NextStateQ, err = cborBytes(m, 5); err != nil {
		return TransitionRecord{}, err
	}
	if tr.CommitHash, err = cborBytes(m, 6); err != nil {
		return TransitionRecord{}, err
	}
	if tr.TreeHash, err = cborBytes(m, 7); err != nil {
		return TransitionRecord{}, err
	}
	if tr.PolicyHash, err = cborBytes(m, 8); err != nil {
		return TransitionRecord{}, err
	}
	if tr.OntologyHash, err = cborBytes(m, 9); err != nil {
		return TransitionRecord{}, err
	}
	if tr.Timestamp, err = cborInt(m, 10); err != nil {
		return TransitionRecord{}, err
	}
	if tr.Hash, err = cborBytes(m, 11); err != nil {
		return TransitionRecord{}, err
	}
	if err = decodeTransitionV3Pairs(m, &tr); err != nil {
		return TransitionRecord{}, err
	}
	want, err := ComputeTransitionHash(tr)
	if err != nil {
		return TransitionRecord{}, err
	}
	if !EqualBytes(want, tr.Hash) {
		return TransitionRecord{}, errors.New("transition: hash mismatch")
	}
	return tr, nil
}

type transitionChainCursor struct {
	curQ         []byte
	prevSeq      int64
	prevShard    string
	curPhase     AutomatonPhase
	phaseTracked bool
}

func verifySingleTransitionStep(i int, tr TransitionRecord, cur *transitionChainCursor) error {
	if i > 0 && tr.Seq != cur.prevSeq+1 {
		return fmt.Errorf("transition[%d] seq=%d: expected contiguous seq %d", i, tr.Seq, cur.prevSeq+1)
	}
	if i > 0 && cur.prevShard != "" && tr.Shard != cur.prevShard {
		return fmt.Errorf("transition[%d] seq=%d: shard mismatch (got %q want %q)", i, tr.Seq, tr.Shard, cur.prevShard)
	}
	if len(tr.PrevStateQ) != 32 || !EqualBytes(tr.PrevStateQ, cur.curQ) {
		return fmt.Errorf("transition[%d] seq=%d: prevStateQ link broken", i, tr.Seq)
	}
	wantNextQ, err := NextStepStateQ(tr.PrevStateQ, tr.InputDigest, tr.CommitHash, tr.TreeHash, tr.PolicyHash, tr.OntologyHash, tr.Timestamp)
	if tr.Version >= 2 {
		wantNextQ, err = NextStepStateQDeterministic(tr.PrevStateQ, tr.InputDigest, tr.CommitHash, tr.TreeHash, tr.PolicyHash, tr.OntologyHash)
	}
	if err != nil || len(tr.NextStateQ) != 32 || !EqualBytes(tr.NextStateQ, wantNextQ) {
		return fmt.Errorf("transition[%d] seq=%d: nextStateQ mismatch: %w", i, tr.Seq, err)
	}
	if tr.Version >= 2 {
		fromP, sym, toP := AutomatonPhase(tr.FromPhase), AutomatonSymbol(tr.Symbol), AutomatonPhase(tr.ToPhase)
		if cur.phaseTracked && fromP != cur.curPhase {
			return fmt.Errorf("transition[%d] seq=%d: phase continuity broken (got %q want %q)", i, tr.Seq, fromP, cur.curPhase)
		}
		if wantPhase, okP := EvalAutomatonPhase(fromP, sym); !okP || wantPhase != toP {
			return fmt.Errorf("transition[%d] seq=%d: invalid finite automaton delta(%q, %q) -> %q", i, tr.Seq, fromP, sym, toP)
		}
		cur.curPhase, cur.phaseTracked = toP, true
	} else {
		cur.phaseTracked = false
	}
	if wantHash, hErr := ComputeTransitionHash(tr); hErr != nil || len(tr.Hash) != 32 || !EqualBytes(tr.Hash, wantHash) {
		return fmt.Errorf("transition[%d] seq=%d: hash mismatch: %w", i, tr.Seq, hErr)
	}
	if tr.Version >= 3 || tr.SignatureHex != "" {
		if sErr := VerifyTransitionSignature(tr, ""); sErr != nil {
			return fmt.Errorf("transition[%d] seq=%d: signature invalid: %w", i, tr.Seq, sErr)
		}
	}
	cur.curQ, cur.prevSeq, cur.prevShard = wantNextQ, tr.Seq, tr.Shard
	return nil
}

// VerifyTransitionChain replays an ordered slice of TransitionRecords starting from baseQ
// (Zero32Bytes() when baseQ is empty), verifying each record's CBOR commitment hash, PrevStateQ
// continuity, contiguous Seq/Shard progression, finite control delta(FromPhase, Symbol) = ToPhase (v2+),
// and deterministic NextStepStateQ transition (Paper §2-§3).
func VerifyTransitionChain(baseQ []byte, records []TransitionRecord) ([]byte, error) {
	initQ := pad32(baseQ)
	cur := transitionChainCursor{curQ: initQ, curPhase: AutomatonPhaseGenesis, phaseTracked: EqualBytes(initQ, Zero32Bytes())}
	for i, tr := range records {
		if err := verifySingleTransitionStep(i, tr, &cur); err != nil {
			return nil, err
		}
	}
	return cur.curQ, nil
}

// Fragment is the canonical unit of Nektar verifiable memory: (d, p, H(d|p), E(d)),
// optionally enriched with a tree path, volumetric CHIRP content commitment, L1-bound MPE root,
// and v3 bidirectional Git CommitHash + Automaton TransitionHash commitments.
type Fragment struct {
	Data           []byte     `json:"d"`
	Provenance     Provenance `json:"p"`
	HDP            []byte     `json:"hdp,omitempty"`
	Ciphertext     []byte     `json:"E,omitempty"`
	Path           string     `json:"path,omitempty"`
	MediaType      string     `json:"mediaType,omitempty"`
	ChirpURL       string     `json:"chirpUrl,omitempty"`
	ContentSHA256  []byte     `json:"contentSha256,omitempty"`
	MPERoot        []byte     `json:"mpeRoot,omitempty"`
	CommitHash     []byte     `json:"commitHash,omitempty"`     // 32B Git CommitObject hash bound into LeafV3
	TransitionHash []byte     `json:"transitionHash,omitempty"` // 32B Automaton TransitionRecord hash bound into LeafV3
	RecordClass    string     `json:"recordClass,omitempty"`    // fragment | trace (bound in Leaf v3)
	Level          int        `json:"level,omitempty"`          // Access Zone 0..100 (bound in Leaf v3)
	Public         bool       `json:"public,omitempty"`         // explicit public flag (bound in Leaf v3)
	Tainted        bool       `json:"tainted,omitempty"`        // taint flag (bound in Leaf v3)
	Distilled      bool       `json:"distilled,omitempty"`      // distilled flag (bound in Leaf v3)
	DeltaPatchHash []byte     `json:"deltaPatchHash,omitempty"` // 32B delta patch digest (bound in Leaf v3)
}

// Field prefixes b with its uint32 little-endian length.
func Field(b []byte) []byte {
	return Concat(U32LE(uint32(len(b))), b)
}

func takeField(b []byte, off int) ([]byte, int, error) {
	if off < 0 || uint64(off)+4 > uint64(len(b)) {
		return nil, 0, errors.New("parse: truncated field header")
	}
	u := binary.LittleEndian.Uint32(b[off : off+4])
	if uint64(off)+4+uint64(u) > uint64(len(b)) {
		return nil, 0, errors.New("parse: truncated field body")
	}
	n := int(u)
	v := make([]byte, n)
	copy(v, b[off+4:off+4+n])
	return v, off + 4 + n, nil
}

var refinementEdgeKnownKeys = map[uint64]struct{}{
	0: {}, 1: {}, 2: {}, 3: {}, 4: {}, 5: {},
	7: {}, 9: {}, 11: {}, // RFC-003 non-critical odd CBOR extension keys for claim-granular AORG edges
}

func encodeRefinesCBOR(edges []RefinementEdge) ([]byte, error) {
	arr := make([]cbor.Value, len(edges))
	for i, e := range edges {
		m := cbor.Map{
			{Key: uint64(0), Val: e.TargetShard},
			{Key: uint64(1), Val: e.TargetSeq},
			{Key: uint64(2), Val: strings.ToLower(strings.TrimSpace(e.TargetHDP))},
			{Key: uint64(3), Val: strings.ToLower(strings.TrimSpace(e.TargetLeaf))},
			{Key: uint64(4), Val: string(e.Kind)},
			{Key: uint64(5), Val: e.Reason},
		}
		if e.TargetClaim != nil {
			m = append(m, cbor.Pair{Key: uint64(7), Val: int64(*e.TargetClaim)})
		}
		if ch := strings.ToLower(strings.TrimSpace(e.TargetClaimHash)); ch != "" {
			m = append(m, cbor.Pair{Key: uint64(9), Val: ch})
		}
		if e.SourceClaim != nil {
			m = append(m, cbor.Pair{Key: uint64(11), Val: int64(*e.SourceClaim)})
		}
		var err error
		m, err = AppendExtraPairs(m, refinementEdgeKnownKeys, e.Extra)
		if err != nil {
			return nil, err
		}
		arr[i] = m
	}
	return EncodeCBOR(arr)
}

func decodeRefinesCBOR(raw []byte) ([]RefinementEdge, error) {
	v, err := DecodeCBOR(raw)
	if err != nil {
		return nil, err
	}
	arr, ok := v.([]cbor.Value)
	if !ok {
		return nil, errors.New("parse: refines expected CBOR array")
	}
	out := make([]RefinementEdge, len(arr))
	for i, item := range arr {
		m, extra, err := SplitCBORMap(item, refinementEdgeKnownKeys)
		if err != nil {
			return nil, err
		}
		var e RefinementEdge
		e.Extra = extra
		if e.TargetShard, err = CBORText(m, 0); err != nil {
			return nil, err
		}
		if e.TargetSeq, err = CBORInt(m, 1); err != nil {
			return nil, err
		}
		if e.TargetHDP, err = CBORText(m, 2); err != nil {
			return nil, err
		}
		if e.TargetLeaf, err = CBORText(m, 3); err != nil {
			return nil, err
		}
		kindStr, err := CBORText(m, 4)
		if err != nil {
			return nil, err
		}
		e.Kind = RefinementKind(kindStr)
		if e.Reason, err = CBORText(m, 5); err != nil {
			return nil, err
		}
		if _, has := m[7]; has {
			tc, tcErr := CBORInt(m, 7)
			if tcErr != nil {
				return nil, tcErr
			}
			tcInt := int(tc)
			e.TargetClaim = &tcInt
		}
		if _, has := m[9]; has {
			if e.TargetClaimHash, err = CBORText(m, 9); err != nil {
				return nil, err
			}
		}
		if _, has := m[11]; has {
			sc, scErr := CBORInt(m, 11)
			if scErr != nil {
				return nil, scErr
			}
			scInt := int(sc)
			e.SourceClaim = &scInt
		}
		out[i] = e
	}
	return out, nil
}

var codePinKnownKeys = KnownKeyRange(0, 5)

func encodeCodePinsCBOR(pins []CodePinRef) ([]byte, error) {
	arr := make([]cbor.Value, len(pins))
	for i, c := range pins {
		m := cbor.Map{
			{Key: uint64(0), Val: c.RepoID},
			{Key: uint64(1), Val: strings.ToLower(strings.TrimSpace(c.CommitSHA))},
			{Key: uint64(2), Val: c.RelPath},
			{Key: uint64(3), Val: c.SymbolID},
			{Key: uint64(4), Val: strings.ToLower(strings.TrimSpace(c.ASTHash))},
			{Key: uint64(5), Val: c.Language},
		}
		var err error
		m, err = AppendExtraPairs(m, codePinKnownKeys, c.Extra)
		if err != nil {
			return nil, err
		}
		arr[i] = m
	}
	return EncodeCBOR(arr)
}

func decodeCodePinsCBOR(raw []byte) ([]CodePinRef, error) {
	v, err := DecodeCBOR(raw)
	if err != nil {
		return nil, err
	}
	arr, ok := v.([]cbor.Value)
	if !ok {
		return nil, errors.New("parse: codePins expected CBOR array")
	}
	out := make([]CodePinRef, len(arr))
	for i, item := range arr {
		m, extra, err := SplitCBORMap(item, codePinKnownKeys)
		if err != nil {
			return nil, err
		}
		var c CodePinRef
		c.Extra = extra
		if c.RepoID, err = cborText(m, 0); err != nil {
			return nil, err
		}
		if c.CommitSHA, err = cborText(m, 1); err != nil {
			return nil, err
		}
		if c.RelPath, err = cborText(m, 2); err != nil {
			return nil, err
		}
		if c.SymbolID, err = cborText(m, 3); err != nil {
			return nil, err
		}
		if c.ASTHash, err = cborText(m, 4); err != nil {
			return nil, err
		}
		if c.Language, err = cborText(m, 5); err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

// SerializeProvenance produces the exact canonical binary encoding of p.
// Prefer SerializeProvenanceChecked on write paths so encoding failures fail closed.
func SerializeProvenance(p Provenance) []byte {
	b, _ := SerializeProvenanceChecked(p)
	return b
}

// SerializeProvenanceChecked produces the exact canonical binary encoding of p, failing closed on any
// CanonicalJSON or CBOR encoding error. When Refines, CodePins, SignerPub, and SignerEpoch are empty,
// output is byte-identical to v0.1.
func SerializeProvenanceChecked(p Provenance) ([]byte, error) {
	parts := [][]byte{Field([]byte(p.Source)), U64LE(uint64(p.Time)), Field(p.Signature), Field([]byte(p.ModelID))} // #nosec G115 -- canonical wire serialization of signed unix timestamp
	hasBounds := hasProvenanceNotBefore(p)
	hasTail := len(p.CodePins) > 0 || p.SignerPub != "" || p.SignerEpoch > 0 || hasBounds
	hasRef := len(p.Refines) > 0 || hasTail
	if p.Modality != nil || hasRef {
		var mb []byte
		if p.Modality != nil {
			var err error
			if mb, err = CanonicalJSON(p.Modality); err != nil {
				return nil, fmt.Errorf("provenance: encode modality: %w", err)
			}
		}
		parts = append(parts, Field(mb))
	}
	if hasRef {
		var rb []byte
		if len(p.Refines) > 0 {
			var err error
			if rb, err = encodeRefinesCBOR(p.Refines); err != nil {
				return nil, fmt.Errorf("provenance: encode refines: %w", err)
			}
		}
		parts = append(parts, Field(rb))
	}
	if hasTail {
		var cb []byte
		if len(p.CodePins) > 0 {
			var err error
			if cb, err = encodeCodePinsCBOR(p.CodePins); err != nil {
				return nil, fmt.Errorf("provenance: encode codePins: %w", err)
			}
		}
		parts = append(parts, Field(cb))
	}
	if p.SignerPub != "" || p.SignerEpoch > 0 || hasBounds {
		parts = append(parts, Field([]byte(p.SignerPub)))
	}
	if p.SignerEpoch > 0 {
		parts = append(parts, Field(U64LE(p.SignerEpoch)))
	} else if hasBounds {
		parts = append(parts, Field(nil))
	}
	if hasBounds {
		parts = append(parts, Field(encodeProvenanceNotBefore(p)))
	}
	return Concat(parts...), nil
}

// ParseProvenance decodes SerializeProvenance bytes.
func ParseProvenance(b []byte) (Provenance, error) {
	src, next, err := takeField(b, 0)
	if err != nil {
		return Provenance{}, err
	}
	if next+8 > len(b) {
		return Provenance{}, errors.New("parse: truncated time")
	}
	t := int64(binary.LittleEndian.Uint64(b[next : next+8]))
	sig, next, err := takeField(b, next+8)
	if err != nil {
		return Provenance{}, err
	}
	mid, next, err := takeField(b, next)
	if err != nil {
		return Provenance{}, err
	}
	p := Provenance{
		Source:    string(src),
		Time:      t,
		Signature: sig,
		ModelID:   string(mid),
	}
	if next < len(b) {
		mb, afterMod, err := takeField(b, next)
		if err != nil {
			return Provenance{}, err
		}
		if len(mb) > 0 {
			var m Modality
			if err := json.Unmarshal(mb, &m); err != nil {
				return Provenance{}, fmt.Errorf("parse: modality: %w", err)
			}
			p.Modality = &m
		}
		next = afterMod
	}
	if next < len(b) {
		rb, afterRef, err := takeField(b, next)
		if err != nil {
			return Provenance{}, err
		}
		if len(rb) > 0 {
			edges, err := decodeRefinesCBOR(rb)
			if err != nil {
				return Provenance{}, fmt.Errorf("parse: refines: %w", err)
			}
			p.Refines = edges
		}
		next = afterRef
	}
	if next < len(b) {
		cb, afterPins, err := takeField(b, next)
		if err != nil {
			return Provenance{}, err
		}
		if len(cb) > 0 {
			pins, err := decodeCodePinsCBOR(cb)
			if err != nil {
				return Provenance{}, fmt.Errorf("parse: codePins: %w", err)
			}
			p.CodePins = pins
		}
		next = afterPins
	}
	if next < len(b) {
		sp, afterPub, err := takeField(b, next)
		if err != nil {
			return Provenance{}, err
		}
		p.SignerPub = string(sp)
		next = afterPub
	}
	if next < len(b) {
		if err := parseProvenanceEpochAndBounds(b, next, &p); err != nil {
			return Provenance{}, err
		}
	}
	return p, nil
}

// ProvenanceDigest is the COM-003 message signed by the originator:
// DSHA256(TagProvSig || Field(d) || SerializeProvenance(p without sig)).
func ProvenanceDigest(data []byte, p Provenance) []byte {
	unsigned := p
	unsigned.Signature = nil
	return DSHA256(Concat(TagProvSig, Field(data), SerializeProvenance(unsigned)))
}

var verifiedHDPCache [64]struct {
	mu sync.RWMutex
	m  map[[32]byte]struct{}
}

func init() {
	for i := range verifiedHDPCache {
		verifiedHDPCache[i].m = make(map[[32]byte]struct{}, 64)
	}
}

// VerifyProvenanceSignature verifies originator ECDSA signature on p fail-closed (§5):
// requires a valid SignerPub (or fallbackPubHex) and a strict low-S DER signature over ProvenanceDigest.
func VerifyProvenanceSignature(data, provBytes []byte, fallbackPubHex string) bool {
	p, err := ParseProvenance(provBytes)
	if err != nil || len(p.Signature) == 0 {
		return false
	}
	pubHex := strings.ToLower(strings.TrimSpace(p.SignerPub))
	if pubHex == "" {
		pubHex = strings.ToLower(strings.TrimSpace(fallbackPubHex))
	}
	if pubHex == "" {
		return false
	}
	return FastVerifyStrictBytes(pubHex, p.Signature, ProvenanceDigest(data, p)) == nil
}

// ComputeHDPV2 computes framed v2 H(d|p) = SHA256(TagProvV2 || Field(d) || SerializeProvenance(p))
// eliminating boundary ambiguity between variable-length plaintext data and serialized provenance (F-10).
func ComputeHDPV2(data []byte, p Provenance) []byte {
	return SHA256(Concat(TagProvV2, Field(data), SerializeProvenance(p)))
}

// VerifyHDP checks whether hdp matches canonical length-framed v2 H(d|p) over raw provBytes
// AND verifies p.Signature against p.SignerPub whenever SignerPub is committed.
func VerifyHDP(data, provBytes, hdp []byte) bool {
	if len(hdp) != 32 {
		return false
	}
	if !EqualBytes(SHA256(Concat(TagProvV2, Field(data), provBytes)), hdp) {
		return false
	}
	var key [32]byte
	copy(key[:], hdp)
	sh := &verifiedHDPCache[key[0]&63]
	sh.mu.RLock()
	_, ok := sh.m[key]
	sh.mu.RUnlock()
	if ok {
		return true
	}
	if !VerifyProvenanceSignature(data, provBytes, "") {
		return false
	}
	sh.mu.Lock()
	if len(sh.m) >= 256 {
		clear(sh.m)
	}
	sh.m[key] = struct{}{}
	sh.mu.Unlock()
	return true
}

// ComputeEH computes SHA256(E) (SHA256("") if empty).
func ComputeEH(ciphertext []byte) []byte {
	return SHA256(ciphertext)
}

// ComputeLeaf computes the sole canonical L1-bound Merkle Automaton leaf committing to:
// H(d|p) (including Refines & Modality), H(E), MPERoot, ContentSHA256, Git CommitHash, and TransitionHash.
// Collapses the split-brain between linear fragments, Git Memory Repo DAG, and Automaton transitions.
func ComputeLeaf(f Fragment) []byte {
	hdp := f.HDP
	if len(hdp) == 0 {
		hdp = ComputeHDPV2(f.Data, f.Provenance)
	}
	return SHA256(Concat(
		TagLeaf,
		pad32(hdp),
		ComputeEH(f.Ciphertext),
		pad32(f.MPERoot),
		pad32(f.ContentSHA256),
		pad32(f.CommitHash),
		pad32(f.TransitionHash),
	))
}

// ComputeLogicalLeaf computes a ciphertext-independent content commitment over HDP, MPERoot,
// ContentSHA256, CommitHash, and TransitionHash so CLKA/Borg epoch re-encryption preserves
// a stable logical leaf digest across rotation boundaries (§5 / §7).
func ComputeLogicalLeaf(f Fragment) []byte {
	hdp := f.HDP
	if len(hdp) == 0 {
		hdp = ComputeHDPV2(f.Data, f.Provenance)
	}
	return SHA256(Concat(
		TagLogicalLeaf,
		pad32(hdp),
		pad32(f.MPERoot),
		pad32(f.ContentSHA256),
		pad32(f.CommitHash),
		pad32(f.TransitionHash),
	))
}
