package core

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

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
	TargetHDP       string         `json:"targetHdp"`  // 32-byte lowercase hex H(d_i || p_i)
	TargetLeaf      string         `json:"targetLeaf"` // 32-byte lowercase hex Leaf_i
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
	Source             string           `json:"source"`
	Time               int64            `json:"time"` // unix seconds
	Signature          []byte           `json:"signature"`
	ModelID            string           `json:"modelId"`
	Modality           *Modality        `json:"modality,omitempty"`
	Refines            []RefinementEdge `json:"refines,omitempty"`
	CodePins           []CodePinRef     `json:"codePins,omitempty"`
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
// Genesis only accepts ingestion symbols (remember/snapshot); halted is a terminal sink; halt is only
// reachable from accepting states anchored/grounded.
func EvalAutomatonPhase(cur AutomatonPhase, sym AutomatonSymbol) (AutomatonPhase, bool) {
	if cur == "" {
		cur = AutomatonPhaseGenesis
	}
	if cur == AutomatonPhaseHalted {
		return "", false
	}
	switch cur {
	case AutomatonPhaseGenesis:
		if sym == AutomatonSymRemember || sym == AutomatonSymSnapshot {
			return AutomatonPhaseIngested, true
		}
		return "", false
	case AutomatonPhaseIngested, AutomatonPhaseAnchored, AutomatonPhaseGrounded, AutomatonPhaseRevised:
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
	FromPhase    string      `json:"fromPhase,omitempty"`    // finite control state q_i in Q
	Symbol       string      `json:"symbol,omitempty"`       // finite input symbol sigma in Sigma
	ToPhase      string      `json:"toPhase,omitempty"`      // finite control target state q_j in Q
	SignerPub    string      `json:"signerPub,omitempty"`    // 33B compressed signer pubkey hex
	SignatureHex string      `json:"signatureHex,omitempty"` // strict low-S DER ECDSA signature hex
	StateVersion uint64      `json:"stateVersion,omitempty"` // 0 = legacy NextStepStateQ, 2 = NextStepStateQWithControl
	Hash         []byte      `json:"h,omitempty"`            // 32B DSHA256(TagTransitionV1 || CBOR(body))
	Extra        []cbor.Pair `json:"-"`                      // preserved non-critical odd CBOR extension keys
}

func (tr TransitionRecord) cborBody() (cbor.Map, error) {
	m := cbor.Map{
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
	m = appendTransitionExtraPairs(m, tr)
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

// NextStepStateQ computes the pure wall-clock-free automaton state q_j = delta(q_i, sigma)
// (Timestamp stays strictly on the outer TransitionRecord, Paper §3).
//
//nolint:revive // exported API signature
func NextStepStateQ(prevQ, inputDigest, commitHash, treeHash, policyHash, ontologyHash []byte) ([]byte, error) {
	return HashCBOR(TagStateQ, cbor.Map{
		{Key: uint64(0), Val: pad32(prevQ)},
		{Key: uint64(1), Val: pad32(inputDigest)},
		{Key: uint64(2), Val: pad32(commitHash)},
		{Key: uint64(3), Val: pad32(treeHash)},
		{Key: uint64(4), Val: pad32(policyHash)},
		{Key: uint64(5), Val: pad32(ontologyHash)},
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
	m := KnownKeyRange(1, 11)
	m[13] = struct{}{}
	m[15] = struct{}{}
	m[17] = struct{}{}
	m[19] = struct{}{}
	m[21] = struct{}{}
	m[23] = struct{}{}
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
	if err = decodeTransitionExtraPairs(m, &tr); err != nil {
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
	firstSigner  string
	lastSigner   string
}

func verifySingleTransitionStep(i int, tr TransitionRecord, cur *transitionChainCursor, opts TransitionVerifyOptions) error {
	if i > 0 && tr.Seq != cur.prevSeq+1 {
		return fmt.Errorf("transition[%d] seq=%d: expected contiguous seq %d", i, tr.Seq, cur.prevSeq+1)
	}
	if i > 0 && cur.prevShard != "" && tr.Shard != cur.prevShard {
		return fmt.Errorf("transition[%d] seq=%d: shard mismatch (got %q want %q)", i, tr.Seq, tr.Shard, cur.prevShard)
	}
	if len(tr.PrevStateQ) != 32 || !EqualBytes(tr.PrevStateQ, cur.curQ) {
		return fmt.Errorf("transition[%d] seq=%d: prevStateQ link broken", i, tr.Seq)
	}
	if tr.FromPhase == "" || tr.Symbol == "" || tr.ToPhase == "" {
		return fmt.Errorf("transition[%d] seq=%d: missing mandatory finite automaton phase/symbol fields", i, tr.Seq)
	}
	fromP, sym, toP := AutomatonPhase(tr.FromPhase), AutomatonSymbol(tr.Symbol), AutomatonPhase(tr.ToPhase)
	if cur.phaseTracked && fromP != cur.curPhase {
		return fmt.Errorf("transition[%d] seq=%d: phase continuity broken (got %q want %q)", i, tr.Seq, fromP, cur.curPhase)
	}
	if wantPhase, okP := EvalAutomatonPhase(fromP, sym); !okP || wantPhase != toP {
		return fmt.Errorf("transition[%d] seq=%d: invalid finite automaton delta(%q, %q) -> %q", i, tr.Seq, fromP, sym, toP)
	}
	wantNextQ, err := expectedNextStateQForRecord(tr)
	if err != nil || len(tr.NextStateQ) != 32 || !EqualBytes(tr.NextStateQ, wantNextQ) {
		return fmt.Errorf("transition[%d] seq=%d: nextStateQ mismatch: %w", i, tr.Seq, err)
	}
	cur.curPhase, cur.phaseTracked = toP, true
	if wantHash, hErr := ComputeTransitionHash(tr); hErr != nil || len(tr.Hash) != 32 || !EqualBytes(tr.Hash, wantHash) {
		return fmt.Errorf("transition[%d] seq=%d: hash mismatch: %w", i, tr.Seq, hErr)
	}
	if sErr := VerifyTransitionSignature(tr, opts.ExpectedSignerPub); sErr != nil {
		return fmt.Errorf("transition[%d] seq=%d: signature invalid: %w", i, tr.Seq, sErr)
	}
	signer := strings.ToLower(strings.TrimSpace(tr.SignerPub))
	if err := checkTransitionSignerContinuity(i, tr.Seq, signer, cur, opts); err != nil {
		return err
	}
	cur.curQ, cur.prevSeq, cur.prevShard = wantNextQ, tr.Seq, tr.Shard
	return nil
}

// VerifyTransitionChain replays an ordered slice of TransitionRecords starting from baseQ
// (Zero32Bytes() when baseQ is empty), mandating each record's CBOR commitment hash, PrevStateQ
// continuity, contiguous Seq/Shard progression, finite control delta(FromPhase, Symbol) = ToPhase,
// strict low-S DER ECDSA signature, signer continuity, and deterministic NextStepStateQ transition (Paper §2-§3).
func VerifyTransitionChain(baseQ []byte, records []TransitionRecord) ([]byte, error) {
	res, err := VerifyTransitionChainWithOptions(baseQ, records, TransitionVerifyOptions{})
	if err != nil {
		return nil, err
	}
	return res.FinalQ, nil
}

// VerifyTransitionChainForSigner is like VerifyTransitionChain and additionally pins every
// record's SignerPub to expectedSignerPub when non-empty.
func VerifyTransitionChainForSigner(baseQ []byte, records []TransitionRecord, expectedSignerPub string) ([]byte, error) {
	res, err := VerifyTransitionChainWithOptions(baseQ, records, TransitionVerifyOptions{ExpectedSignerPub: expectedSignerPub})
	if err != nil {
		return nil, err
	}
	return res.FinalQ, nil
}

// Fragment is the canonical unit of Nektar verifiable memory: (d, p, H(d|p), E(d)),
// optionally enriched with a tree path, volumetric CHIRP content commitment, L1-bound MPE root,
// and v3 bidirectional Git CommitHash + Automaton TransitionHash commitments.
