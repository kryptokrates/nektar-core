package core

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"
)

// TransitionStateVersionControl identifies the v2 wall-clock-free NextStepStateQ formula that
// binds finite control state (FromPhase, Symbol, ToPhase) and SignerPub into q_j (Paper §3).
const TransitionStateVersionControl uint64 = 2

var (
	// ErrTransitionPhaseDecode indicates a corrupt or incomplete prior TransitionRecord CBOR payload.
	ErrTransitionPhaseDecode = errors.New("transition: cannot decode prior automaton phase")
	// ErrTransitionUnsigned indicates a missing signerPub or signing callback when building a TransitionRecord.
	ErrTransitionUnsigned = errors.New("transition: missing signerPub or signFn")
	// ErrShardHalted indicates a write/revision/forget attempt against a shard in terminal phase "halted".
	ErrShardHalted = errors.New("automaton: shard is halted (terminal accepting state)")
	// ErrShardForgotten indicates an attempted resurrection from absorbing tombstone phase "forgotten".
	ErrShardForgotten = errors.New("automaton: forgotten tombstone state is absorbing and cannot be resurrected")
	// ErrTransitionNotAccepting indicates an execution trace failed the L_ver(A') accepting predicate delta*(q_0, w) in F.
	ErrTransitionNotAccepting = errors.New("automaton: final phase is not an accepting state in F")
)

// TransitionVerifyOptions configures strict Merkle Automaton trace replay (Paper §3).
type TransitionVerifyOptions struct {
	ExpectedSignerPub string
	BasePhase         AutomatonPhase
	RequireAccepting  bool
	AllowSignerChange bool
	AllowedSigners    map[string]bool
}

// TransitionChainResult summarizes a verified Merkle Automaton trace gamma_n.
type TransitionChainResult struct {
	FinalQ         []byte
	FinalPhase     AutomatonPhase
	Accepting      bool
	Count          int
	FirstSignerPub string
	LastSignerPub  string
}

// NextStepStateQWithControl computes the wall-clock-free v2 automaton state
// q_j = delta(q_i, sigma) binding the finite control tuple (FromPhase, Symbol, ToPhase)
// and SignerPub in addition to the content/policy/ontology commitments (Paper §3).
//
//nolint:revive // explicit cryptographic preimage arguments
func NextStepStateQWithControl(
	prevQ, inputDigest, commitHash, treeHash, policyHash, ontologyHash []byte,
	fromPhase AutomatonPhase,
	sym AutomatonSymbol,
	toPhase AutomatonPhase,
	signerPub string,
) ([]byte, error) {
	return HashCBOR(TagStateQ, cbor.Map{
		{Key: uint64(0), Val: pad32(prevQ)},
		{Key: uint64(1), Val: pad32(inputDigest)},
		{Key: uint64(2), Val: pad32(commitHash)},
		{Key: uint64(3), Val: pad32(treeHash)},
		{Key: uint64(4), Val: pad32(policyHash)},
		{Key: uint64(5), Val: pad32(ontologyHash)},
		{Key: uint64(6), Val: TransitionStateVersionControl},
		{Key: uint64(7), Val: string(fromPhase)},
		{Key: uint64(8), Val: string(sym)},
		{Key: uint64(9), Val: string(toPhase)},
		{Key: uint64(10), Val: strings.ToLower(strings.TrimSpace(signerPub))},
	})
}

func expectedNextStateQForRecord(tr TransitionRecord) ([]byte, error) {
	switch tr.StateVersion {
	case 0:
		return NextStepStateQ(tr.PrevStateQ, tr.InputDigest, tr.CommitHash, tr.TreeHash, tr.PolicyHash, tr.OntologyHash)
	case TransitionStateVersionControl:
		return NextStepStateQWithControl(
			tr.PrevStateQ, tr.InputDigest, tr.CommitHash, tr.TreeHash, tr.PolicyHash, tr.OntologyHash,
			AutomatonPhase(tr.FromPhase), AutomatonSymbol(tr.Symbol), AutomatonPhase(tr.ToPhase), tr.SignerPub,
		)
	default:
		return nil, fmt.Errorf("unsupported transition stateVersion %d", tr.StateVersion)
	}
}

func checkTransitionSignerContinuity(i int, seq int64, signer string, cur *transitionChainCursor, opts TransitionVerifyOptions) error {
	if len(opts.AllowedSigners) > 0 && !opts.AllowedSigners[signer] {
		return fmt.Errorf("transition[%d] seq=%d: signer %s not in allowed signer set", i, seq, signer)
	}
	if cur.firstSigner == "" {
		cur.firstSigner = signer
	}
	if !opts.AllowSignerChange && opts.ExpectedSignerPub == "" && len(opts.AllowedSigners) == 0 && cur.lastSigner != "" && signer != cur.lastSigner {
		return fmt.Errorf("transition[%d] seq=%d: signer discontinuity (%s != %s)", i, seq, signer, cur.lastSigner)
	}
	cur.lastSigner = signer
	return nil
}

// VerifyTransitionChainWithOptions replays gamma_n starting from (baseQ, opts.BasePhase), enforces
// CBOR integrity, hash/phase continuity, signer continuity, and optionally delta*(q_0, w) in F.
func VerifyTransitionChainWithOptions(baseQ []byte, records []TransitionRecord, opts TransitionVerifyOptions) (TransitionChainResult, error) {
	initQ := pad32(baseQ)
	curPhase := AutomatonPhaseGenesis
	phaseTracked := EqualBytes(initQ, Zero32Bytes())
	if opts.BasePhase != "" {
		curPhase = opts.BasePhase
		phaseTracked = true
	}
	cur := transitionChainCursor{
		curQ:         initQ,
		curPhase:     curPhase,
		phaseTracked: phaseTracked,
	}
	for i, tr := range records {
		if err := verifySingleTransitionStep(i, tr, &cur, opts); err != nil {
			return TransitionChainResult{}, err
		}
	}
	accepting := IsAcceptingAutomatonPhase(cur.curPhase)
	if opts.RequireAccepting && !accepting {
		return TransitionChainResult{}, fmt.Errorf("%w: phase=%q", ErrTransitionNotAccepting, cur.curPhase)
	}
	return TransitionChainResult{
		FinalQ:         cur.curQ,
		FinalPhase:     cur.curPhase,
		Accepting:      accepting,
		Count:          len(records),
		FirstSignerPub: cur.firstSigner,
		LastSignerPub:  cur.lastSigner,
	}, nil
}

// HasAcceptingPhase reports whether any transition record in records enters an accepting state in F.
func HasAcceptingPhase(records []TransitionRecord) bool {
	for _, tr := range records {
		if IsAcceptingAutomatonPhase(AutomatonPhase(tr.ToPhase)) {
			return true
		}
	}
	return false
}

// BasePhaseFromTransitions returns the starting control phase for an incremental transition slice.
func BasePhaseFromTransitions(baseStateQ []byte, records []TransitionRecord) string {
	if len(baseStateQ) > 0 && len(records) > 0 {
		return records[0].FromPhase
	}
	return ""
}

// ResolvePrevAutomatonPhase decodes the latest TransitionRecord CBOR and fails closed if corrupt or missing ToPhase.
func ResolvePrevAutomatonPhase(bodyCBOR []byte) (AutomatonPhase, error) {
	if len(bodyCBOR) == 0 {
		return AutomatonPhaseGenesis, nil
	}
	dec, err := DecodeTransitionCBOR(bodyCBOR)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrTransitionPhaseDecode, err)
	}
	if dec.ToPhase == "" {
		return "", fmt.Errorf("%w: empty toPhase", ErrTransitionPhaseDecode)
	}
	return AutomatonPhase(dec.ToPhase), nil
}

// BuildTransitionSpec specifies one deterministic v2 Merkle Automaton step (Paper §3).
type BuildTransitionSpec struct {
	Shard         string
	Seq           int64
	PrevStateQ    []byte
	FromPhase     AutomatonPhase
	Symbol        AutomatonSymbol
	InputDigest   []byte
	CommitHash    string
	TreeHash      string
	PolicyHash    string
	OntologyHash  string
	Timestamp     int64
	SignerPub     string
	SignFn        func([]byte) ([]byte, error)
	AllowUnsigned bool
}

// BuildSignedTransition validates delta(FromPhase, Symbol), computes v2 NextStepStateQWithControl,
// signs under "nektar:transition-sig", computes Hash, and encodes canonical RFC 8949 CBOR.
func BuildSignedTransition(spec BuildTransitionSpec) (TransitionRecord, []byte, error) {
	commitHashBytes, _ := hex.DecodeString(strings.TrimSpace(spec.CommitHash))
	treeHashBytes, _ := hex.DecodeString(strings.TrimSpace(spec.TreeHash))
	polBytes, _ := hex.DecodeString(strings.TrimSpace(spec.PolicyHash))
	ontBytes, _ := hex.DecodeString(strings.TrimSpace(spec.OntologyHash))

	fromPhase := spec.FromPhase
	if fromPhase == "" {
		fromPhase = AutomatonPhaseGenesis
	}
	sym := spec.Symbol
	if sym == "" {
		sym = AutomatonSymRemember
	}
	if fromPhase == AutomatonPhaseHalted {
		return TransitionRecord{}, nil, ErrShardHalted
	}
	if fromPhase == AutomatonPhaseForgotten {
		return TransitionRecord{}, nil, ErrShardForgotten
	}
	toPhase, okP := EvalAutomatonPhase(fromPhase, sym)
	if !okP {
		return TransitionRecord{}, nil, fmt.Errorf("automaton: invalid transition delta(%q, %q)", fromPhase, sym)
	}
	signerPub := strings.ToLower(strings.TrimSpace(spec.SignerPub))
	if !spec.AllowUnsigned && (spec.SignFn == nil || signerPub == "") {
		return TransitionRecord{}, nil, ErrTransitionUnsigned
	}
	nextQBytes, err := NextStepStateQWithControl(
		spec.PrevStateQ, spec.InputDigest, commitHashBytes, treeHashBytes, polBytes, ontBytes,
		fromPhase, sym, toPhase, signerPub,
	)
	if err != nil {
		return TransitionRecord{}, nil, fmt.Errorf("automaton: compute nextStateQ: %w", err)
	}
	tr := TransitionRecord{
		Shard:        spec.Shard,
		Seq:          spec.Seq,
		PrevStateQ:   pad32(spec.PrevStateQ),
		InputDigest:  pad32(spec.InputDigest),
		NextStateQ:   nextQBytes,
		CommitHash:   commitHashBytes,
		TreeHash:     treeHashBytes,
		PolicyHash:   polBytes,
		OntologyHash: ontBytes,
		Timestamp:    spec.Timestamp,
		FromPhase:    string(fromPhase),
		Symbol:       string(sym),
		ToPhase:      string(toPhase),
		StateVersion: TransitionStateVersionControl,
	}
	if spec.SignFn != nil && signerPub != "" {
		if sErr := SignTransitionRecord(&tr, signerPub, spec.SignFn); sErr != nil {
			return TransitionRecord{}, nil, fmt.Errorf("automaton: sign transition: %w", sErr)
		}
	}
	trHash, hErr := ComputeTransitionHash(tr)
	if hErr != nil {
		return TransitionRecord{}, nil, fmt.Errorf("automaton: compute transition hash: %w", hErr)
	}
	tr.Hash = trHash
	rawCBOR, eErr := EncodeTransitionCBOR(tr)
	if eErr != nil {
		return TransitionRecord{}, nil, fmt.Errorf("automaton: encode transition CBOR: %w", eErr)
	}
	return tr, rawCBOR, nil
}
