package receipt

import (
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// MaxMangleFacts caps input ground facts per evaluation to prevent DoS.
	MaxMangleFacts = 16384
	// MaxMangleRules caps trusted operator rules per evaluation.
	MaxMangleRules = 512
	// MaxMangleProgramBytes caps total Mangle source fed into EvalDatalog.
	MaxMangleProgramBytes = 512 << 10
	// MaxMangleDerivedFacts caps newly derived facts inside EvalProgram to prevent blowup DoS.
	MaxMangleDerivedFacts = 32768
	// MaxDerivationDepth caps recursive proof-tree height.
	MaxDerivationDepth = 128
)

var mangleFullCalls atomic.Uint64

// MangleFullCalls returns the monotonic count of operations in the nektar_lite build that
// required the full Mangle Datalog engine/parser (analogous to NLPHeuristicCalls).
func MangleFullCalls() uint64 {
	return mangleFullCalls.Load()
}

// RecordMangleFullRequired records that a proof or receipt required full Mangle evaluation.
func RecordMangleFullRequired() {
	mangleFullCalls.Add(1)
}

// CommittedFact links a ground Mangle atom back to the exact committed ABox fragment (Ref, HDP).
type CommittedFact struct {
	Atom string      `json:"atom"`
	Ref  FragmentRef `json:"ref"`
	HDP  string      `json:"hdp,omitempty"`
}

// CommittedRule links a stratified Mangle rule back to its committed TBox fragment in __ontology__.
type CommittedRule struct {
	RuleText string       `json:"ruleText"`
	Ref      *FragmentRef `json:"ref,omitempty"`
	RuleHash string       `json:"ruleHash"`
	Level    int          `json:"level,omitempty"`
}

// DerivationNode is either a base committed ABox fact leaf (FactRef != nil)
// or an intermediate derived step (Step != nil) or a stratified negation check (Negated == true).
type DerivationNode struct {
	Atom    string          `json:"atom"`
	FactRef *FragmentRef    `json:"factRef,omitempty"`
	FactHDP string          `json:"factHdp,omitempty"`
	Negated bool            `json:"negated,omitempty"`
	Step    *DerivationStep `json:"step,omitempty"`
}

// CoveredPredRef identifies an EDB predicate (and optional bound leading arguments) whose
// completeness must be proven via ABoxPrefixSliceProof (when BoundPrefix is non-empty) or
// PredicatePartitionProof (when BoundPrefix is empty) for sound offline |> or !IDB verification.
type CoveredPredRef struct {
	Predicate   string   `json:"predicate"`
	BoundPrefix []string `json:"boundPrefix,omitempty"`
}

// AggregationRow records one canonically sorted body witness row feeding a `|> do fn:group_by(...)` group.
type AggregationRow struct {
	Bindings map[string]string `json:"bindings"`
	Premises []DerivationNode  `json:"premises"`
}

// AggregationProof binds a Mangle `|> do fn:group_by(...)` aggregation step to its canonically sorted,
// completeness-proven input witness rows so neither forged outputs nor omitted group rows can verify offline.
type AggregationProof struct {
	TransformText  string            `json:"transformText"`
	GroupKeyVals   map[string]string `json:"groupKeyVals,omitempty"`
	SortedBodyRows []AggregationRow  `json:"sortedBodyRows"`
	CoveredPreds   []CoveredPredRef  `json:"coveredPreds,omitempty"`
}

// DerivationStep is an independently verifiable modus-ponens (or Mangle transform/aggregation) proof step:
// substituting Bindings into RuleText yields DerivedAtom from verified Premises (Paper §8).
type DerivationStep struct {
	DerivedAtom string            `json:"derivedAtom"`
	RuleRef     *FragmentRef      `json:"ruleRef,omitempty"`
	RuleHash    string            `json:"ruleHash"`
	RuleText    string            `json:"ruleText"`
	Bindings    map[string]string `json:"bindings,omitempty"`
	Premises    []DerivationNode  `json:"premises"`
	Aggregation *AggregationProof `json:"aggregation,omitempty"`
}

// FactVerifier confirms that ref holds a committed ABox fragment matching expectedHDP containing atom.
type FactVerifier func(ref FragmentRef, expectedHDP string, atom string) error

// RuleVerifier confirms that a TBox rule with (ref, ruleHash, ruleText) is committed in __ontology__.
type RuleVerifier func(ref *FragmentRef, ruleHash string, ruleText string) error

// NegationVerifier confirms under closed-world stratified evaluation that positiveAtom is NOT entailed.
type NegationVerifier func(positiveAtom string) error

// AxiomKind names a supported DL-Lite / OWL 2 RL / deontic legislative axiom compiled to Mangle Datalog.
type AxiomKind string

const (
	AxiomSubClassOf          AxiomKind = "subClassOf"          // Subject ⊑ Object
	AxiomSubPropertyOf       AxiomKind = "subPropertyOf"       // Subject ⊑ Object (role hierarchy)
	AxiomDomain              AxiomKind = "domain"              // dom(Subject) ⊑ Object
	AxiomRange               AxiomKind = "range"               // ran(Subject) ⊑ Object
	AxiomInverseOf           AxiomKind = "inverseOf"           // Subject ≡ Object^-
	AxiomTransitiveProperty  AxiomKind = "transitiveProperty"  // Subject^+ ⊑ Subject
	AxiomSymmetricProperty   AxiomKind = "symmetricProperty"   // owl:SymmetricProperty (prp-symp)
	AxiomIrreflexiveProperty AxiomKind = "irreflexiveProperty" // owl:IrreflexiveProperty (prp-irp)
	AxiomFunctionalProperty  AxiomKind = "functionalProperty"  // owl:FunctionalProperty (prp-fp)
	AxiomPropertyChain       AxiomKind = "propertyChain"       // owl:propertyChainAxiom ("p1,p2" -> Object, prp-spo2)
	AxiomSameAs              AxiomKind = "sameAs"              // owl:sameAs + congruence (eq-sym/trans/rep-*)
	AxiomDifferentFrom       AxiomKind = "differentFrom"       // owl:differentFrom (eq-diff1)
	AxiomDisjointWith        AxiomKind = "disjointWith"        // Subject ⊓ Object ⊑ ⊥ (cax-dw)
	AxiomComplementOf        AxiomKind = "complementOf"        // owl:complementOf (cls-com)
	AxiomDeonticObligation   AxiomKind = "obligation"          // Role Subject obligated to perform Object
	AxiomDeonticProhibition  AxiomKind = "prohibition"         // Role Subject prohibited from performing Object
	AxiomDeonticPermission   AxiomKind = "permission"          // Role Subject permitted to perform Object
	AxiomMangleRule          AxiomKind = "mangleRule"          // Custom stratified Mangle clause in RuleText
)

// OntologyAxiom is an immutable, CBOR-hashed TBox rule committed into the __ontology__ shard (Paper §§7-8).
type OntologyAxiom struct {
	ID       string    `json:"id"`
	Kind     AxiomKind `json:"kind"`
	Subject  string    `json:"subject,omitempty"`
	Object   string    `json:"object,omitempty"`
	RuleText string    `json:"ruleText,omitempty"`
	Level    int       `json:"level,omitempty"`
	Hash     string    `json:"hash,omitempty"`
}

// ConsistencyReport summarizes DL-Lite disjointness conflicts and deontic violations derived
// from committed ABox facts under committed TBox axioms.
type ConsistencyReport struct {
	Consistent        bool     `json:"consistent"`
	Conflicts         []string `json:"conflicts,omitempty"`
	DeonticViolations []string `json:"deonticViolations,omitempty"`
}

// ComputeAxiomHash computes the canonical RFC 8949 CBOR commitment hash for ax.
func ComputeAxiomHash(ax OntologyAxiom) (string, error) {
	if ax.Level < 0 || ax.Level > 100 {
		return "", fmt.Errorf("ontology: axiom level %d out of [0, 100]", ax.Level)
	}
	m := cbor.Map{
		{Key: uint64(0), Val: strings.TrimSpace(ax.ID)},
		{Key: uint64(1), Val: string(ax.Kind)},
		{Key: uint64(2), Val: strings.TrimSpace(ax.Subject)},
		{Key: uint64(3), Val: strings.TrimSpace(ax.Object)},
		{Key: uint64(4), Val: strings.TrimSpace(ax.RuleText)},
	}
	if ax.Level > 0 {
		m = append(m, cbor.Pair{Key: uint64(5), Val: uint64(ax.Level)})
	}
	h, err := core.HashCBOR(core.TagOntologyV1, m)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h), nil
}

// ComputeRuleHash computes a canonical domain-separated hash over a single Mangle rule string.
func ComputeRuleHash(ruleText string) string {
	norm := strings.TrimSpace(ruleText)
	if norm != "" && !strings.HasSuffix(norm, ".") {
		norm += "."
	}
	return hex.EncodeToString(core.DSHA256(core.Concat(core.TagOntologyV1, []byte(norm))))
}
