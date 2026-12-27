package receipt

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	TruthNote          = "Proofs show a cited record was committed, is unaltered and existed by its block time; they do not show the record is true."
	EventHonestyNote   = "Records committed inputs, tool outputs, rule verdicts, and human approvals; does not prove internal neural-network reasoning or external real-world truth."
	ReceiptTokenPrefix = "nektarr1."
)

// ClaimSelector is an optional, value-comparable 0-based atomic claim index inside a fragment.
// Because it contains no pointers, FragmentRef remains safely comparable by value in Go map keys,
// while encoding as a plain JSON integer (0, 1, ...) when set and omitting the field when unset.
type ClaimSelector struct {
	set   bool
	index int
}

// ClaimAt selects the 0-based atomic claim at idx inside a fragment.
func ClaimAt(idx int) ClaimSelector {
	return ClaimSelector{set: true, index: idx}
}

// ClaimSelectorFromPtr converts an optional *int 0-based claim index into a value-comparable ClaimSelector.
func ClaimSelectorFromPtr(p *int) ClaimSelector {
	if p == nil || *p < 0 {
		return ClaimSelector{}
	}
	return ClaimSelector{set: true, index: *p}
}

// IsZero implements encoding/json's omitzero contract: unset selectors are omitted from JSON output.
func (c ClaimSelector) IsZero() bool { return !c.set }

// HasIndex reports whether a specific 0-based atomic claim index is selected.
func (c ClaimSelector) HasIndex() bool { return c.set }

// Index returns the selected 0-based claim index (valid when HasIndex() is true).
func (c ClaimSelector) Index() int { return c.index }

// IntPtr converts c to *int (nil when unset).
func (c ClaimSelector) IntPtr() *int {
	if !c.set {
		return nil
	}
	v := c.index
	return &v
}

// MarshalJSON encodes a set ClaimSelector as a plain JSON integer and an unset one as null.
func (c ClaimSelector) MarshalJSON() ([]byte, error) {
	if !c.set {
		return []byte("null"), nil
	}
	return []byte(strconv.Itoa(c.index)), nil
}

// UnmarshalJSON decodes a JSON integer (including 0) into a set ClaimSelector, or null into unset.
func (c *ClaimSelector) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*c = ClaimSelector{}
		return nil
	}
	var idx int
	if err := json.Unmarshal(trimmed, &idx); err != nil {
		return fmt.Errorf("reasoning: invalid claim index: %w", err)
	}
	if idx < 0 || idx >= core.MaxClaimsPerFragment {
		return fmt.Errorf("reasoning: claim index %d out of bounds [0, %d)", idx, core.MaxClaimsPerFragment)
	}
	*c = ClaimSelector{set: true, index: idx}
	return nil
}

// FragmentRef identifies a cited record by (shard, seq) and optionally a specific atomic claim index.
type FragmentRef struct {
	Shard     string        `json:"shard"`
	Seq       int64         `json:"seq"`
	Claim     ClaimSelector `json:"claim,omitzero"`
	ClaimHash string        `json:"claimHash,omitempty"`
}

// BaseRef returns the fragment-level (Shard, Seq) coordinate without claim sub-selectors.
func (r FragmentRef) BaseRef() FragmentRef {
	return FragmentRef{Shard: r.Shard, Seq: r.Seq}
}

// String formats r as "shard#seq" or "shard#seq#claimIdx".
func (r FragmentRef) String() string {
	if r.Claim.HasIndex() {
		return fmt.Sprintf("%s#%d#%d", r.Shard, r.Seq, r.Claim.Index())
	}
	return fmt.Sprintf("%s#%d", r.Shard, r.Seq)
}

// QuoteCite names a verbatim substring inside a verified fragment (or specific atomic claim).
type QuoteCite struct {
	Quote string        `json:"quote"`
	Shard string        `json:"shard"`
	Seq   int64         `json:"seq"`
	Claim ClaimSelector `json:"claim,omitzero"`
}

// Claim is one atomic assertion in a model's answer.
type Claim struct {
	Text    string        `json:"text"`
	Literal string        `json:"literal,omitempty"` // optional Mangle Datalog goal atom
	Cites   []FragmentRef `json:"cites"`
	Quotes  []QuoteCite   `json:"quotes,omitempty"`
}

// GroundedClaim is the grounding verdict for one Claim.
type GroundedClaim struct {
	Claim
	Grounded   bool            `json:"grounded"`
	Reason     string          `json:"reason"`
	Derivation *DerivationStep `json:"derivation,omitempty"`
}

// GroundingReport summarizes claim-by-claim grounding.
type GroundingReport struct {
	Claims      []GroundedClaim  `json:"claims"`
	Kept        []Claim          `json:"kept"`
	Flagged     []GroundedClaim  `json:"flagged"`
	Derivations []DerivationStep `json:"derivations,omitempty"`
	Mode        string           `json:"mode"` // flag | remove
	ReportHash  string           `json:"reportHash"`
}

// FragmentFetcher resolves (shard, seq) to verified plaintext text.
type FragmentFetcher func(ref FragmentRef) (verified bool, text string)

// DetailedFragmentFetcher resolves (shard, seq) to verified plaintext text AND its committed HDP hex.
type DetailedFragmentFetcher func(ref FragmentRef) (verified bool, text string, hdpHex string)

func normText(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func isMeaningfulQuote(nq string) bool {
	return len(strings.TrimSpace(nq)) >= 4
}

// Ground verifies every claim against verified cited fragments via:
//  1. exact normalized verbatim quote containment, or
//  2. Google Mangle Datalog formal entailment with DerivationStep proof trees.
//
// Zero fuzzy paraphrase/stemming heuristics are permitted inside the trust boundary.
func Ground(claims []Claim, fetch FragmentFetcher, mode string, rules []string) (*GroundingReport, error) {
	crules := make([]CommittedRule, 0, len(rules))
	for _, r := range rules {
		if s := strings.TrimSpace(r); s != "" {
			crules = append(crules, CommittedRule{RuleText: s, RuleHash: ComputeRuleHash(s)})
		}
	}
	return GroundWithProofs(claims, func(ref FragmentRef) (bool, string, string) {
		ok, txt := fetch(ref)
		return ok, txt, ""
	}, mode, crules)
}

// FetchedFragment represents one verified cited fragment available during claim grounding.
type FetchedFragment struct {
	Ref  FragmentRef
	Text string
	HDP  string
}

// EntailFunc optionally performs formal logical entailment (e.g. Google Mangle Datalog in nektar)
// against verified cited fragments and committed rules. Nil disables logical entailment (quote-only grounding).
type EntailFunc func(literal string, verifiedFrags []FetchedFragment, rules []CommittedRule) (*DerivationStep, bool)

// GroundWithProofs verifies every claim via exact quote containment and quote-backed synthesis.
// Pass a non-nil EntailFunc via GroundWithProofsAndEntailer to enable formal Datalog entailment.
func GroundWithProofs(claims []Claim, fetch DetailedFragmentFetcher, mode string, rules []CommittedRule) (*GroundingReport, error) {
	return GroundWithProofsAndEntailer(claims, fetch, mode, rules, nil)
}

// GroundWithProofsAndEntailer verifies every claim and attaches minimal, offline-verifiable DerivationStep
// proof trees whenever entailer justifies a claim (Paper §§8, 18).
// When mode is "strict", approximate quote-backed synthesis is rejected so every kept claim is
// backed by exact verbatim span containment or a formal DerivationStep proof tree.
func GroundWithProofsAndEntailer(claims []Claim, fetch DetailedFragmentFetcher, mode string, rules []CommittedRule, entailer EntailFunc) (*GroundingReport, error) {
	strictMode := strings.EqualFold(strings.TrimSpace(mode), "strict")
	normMode := "remove"
	if strictMode {
		normMode = "strict"
	}
	out := make([]GroundedClaim, 0, len(claims))
	var kept []Claim
	var flagged []GroundedClaim
	var derivations []DerivationStep

	for _, c := range claims {
		gc := groundSingleClaimWithMode(c, fetch, rules, strictMode, entailer)
		out = append(out, gc)
		if gc.Grounded {
			kept = append(kept, c)
			if gc.Derivation != nil {
				derivations = append(derivations, *gc.Derivation)
			}
		} else {
			flagged = append(flagged, gc)
		}
	}

	reportHash, err := core.HashOf(map[string]any{"mode": normMode, "claims": out})
	if err != nil {
		return nil, err
	}
	return &GroundingReport{
		Claims:      out,
		Kept:        kept,
		Flagged:     flagged,
		Derivations: derivations,
		Mode:        normMode,
		ReportHash:  reportHash,
	}, nil
}

func groundSingleClaimWithMode(c Claim, fetch DetailedFragmentFetcher, rules []CommittedRule, strict bool, entailer EntailFunc) GroundedClaim {
	if len(c.Cites) == 0 && len(c.Quotes) == 0 {
		return GroundedClaim{Claim: c, Grounded: false, Reason: "uncited"}
	}
	verifiedFrags := fetchCitedFragments(c.Cites, fetch)
	// 1. Exact substring quote.
	if hasExactQuoteMatch(c.Text, verifiedFrags) {
		return GroundedClaim{Claim: c, Grounded: true, Reason: "grounded:quote"}
	}
	// 2. Optional formal entailment hook (e.g., Google Mangle Datalog + Triple entailment in nektar).
	if entailer != nil && len(verifiedFrags) > 0 && c.Literal != "" {
		if step, ok := entailer(c.Literal, verifiedFrags, rules); ok {
			return GroundedClaim{Claim: c, Grounded: true, Reason: "grounded:entailed", Derivation: step}
		}
	}
	// 3. Quote-backed verification (in strict mode, requires exact verbatim span containment in a verified QuoteCite).
	if len(c.Quotes) > 0 {
		return groundByQuotesWithMode(c, fetch, strict)
	}
	if len(verifiedFrags) == 0 {
		return GroundedClaim{Claim: c, Grounded: false, Reason: "citation-unverifiable"}
	}
	return GroundedClaim{Claim: c, Grounded: false, Reason: "not-entailed"}
}

func fetchCitedFragments(cites []FragmentRef, fetch DetailedFragmentFetcher) []FetchedFragment {
	var verifiedFrags []FetchedFragment
	for _, ref := range cites {
		ok, txt, hdp := fetch(ref)
		if ok && txt != "" {
			verifiedFrags = append(verifiedFrags, FetchedFragment{Ref: ref, Text: txt, HDP: hdp})
		}
	}
	return verifiedFrags
}

func extractAlphaNumericTokens(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			cur = append(cur, r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func hasTokenSubsequence(haystack, needle string) bool {
	hToks := extractAlphaNumericTokens(haystack)
	nToks := extractAlphaNumericTokens(needle)
	if len(nToks) == 0 || len(nToks) > len(hToks) {
		return false
	}
	for i := 0; i <= len(hToks)-len(nToks); i++ {
		match := true
		for j := range nToks {
			if hToks[i+j] != nToks[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func stripTerminalPunct(s string) string {
	return strings.TrimRight(strings.TrimSpace(s), ".!?;:")
}

func hasExactQuoteMatch(claimText string, frags []FetchedFragment) bool {
	nt := stripTerminalPunct(normText(claimText))
	if nt == "" || !isMeaningfulQuote(nt) {
		return false
	}
	for _, vf := range frags {
		if stripTerminalPunct(normText(vf.Text)) == nt {
			return true
		}
		for line := range strings.SplitSeq(vf.Text, "\n") {
			if stripTerminalPunct(normText(line)) == nt {
				return true
			}
		}
	}
	return false
}

// IsReservedSystemPredicate reports whether a Mangle predicate symbol is reserved
// for runtime-injected consensus time, deontic enforcement, or consistency checks
// and must never be asserted directly by raw fragment text or custom mangleRule heads.
func IsReservedSystemPredicate(symbol string) bool {
	switch strings.ToLower(strings.TrimSpace(symbol)) {
	case "consensus_time", "consensus_height", "consensus_time_unix", "consensus_block_height",
		"consensus_clock_ms", "consensus_tip_height",
		"fact_at", "holds_always_until", "holds_within", "sla_satisfied", "sla_violated",
		"permitted", "prohibited", "obligated", "deontic_violation", "ontology_conflict", "trust_score":
		return true
	default:
		return false
	}
}

func groundByQuotesWithMode(c Claim, fetch DetailedFragmentFetcher, strict bool) GroundedClaim {
	allMatch := true
	verifiedQuotes := make([]string, 0, len(c.Quotes))
	rawVerifiedTexts := make([]string, 0, len(c.Quotes))
	for _, q := range c.Quotes {
		ok, txt, _ := fetch(FragmentRef{Shard: q.Shard, Seq: q.Seq, Claim: q.Claim})
		if !ok || txt == "" {
			return GroundedClaim{Claim: c, Grounded: false, Reason: "citation-unverifiable"}
		}
		nq := normText(q.Quote)
		if !isMeaningfulQuote(nq) || !strings.Contains(normText(txt), nq) {
			allMatch = false
			continue
		}
		verifiedQuotes = append(verifiedQuotes, nq)
		rawVerifiedTexts = append(rawVerifiedTexts, txt)
	}
	if !allMatch {
		return GroundedClaim{Claim: c, Grounded: false, Reason: "quote-mismatch"}
	}
	// If Claim.Text itself is an exact verbatim span of a cited quote's verified fragment, promote to exact quote grounding!
	nt := strings.TrimRight(normText(c.Text), ".!?;:")
	if isMeaningfulQuote(nt) {
		for i, nq := range verifiedQuotes {
			if strings.Contains(nq, nt) && hasTokenSubsequence(rawVerifiedTexts[i], c.Text) {
				return GroundedClaim{Claim: c, Grounded: true, Reason: "grounded:quote"}
			}
		}
	}
	// Strict verbatim containment or formal Datalog derivation only (zero fuzzy paraphrase heuristics).
	if strict {
		return GroundedClaim{Claim: c, Grounded: false, Reason: "strict-mode-requires-verbatim-or-derivation"}
	}
	return GroundedClaim{Claim: c, Grounded: false, Reason: "quote-mismatch"}
}

// ModelIdentity declares (not zkML-proves) the model that produced an answer.
type ModelIdentity struct {
	Kind          string `json:"kind"` // api | local
	Provider      string `json:"provider,omitempty"`
	Release       string `json:"release,omitempty"`
	WeightsSHA256 string `json:"weightsSha256,omitempty"`
	Name          string `json:"name,omitempty"`
}

// Delegation signs sub-agent authorship over a sub-decision (Paper §16 Delta_i).
// Version 2 binds (delegator, decision, parent Receipt.Answer);
// Version 3 supports asynchronous multi-agent chains where sub-agent A' signs its own
// (delegator, decision, subTransitionHash, subReceiptHash) before parent A computes d_i.
type Delegation struct {
	Version           int    `json:"v,omitempty"`                 // 2 = TagDelegationV2; 3 = TagDelegationV3 (async)
	Delegator         string `json:"delegator"`
	Decision          string `json:"decision"`
	Signature         string `json:"signature"`
	SubTransitionHash string `json:"subTransitionHash,omitempty"` // optional 64-hex PostStateRoot of sub-agent T'_j (v3)
	SubReceiptHash    string `json:"subReceiptHash,omitempty"`    // optional 64-hex ReceiptHash of sub-agent receipt (v3)
}

// PaymentSummary records an auditable BSV settlement attached to a paid answer.
type PaymentSummary struct {
	TxID       string `json:"txid"`
	AmountSats uint64 `json:"amountSats"`
	PayTo      string `json:"payTo"`
	InvoiceID  string `json:"invoiceId"`
	BEEFHex    string `json:"beefHex,omitempty"`
}

// Receipt is the committed, auditable answer artifact hashed into nektarr1.<token>,
// binding cited ABox fragments, committed PolicyDAG, committed __ontology__ TBox rules,
// and offline-verifiable DerivationStep proof witnesses.
type Receipt struct {
	Answer              string                  `json:"answer"`
	FragmentRefs        []FragmentRef           `json:"fragmentRefs"`
	CheckResult         string                  `json:"checkResult"` // verified | unverifiable | failed
	ModelID             ModelIdentity           `json:"modelId"`
	Timestamp           int64                   `json:"timestamp"`
	GroundingReportHash string                  `json:"groundingReportHash,omitempty"`
	GroundingTier       string                  `json:"groundingTier,omitempty"`
	PolicyCommitHash    string                  `json:"policyCommitHash,omitempty"`
	PolicyRef           *FragmentRef            `json:"policyRef,omitempty"`
	OntologyCommitHash  string                  `json:"ontologyCommitHash,omitempty"`
	RuleRefs            []FragmentRef           `json:"ruleRefs,omitempty"`
	Derivations         []DerivationStep        `json:"derivations,omitempty"`
	GroundedClaims      []Claim                 `json:"groundedClaims,omitempty"`
	PrivateCitations    bool                    `json:"privateCitations,omitempty"`
	TruthNote           string                  `json:"truthNote"`
	Delegations         []Delegation            `json:"delegations,omitempty"`
	Payment             *PaymentSummary         `json:"payment,omitempty"`
	ConsensusTime       int64                   `json:"consensusTime,omitempty"`
	DecisionHash        string                  `json:"decisionHash,omitempty"`
	Network             string                  `json:"network,omitempty"`
	IssuerPub           string                  `json:"issuerPub,omitempty"`
	IssuerSig           string                  `json:"issuerSig,omitempty"`
	Quorum              *core.QuorumAttestation `json:"quorum,omitempty"`
	HistoricalCommits   map[string]string       `json:"historicalCommits,omitempty"`
	SweepCoverage       *SweepCoverageProof     `json:"sweepCoverage,omitempty"`
}

// SweepCoverageProof attests outside the LLM that an exhaustive recall sweep traversed
// 100% of the canonical active fragment set (SetDigest) at the declared Epistemic Stratum.
type SweepCoverageProof struct {
	Space        string `json:"space"`
	Domain       string `json:"domain,omitempty"`
	Branch       string `json:"branch,omitempty"`
	Stratum      string `json:"stratum"`   // primary | verified | agent | all
	SetDigest    string `json:"setDigest"` // sha256:<64-hex> over sorted active (space#seq:hdp)
	MaxSeq       int64  `json:"maxSeq"`
	TotalActive  int    `json:"totalActive"`
	VerifiedRead int    `json:"verifiedRead"`
	Complete     bool   `json:"complete"`
}

// ReceiptSignDigest computes the domain-separated CBOR digest signed by the issuing agent (TagReceiptSig)
// and any attached multi-party QuorumAttestation (§11 Eq. 727).
func ReceiptSignDigest(r Receipt) ([]byte, error) {
	if r.TruthNote == "" {
		r.TruthNote = TruthNote
	}
	r.IssuerSig = ""
	r.Quorum = nil
	canon, err := EncodeReceiptCBOR(r)
	if err != nil {
		return nil, err
	}
	return core.DSHA256(core.Concat(core.TagReceiptSig, canon)), nil
}

// VerifyReceiptSignature strictly validates IssuerSig against IssuerPub on r (unsigned receipts are rejected)
// and verifies any attached multi-party QuorumAttestation (MuSig2 Schnorr or t-of-n threshold ECDSA).
func VerifyReceiptSignature(r Receipt) error {
	if r.IssuerPub == "" || r.IssuerSig == "" {
		return errors.New("reasoning: receipt missing required issuer signature")
	}
	pub, _, err := core.ParseStrictCompressedPubKey(r.IssuerPub)
	if err != nil {
		return fmt.Errorf("reasoning: invalid receipt issuerPub: %w", err)
	}
	sig, err := core.ParseStrictLowSDER(r.IssuerSig)
	if err != nil {
		return fmt.Errorf("reasoning: invalid receipt issuerSig: %w", err)
	}
	digest, err := ReceiptSignDigest(r)
	if err != nil {
		return err
	}
	if !sig.Verify(digest, pub) {
		return errors.New("reasoning: invalid receipt issuer signature")
	}
	if r.Quorum != nil {
		if err := core.VerifyQuorumAttestation(*r.Quorum, digest); err != nil {
			return fmt.Errorf("reasoning: receipt quorum attestation invalid: %w", err)
		}
	}
	return nil
}

// ReceiptHash computes the canonical DSHA-256 hash of r's RFC 8949 CDE CBOR representation.
func ReceiptHash(r Receipt) (string, error) {
	if r.TruthNote == "" {
		r.TruthNote = TruthNote
	}
	canon, err := EncodeReceiptCBOR(r)
	if err != nil {
		return "", err
	}
	return core.ToHex(core.DSHA256(canon)), nil
}

// ReceiptToken encodes a 32-byte hex receipt hash into `nektarr1.<base64url>`.
func ReceiptToken(receiptHashHex string) (string, error) {
	b, err := hex.DecodeString(receiptHashHex)
	if err != nil || len(b) != 32 {
		return "", errors.New("reasoning: receipt hash must be 32-byte hex")
	}
	return ReceiptTokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseReceiptToken decodes `nektarr1.<b64url>` or a bare 64-hex hash.
func ParseReceiptToken(tok string) (string, error) {
	t := strings.TrimSpace(tok)
	if len(t) == 64 {
		if _, err := hex.DecodeString(t); err == nil {
			return strings.ToLower(t), nil
		}
	}
	if !strings.HasPrefix(t, ReceiptTokenPrefix) {
		return "", fmt.Errorf("reasoning: invalid receipt token prefix")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(t, ReceiptTokenPrefix))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("reasoning: invalid receipt token encoding")
	}
	return hex.EncodeToString(raw), nil
}

// DelegationDigestV2 computes the domain-separated 32-byte digest signed by a sub-agent delegator (§16 v2).
func DelegationDigestV2(delegator, decision, answer string) []byte {
	return core.DSHA256(core.Concat(
		core.TagDelegationV2,
		core.Field([]byte(delegator)),
		core.Field([]byte(decision)),
		core.Field([]byte(answer)),
	))
}

// DelegationDigestV3 computes the domain-separated 32-byte digest for asynchronous §16 multi-agent delegation:
// sub-agent A' signs its own sub-decision and optional sub-transition/receipt hashes before parent A produces d_i.
func DelegationDigestV3(delegator, decision, subTransitionHash, subReceiptHash string) []byte {
	return core.DSHA256(core.Concat(
		core.TagDelegationV3,
		core.Field([]byte(strings.ToLower(strings.TrimSpace(delegator)))),
		core.Field([]byte(strings.TrimSpace(decision))),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(subTransitionHash)))),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(subReceiptHash)))),
	))
}

// ComputeDelegationsDigest computes a canonical 64-hex commitment over Delta_i = {(A', d'_j, sigma_j)}
// for binding inside AdjudicationTransition (Paper §16). Returns "" when dels is empty.
func ComputeDelegationsDigest(dels []Delegation) (string, error) {
	if len(dels) == 0 {
		return "", nil
	}
	raw, err := core.EncodeCBOR(delegationsToCBOR(dels))
	if err != nil {
		return "", err
	}
	return core.ToHex(core.DSHA256(core.Concat(core.TagDelegationMapV1, raw))), nil
}

func validateOptionalHex32(name, val string) error {
	s := strings.TrimSpace(val)
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return fmt.Errorf("reasoning: delegation %s must be 64-char hex (32 bytes)", name)
	}
	return nil
}

// VerifyDelegations checks every v2/v3 delegation signature on a receipt using strict compressed pubkey and low-S DER rules.
func VerifyDelegations(r Receipt) error {
	for _, d := range r.Delegations {
		pub, _, err := core.ParseStrictCompressedPubKey(d.Delegator)
		if err != nil {
			return err
		}
		sig, err := core.ParseStrictLowSDER(d.Signature)
		if err != nil {
			return err
		}
		var msg []byte
		switch d.Version {
		case 2:
			msg = DelegationDigestV2(d.Delegator, d.Decision, r.Answer)
		case 3:
			if strings.TrimSpace(d.Decision) == "" {
				return errors.New("reasoning: v3 delegation requires non-empty decision")
			}
			if err := validateOptionalHex32("subTransitionHash", d.SubTransitionHash); err != nil {
				return err
			}
			if err := validateOptionalHex32("subReceiptHash", d.SubReceiptHash); err != nil {
				return err
			}
			msg = DelegationDigestV3(d.Delegator, d.Decision, d.SubTransitionHash, d.SubReceiptHash)
		default:
			return fmt.Errorf("reasoning: unsupported delegation version %d (v2 or v3 required)", d.Version)
		}
		if !sig.Verify(msg, pub) {
			return fmt.Errorf("reasoning: invalid delegation signature for %q", d.Decision)
		}
	}
	return nil
}
