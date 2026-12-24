package receipt

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

func TestClaimSelectorJSONAndBounds(t *testing.T) {
	type wrap struct {
		Ref FragmentRef `json:"ref"`
	}

	// Unset ClaimSelector omits "claim" under omitzero and formats without sub-index.
	base := FragmentRef{Shard: "finance", Seq: 7}
	if base.Claim.HasIndex() || !base.Claim.IsZero() || base.Claim.IntPtr() != nil {
		t.Fatalf("expected unset ClaimSelector, got %+v", base.Claim)
	}
	if got := base.String(); got != "finance#7" {
		t.Fatalf("unexpected String(): %q", got)
	}
	raw, err := json.Marshal(wrap{Ref: base})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"claim"`) {
		t.Fatalf("expected omitzero to omit unset claim field, got %s", raw)
	}

	// Zero index (0) MUST survive JSON roundtrip as set (distinct from unset).
	zeroRef := FragmentRef{Shard: "finance", Seq: 7, Claim: ClaimAt(0)}
	if !zeroRef.Claim.HasIndex() || zeroRef.Claim.IsZero() || zeroRef.Claim.Index() != 0 {
		t.Fatalf("expected set ClaimAt(0), got %+v", zeroRef.Claim)
	}
	if got := zeroRef.String(); got != "finance#7#0" {
		t.Fatalf("unexpected String(): %q", got)
	}
	if got := zeroRef.BaseRef(); got.Claim.HasIndex() || got.Shard != "finance" || got.Seq != 7 {
		t.Fatalf("BaseRef() failed: %+v", got)
	}
	rawZero, err := json.Marshal(wrap{Ref: zeroRef})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawZero), `"claim":0`) {
		t.Fatalf("expected claim:0 in JSON, got %s", rawZero)
	}
	var decoded wrap
	if err := json.Unmarshal(rawZero, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Ref.Claim.HasIndex() || decoded.Ref.Claim.Index() != 0 {
		t.Fatalf("ClaimAt(0) lost across JSON roundtrip: %+v", decoded.Ref)
	}

	// Pointer helper & null unmarshal.
	neg := -1
	if ClaimSelectorFromPtr(nil).HasIndex() || ClaimSelectorFromPtr(&neg).HasIndex() {
		t.Fatal("expected nil/negative pointer to produce unset ClaimSelector")
	}
	idx := 3
	cs := ClaimSelectorFromPtr(&idx)
	if !cs.HasIndex() || cs.Index() != 3 || *cs.IntPtr() != 3 {
		t.Fatalf("unexpected ClaimSelectorFromPtr(3): %+v", cs)
	}

	var nullCS ClaimSelector
	if err := json.Unmarshal([]byte("null"), &nullCS); err != nil || nullCS.HasIndex() {
		t.Fatalf("expected null -> unset ClaimSelector, got %+v err=%v", nullCS, err)
	}
	for _, bad := range []string{"-1", "999999", `"abc"`} {
		var badCS ClaimSelector
		if err := json.Unmarshal([]byte(bad), &badCS); err == nil {
			t.Fatalf("expected out-of-bounds/invalid claim JSON %s to fail", bad)
		}
	}
}

func TestTripleValidateHashCBORRoundTripAndTamper(t *testing.T) {
	tr := Triple{
		Subject:   "  Alice  ",
		Predicate: "rdf:type",
		Object:    "Trader",
		Level:     25,
	}
	raw, err := EncodeTripleCBOR(tr)
	if err != nil {
		t.Fatalf("EncodeTripleCBOR: %v", err)
	}
	got, err := DecodeTripleCBOR(raw)
	if err != nil {
		t.Fatalf("DecodeTripleCBOR: %v", err)
	}
	if got.Subject != "Alice" || got.Predicate != "rdf:type" || got.Object != "Trader" || got.Level != 25 || len(got.Hash) != 64 {
		t.Fatalf("unexpected decoded triple: %+v", got)
	}

	// Assertoric rdf:type emits both triple(...) and rdf_type(...).
	atoms, err := got.ToMangleAtoms()
	if err != nil {
		t.Fatalf("ToMangleAtoms: %v", err)
	}
	if len(atoms) != 2 || !strings.HasPrefix(atoms[0], "triple(") || !strings.HasPrefix(atoms[1], "rdf_type(") {
		t.Fatalf("unexpected assertoric atoms: %v", atoms)
	}

	// Non-assertoric deontic modality MUST NOT emit unconditional triple/rdf_type.
	modal := Triple{
		Subject:   "Agent-1",
		Predicate: "spend",
		Object:    "5000",
		Modality:  &core.Modality{Kind: "deontic", Qualifier: "prohibited"},
	}
	if IsAssertoricModality(modal.Modality) {
		t.Fatal("deontic prohibited modality must not be assertoric")
	}
	mAtoms, err := modal.ToMangleAtoms()
	if err != nil {
		t.Fatalf("modal ToMangleAtoms: %v", err)
	}
	for _, a := range mAtoms {
		if strings.HasPrefix(a, "triple(") || strings.HasPrefix(a, "rdf_type(") {
			t.Fatalf("non-assertoric modality leaked unconditional atom: %s", a)
		}
	}

	// Unknown odd (non-critical) CBOR key is tolerated; unknown even (critical) key is rejected.
	oddMap := append(got.cborBody(), cbor.Pair{Key: uint64(5), Val: got.Hash}, cbor.Pair{Key: uint64(99), Val: "ext"})
	oddRaw, err := core.EncodeCBOR(oddMap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeTripleCBOR(oddRaw); err != nil {
		t.Fatalf("expected odd non-critical CBOR extension to be tolerated, got %v", err)
	}
	evenMap := append(got.cborBody(), cbor.Pair{Key: uint64(5), Val: got.Hash}, cbor.Pair{Key: uint64(98), Val: "crit"})
	evenRaw, err := core.EncodeCBOR(evenMap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeTripleCBOR(evenRaw); err == nil {
		t.Fatal("expected unknown even critical CBOR key to fail closed")
	}

	// Tampered hash MUST fail closed.
	badHashMap := append(got.cborBody(), cbor.Pair{Key: uint64(5), Val: strings.Repeat("0", 64)})
	badHashRaw, err := core.EncodeCBOR(badHashMap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeTripleCBOR(badHashRaw); err == nil {
		t.Fatal("expected tampered triple hash to fail closed")
	}

	// Validation boundary checks.
	for _, inv := range []Triple{
		{Predicate: "p", Object: "o"},
		{Subject: "s", Object: "o"},
		{Subject: "s", Predicate: "p"},
		{Subject: "s", Predicate: "p", Object: "o", Level: -1},
		{Subject: "s", Predicate: "p", Object: "o", Level: 101},
		{Subject: "s", Predicate: "p", Object: "o", Modality: &core.Modality{Kind: "bogus"}},
	} {
		if err := inv.Validate(); err == nil {
			t.Fatalf("expected invalid triple %+v to fail Validate()", inv)
		}
	}
}

func TestParseNTripleLine(t *testing.T) {
	tr, ok := ParseNTripleLine(`<https://ex.org/alice> <rdf:type> "Senior \"Trader\"" .`)
	if !ok || tr.Subject != "https://ex.org/alice" || tr.Predicate != "rdf:type" || tr.Object != `Senior "Trader"` || len(tr.Hash) != 64 {
		t.Fatalf("unexpected N-Triple parse: ok=%v tr=%+v", ok, tr)
	}
	for _, bad := range []string{
		"",
		"# comment line",
		`<only> <two> .`,
		`<a1> <b1> "unterminated`,
		`<> <p> <o> .`,
		`bare <p> <o> .`,
		`<a> <b> <c> <extra> .`,
	} {
		if _, ok := ParseNTripleLine(bad); ok {
			t.Fatalf("expected malformed N-Triple %q to be rejected", bad)
		}
	}
}

func TestReceiptSigningTokensDerivationsAndDelegations(t *testing.T) {
	issuerPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	issuerPub := hex.EncodeToString(issuerPriv.PubKey().Compressed())

	subPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	subPub := hex.EncodeToString(subPriv.PubKey().Compressed())

	step := &DerivationStep{
		DerivedAtom: `can_spend("agent-1","eur",4000)`,
		RuleRef:     &FragmentRef{Shard: "finance", Seq: 2},
		RuleHash:    ComputeRuleHash(`can_spend(A,C,Amt) :- agent_role(A,"trader").`),
		RuleText:    `can_spend(A,C,Amt) :- agent_role(A,"trader").`,
		Bindings:    map[string]string{"A": `"agent-1"`, "C": `"eur"`, "Amt": "4000"},
		Premises: []DerivationNode{
			{Atom: `agent_role("agent-1","trader")`, FactRef: &FragmentRef{Shard: "finance", Seq: 1, Claim: ClaimAt(0)}, FactHDP: strings.Repeat("a", 64)},
			{Atom: `revoked("agent-1")`, Negated: true},
		},
		Aggregation: &AggregationProof{
			TransformText: "do fn:group_by(C), let Total = fn:sum(Amt)",
			GroupKeyVals:  map[string]string{"C": `"eur"`},
			SortedBodyRows: []AggregationRow{{
				Bindings: map[string]string{"Amt": "4000"},
				Premises: []DerivationNode{{Atom: `spend("eur",4000)`}},
			}},
			CoveredPreds: []CoveredPredRef{{Predicate: "spend/2", BoundPrefix: []string{`"eur"`}}},
		},
	}
	dig1, err := ComputeDerivationDigest(step)
	if err != nil || len(dig1) != 64 {
		t.Fatalf("ComputeDerivationDigest: dig=%q err=%v", dig1, err)
	}
	dig2, err := ComputeDerivationDigest(step)
	if err != nil || dig1 != dig2 {
		t.Fatalf("ComputeDerivationDigest non-deterministic: %s vs %s", dig1, dig2)
	}
	zeroDig, err := ComputeDerivationDigest(nil)
	if err != nil || zeroDig != strings.Repeat("0", 64) {
		t.Fatalf("expected 64 zeros for nil step, got %q err=%v", zeroDig, err)
	}

	answer := "Payment of 4000 EUR is approved."
	delMsg := DelegationDigestV2(subPub, "approve:4000", answer)
	delSig, err := subPriv.Sign(delMsg)
	if err != nil {
		t.Fatal(err)
	}

	r := Receipt{
		Answer:            answer,
		FragmentRefs:      []FragmentRef{{Shard: "finance", Seq: 1, Claim: ClaimAt(0), ClaimHash: strings.Repeat("b", 64)}},
		CheckResult:       "verified",
		ModelID:           ModelIdentity{Kind: "local", Provider: "nektar", Release: "0.1.0", Name: "mangle"},
		Timestamp:         1797580000,
		GroundingTier:     "strict",
		PolicyCommitHash:  strings.Repeat("c", 64),
		PolicyRef:         &FragmentRef{Shard: "finance", Seq: 3},
		RuleRefs:          []FragmentRef{{Shard: "finance", Seq: 2}},
		Derivations:       []DerivationStep{*step},
		GroundedClaims:    []Claim{{Text: answer, Cites: []FragmentRef{{Shard: "finance", Seq: 1}}}},
		PrivateCitations:  true,
		ConsensusTime:     1797580000,
		Network:           "main",
		DecisionHash:      strings.Repeat("d", 64),
		HistoricalCommits: map[string]string{"finance": strings.Repeat("e", 64)},
		Delegations: []Delegation{{
			Version:   2,
			Delegator: subPub,
			Decision:  "approve:4000",
			Signature: hex.EncodeToString(delSig.Serialize()),
		}},
		Payment:   &PaymentSummary{TxID: strings.Repeat("f", 64), AmountSats: 100, PayTo: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", InvoiceID: "inv-1"},
		IssuerPub: issuerPub,
	}

	// Unsigned receipt MUST fail closed.
	if err := VerifyReceiptSignature(r); err == nil {
		t.Fatal("expected unsigned receipt to fail VerifyReceiptSignature")
	}

	signDig, err := ReceiptSignDigest(r)
	if err != nil {
		t.Fatalf("ReceiptSignDigest: %v", err)
	}
	sig, err := issuerPriv.Sign(signDig)
	if err != nil {
		t.Fatal(err)
	}
	r.IssuerSig = hex.EncodeToString(sig.Serialize())

	if err := VerifyReceiptSignature(r); err != nil {
		t.Fatalf("VerifyReceiptSignature(valid): %v", err)
	}
	if err := VerifyDelegations(r); err != nil {
		t.Fatalf("VerifyDelegations(valid): %v", err)
	}

	// Tampering Answer invalidates BOTH receipt signature and delegation signature.
	tampered := r
	tampered.Answer = "Payment of 999999 EUR is approved."
	if err := VerifyReceiptSignature(tampered); err == nil {
		t.Fatal("expected tampered Answer to fail VerifyReceiptSignature")
	}
	if err := VerifyDelegations(tampered); err == nil {
		t.Fatal("expected tampered Answer to fail VerifyDelegations")
	}

	// Legacy delegation v1 MUST be rejected.
	legacyDel := r
	legacyDel.Delegations = []Delegation{{Version: 1, Delegator: subPub, Decision: "approve:4000", Signature: r.Delegations[0].Signature}}
	if err := VerifyDelegations(legacyDel); err == nil {
		t.Fatal("expected legacy v1 delegation to fail closed")
	}

	// ReceiptHash <-> ReceiptToken <-> ParseReceiptToken roundtrip.
	h, err := ReceiptHash(r)
	if err != nil || len(h) != 64 {
		t.Fatalf("ReceiptHash: %q err=%v", h, err)
	}
	tok, err := ReceiptToken(h)
	if err != nil || !strings.HasPrefix(tok, ReceiptTokenPrefix) {
		t.Fatalf("ReceiptToken: %q err=%v", tok, err)
	}
	parsed, err := ParseReceiptToken(tok)
	if err != nil || parsed != h {
		t.Fatalf("ParseReceiptToken(%q) = %q (want %q) err=%v", tok, parsed, h, err)
	}
	if parsedHex, err := ParseReceiptToken(strings.ToUpper(h)); err != nil || parsedHex != h {
		t.Fatalf("ParseReceiptToken(bare hex) failed: %q err=%v", parsedHex, err)
	}
	for _, badTok := range []string{"", "nektarp1.abc", "nektarr1.!!!", "nektarr1.short"} {
		if _, err := ParseReceiptToken(badTok); err == nil {
			t.Fatalf("expected bad token %q to fail", badTok)
		}
	}
}

func TestDelegationV3AsyncAndDelegationsDigest(t *testing.T) {
	subPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	subPub := hex.EncodeToString(subPriv.PubKey().Compressed())
	subTrHash := strings.Repeat("1", 64)
	subRcptHash := strings.Repeat("2", 64)

	msg := DelegationDigestV3(subPub, "sub_verdict:PROVEN", subTrHash, subRcptHash)
	sig, err := subPriv.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	del := Delegation{
		Version:           3,
		Delegator:         subPub,
		Decision:          "sub_verdict:PROVEN",
		Signature:         hex.EncodeToString(sig.Serialize()),
		SubTransitionHash: subTrHash,
		SubReceiptHash:    subRcptHash,
	}

	r := Receipt{
		Answer:      "Parent decision composed after sub-agent finished.",
		CheckResult: "verified",
		Delegations: []Delegation{del},
	}
	if err := VerifyDelegations(r); err != nil {
		t.Fatalf("VerifyDelegations(v3 valid): %v", err)
	}
	// Async property: parent Answer can be chosen after sub-agent signed v3 delegation.
	rDiffAns := r
	rDiffAns.Answer = "Different parent wording incorporating verified sub-verdict."
	if err := VerifyDelegations(rDiffAns); err != nil {
		t.Fatalf("expected v3 async delegation to remain valid across parent answer formatting: %v", err)
	}

	// Tampering with Decision, SubTransitionHash, or SubReceiptHash MUST fail closed.
	for _, tc := range []struct {
		name string
		mut  func(*Delegation)
	}{
		{"tampered decision", func(d *Delegation) { d.Decision = "sub_verdict:DENIED" }},
		{"tampered subTransitionHash", func(d *Delegation) { d.SubTransitionHash = strings.Repeat("9", 64) }},
		{"tampered subReceiptHash", func(d *Delegation) { d.SubReceiptHash = strings.Repeat("8", 64) }},
		{"invalid subTransitionHash hex", func(d *Delegation) { d.SubTransitionHash = "not-hex" }},
		{"invalid subReceiptHash hex", func(d *Delegation) { d.SubReceiptHash = "abcd" }},
		{"empty decision", func(d *Delegation) { d.Decision = "   " }},
		{"unsupported version 4", func(d *Delegation) { d.Version = 4 }},
	} {
		bad := del
		tc.mut(&bad)
		if err := VerifyDelegations(Receipt{Answer: r.Answer, Delegations: []Delegation{bad}}); err == nil {
			t.Fatalf("expected %s to fail VerifyDelegations", tc.name)
		}
	}

	// ComputeDelegationsDigest determinism & tamper sensitivity.
	emptyDig, err := ComputeDelegationsDigest(nil)
	if err != nil || emptyDig != "" {
		t.Fatalf("expected empty digest for nil delegations, got %q err=%v", emptyDig, err)
	}
	d1, err := ComputeDelegationsDigest([]Delegation{del})
	if err != nil || len(d1) != 64 {
		t.Fatalf("ComputeDelegationsDigest: %q err=%v", d1, err)
	}
	d2, err := ComputeDelegationsDigest([]Delegation{del})
	if err != nil || d1 != d2 {
		t.Fatalf("ComputeDelegationsDigest non-deterministic: %s vs %s", d1, d2)
	}
	mutDel := del
	mutDel.SubReceiptHash = strings.Repeat("3", 64)
	d3, err := ComputeDelegationsDigest([]Delegation{mutDel})
	if err != nil || d3 == d1 {
		t.Fatalf("expected ComputeDelegationsDigest to change on SubReceiptHash mutation")
	}

	// ReceiptHash commits SubTransitionHash & SubReceiptHash via CBOR keys 5 & 6.
	h1, err := ReceiptHash(r)
	if err != nil {
		t.Fatal(err)
	}
	rMut := r
	rMut.Delegations = []Delegation{mutDel}
	h2, err := ReceiptHash(rMut)
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 {
		t.Fatal("expected ReceiptHash to commit v3 SubReceiptHash")
	}
}

func TestGroundWithProofsAndEntailerStrictVerbatimAndCausalTime(t *testing.T) {
	corpus := map[FragmentRef]string{
		{Shard: "work", Seq: 1}: "Initial approved project budget is 45,000 CHF.\nPrimary contact is Dr. Lukas Meier.",
	}
	fetch := func(ref FragmentRef) (bool, string, string) {
		txt, ok := corpus[ref.BaseRef()]
		return ok, txt, strings.Repeat("1", 64)
	}
	entailer := func(literal string, frags []FetchedFragment, _ []CommittedRule) (*DerivationStep, bool) {
		if literal == `budget("alpencloud",45000)` && len(frags) > 0 {
			return &DerivationStep{DerivedAtom: literal, RuleText: "entailed_from_fact"}, true
		}
		return nil, false
	}

	claims := []Claim{
		// 1. Exact single-line quote match -> grounded:quote
		{Text: "Initial approved project budget is 45,000 CHF", Cites: []FragmentRef{{Shard: "work", Seq: 1}}},
		// 2. Formal entailment via EntailFunc -> grounded:entailed
		{Text: "Budget cap verified", Literal: `budget("alpencloud",45000)`, Cites: []FragmentRef{{Shard: "work", Seq: 1}}},
		// 3. QuoteCite verbatim containment -> grounded:quote
		{
			Text: "Dr. Lukas Meier",
			Quotes: []QuoteCite{{
				Quote: "Primary contact is Dr. Lukas Meier",
				Shard: "work",
				Seq:   1,
			}},
		},
		// 4. Uncited claim -> rejected
		{Text: "Unbacked assertion"},
		// 5. Paraphrase without verbatim match in strict mode -> rejected
		{
			Text: "Budget is roughly forty five thousand francs",
			Quotes: []QuoteCite{{
				Quote: "Initial approved project budget is 45,000 CHF",
				Shard: "work",
				Seq:   1,
			}},
		},
		// 6. Missing citation -> citation-unverifiable
		{Text: "Missing ref", Cites: []FragmentRef{{Shard: "work", Seq: 99}}},
	}

	rep, err := GroundWithProofsAndEntailer(claims, fetch, "strict", nil, entailer)
	if err != nil {
		t.Fatalf("GroundWithProofsAndEntailer: %v", err)
	}
	if len(rep.Kept) != 3 || len(rep.Flagged) != 3 || len(rep.Derivations) != 1 || rep.ReportHash == "" {
		t.Fatalf("unexpected grounding report: kept=%d flagged=%d derivs=%d", len(rep.Kept), len(rep.Flagged), len(rep.Derivations))
	}
	if rep.Claims[3].Reason != "uncited" || rep.Claims[4].Reason != "strict-mode-requires-verbatim-or-derivation" || rep.Claims[5].Reason != "citation-unverifiable" {
		t.Fatalf("unexpected flag reasons: %q, %q, %q", rep.Claims[3].Reason, rep.Claims[4].Reason, rep.Claims[5].Reason)
	}

	// Reserved system predicates.
	if !IsReservedSystemPredicate("consensus_time") || !IsReservedSystemPredicate("DEONTIC_VIOLATION") || IsReservedSystemPredicate("can_spend") {
		t.Fatal("IsReservedSystemPredicate mismatch")
	}

	// ConsensusTimeForAnchor & ValidateCausalTimeOrder.
	if got := ConsensusTimeForAnchor(100, 1700000000); got != 1700000000 {
		t.Fatalf("expected headerUnix precedence, got %d", got)
	}
	if got := ConsensusTimeForAnchor(10, 0); got != GenesisConsensusBaseUnix+6000 {
		t.Fatalf("unexpected derived consensus time: %d", got)
	}
	if got := ConsensusTimeForAnchor(0, 0); got != 0 {
		t.Fatalf("expected 0 for unanchored, got %d", got)
	}
	if err := ValidateCausalTimeOrder(100, 1000, 101, 1600); err != nil {
		t.Fatalf("valid causal order rejected: %v", err)
	}
	if err := ValidateCausalTimeOrder(105, 1000, 100, 1600); err == nil {
		t.Fatal("expected inverted blockHeight to fail ValidateCausalTimeOrder")
	}
	if err := ValidateCausalTimeOrder(100, 2000, 100, 1500); err == nil {
		t.Fatal("expected inverted consensusTime to fail ValidateCausalTimeOrder")
	}
}

func FuzzParseReceiptToken(f *testing.F) {
	f.Add("nektarr1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add(strings.Repeat("a", 64))
	f.Add("nektarr1.bad!!!")
	f.Add("")
	f.Fuzz(func(t *testing.T, tok string) {
		h, err := ParseReceiptToken(tok)
		if err != nil {
			return
		}
		if len(h) != 64 {
			t.Fatalf("ParseReceiptToken returned non-64 hex %q", h)
		}
		roundtrip, err := ReceiptToken(h)
		if err != nil {
			t.Fatalf("ReceiptToken(%q) failed: %v", h, err)
		}
		h2, err := ParseReceiptToken(roundtrip)
		if err != nil || h2 != h {
			t.Fatalf("roundtrip mismatch: %q vs %q (err=%v)", h2, h, err)
		}
	})
}

func FuzzDecodeTripleCBOR(f *testing.F) {
	seed, _ := EncodeTripleCBOR(Triple{Subject: "a", Predicate: "p", Object: "o", Level: 10})
	f.Add(seed)
	f.Add([]byte{})
	f.Add([]byte{0xff, 0x00, 0xa1})
	f.Fuzz(func(t *testing.T, raw []byte) {
		tr, err := DecodeTripleCBOR(raw)
		if err != nil {
			return
		}
		if err := tr.Validate(); err != nil {
			t.Fatalf("DecodeTripleCBOR returned invalid triple: %v", err)
		}
		want, err := ComputeTripleHash(tr)
		if err != nil || !strings.EqualFold(want, tr.Hash) {
			t.Fatalf("decoded triple hash invariant broken: want=%q got=%q err=%v", want, tr.Hash, err)
		}
	})
}

func FuzzParseNTripleLine(f *testing.F) {
	f.Add(`<https://a> <p> "hello \"world\"" .`)
	f.Add(`# comment`)
	f.Add(`<a> <b> <c> .`)
	f.Add(`"bad"`)
	f.Fuzz(func(t *testing.T, line string) {
		tr, ok := ParseNTripleLine(line)
		if !ok {
			return
		}
		if err := tr.Validate(); err != nil {
			t.Fatalf("ParseNTripleLine accepted invalid triple: %v", err)
		}
		if _, err := tr.ToMangleAtoms(); err != nil {
			t.Fatalf("ParseNTripleLine triple failed ToMangleAtoms: %v", err)
		}
	})
}
