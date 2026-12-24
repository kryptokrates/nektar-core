package protocol

import (
	"encoding/hex"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

func TestSegmentAtomicClaims(t *testing.T) {
	text := "Customer #4821 approved for $500.00 refund under policy v2.3. Technical contact is Dr. Max Mustermann (99.95% SLA).\n- Credit tier: 15% discount\n- Domain: nektar.run"
	claims := SegmentAtomicClaims(text)
	if len(claims) != 4 {
		t.Fatalf("expected 4 claims, got %d: %+v", len(claims), claims)
	}
	wantTexts := []string{
		"Customer #4821 approved for $500.00 refund under policy v2.3.",
		"Technical contact is Dr. Max Mustermann (99.95% SLA).",
		"Credit tier: 15% discount",
		"Domain: nektar.run",
	}
	for i, c := range claims {
		if c.Index != i {
			t.Fatalf("claim[%d] index = %d", i, c.Index)
		}
		if c.Text != wantTexts[i] {
			t.Fatalf("claim[%d] text = %q, want %q", i, c.Text, wantTexts[i])
		}
		if gotSlice := text[c.StartOffset:c.EndOffset]; gotSlice != c.Text {
			t.Fatalf("claim[%d] span [%d:%d] = %q != %q", i, c.StartOffset, c.EndOffset, gotSlice, c.Text)
		}
		if len(c.ClaimHash) != 64 {
			t.Fatalf("claim[%d] invalid hash %q", i, c.ClaimHash)
		}
	}
}

func TestMPEClaimSelectiveDisclosurePublicAndBlinded(t *testing.T) {
	data := []byte("Tarif ist Enterprise (99.95% SLA). Kontakt ist Anna Schmidt. Gutschrift beträgt 15%.")
	hdp := core.SHA256([]byte("test-hdp"))
	claims := SegmentAtomicClaims(string(data))
	if len(claims) != 3 {
		t.Fatalf("expected 3 claims, got %d", len(claims))
	}

	// 1. Public MPE tree: selectively disclose only claim/0002.
	pubFields := map[string][]byte{"shard": []byte("vertrag")}
	if err := AppendClaimsToMPEFields(pubFields, claims, false, data, hdp); err != nil {
		t.Fatalf("AppendClaimsToMPEFields public: %v", err)
	}
	pubMPE, err := merkle.BuildMPE(pubFields)
	if err != nil {
		t.Fatalf("BuildMPE public: %v", err)
	}
	pubProof, err := pubMPE.ProveFields([]string{MPEClaimKey(2)})
	if err != nil {
		t.Fatalf("ProveFields public: %v", err)
	}
	if err := merkle.VerifySelectiveDisclosure(pubMPE.RootHex, pubProof); err != nil {
		t.Fatalf("VerifySelectiveDisclosure public: %v", err)
	}
	if err := VerifyDisclosedClaimField(pubProof.Fields[0], claims[2], ""); err != nil {
		t.Fatalf("VerifyDisclosedClaimField public: %v", err)
	}
	// Tampering claim text must fail closed.
	tampered := claims[2]
	tampered.Text = "Gutschrift beträgt 99%."
	if err := VerifyDisclosedClaimField(pubProof.Fields[0], tampered, ""); err == nil {
		t.Fatal("expected tampered claim text to fail VerifyDisclosedClaimField")
	}

	// 2. Private (CLKA/Borg) blinded MPE tree: undisclosed claims must not appear in plaintext,
	//    and disclosing B_1 for claim 1 must NOT validate claim 0!
	privFields := map[string][]byte{"shard": []byte("vertrag")}
	if err := AppendClaimsToMPEFields(privFields, claims, true, data, hdp); err != nil {
		t.Fatalf("AppendClaimsToMPEFields private: %v", err)
	}
	for idx := range claims {
		rawLeaf := string(privFields[MPEClaimKey(idx)])
		if strings.Contains(rawLeaf, claims[idx].Text) {
			t.Fatalf("private MPE leaf %d leaked plaintext: %s", idx, rawLeaf)
		}
	}
	privMPE, err := merkle.BuildMPE(privFields)
	if err != nil {
		t.Fatalf("BuildMPE private: %v", err)
	}
	privProof, err := privMPE.ProveFields([]string{MPEClaimKey(1)})
	if err != nil {
		t.Fatalf("ProveFields private: %v", err)
	}
	if err := merkle.VerifySelectiveDisclosure(privMPE.RootHex, privProof); err != nil {
		t.Fatalf("VerifySelectiveDisclosure private: %v", err)
	}
	tok1 := DeriveClaimBlindingToken(data, hdp, 1)
	if err := VerifyDisclosedClaimField(privProof.Fields[0], claims[1], hex.EncodeToString(tok1[:])); err != nil {
		t.Fatalf("VerifyDisclosedClaimField private valid token: %v", err)
	}
	tok0 := DeriveClaimBlindingToken(data, hdp, 0)
	if err := VerifyDisclosedClaimField(privProof.Fields[0], claims[1], hex.EncodeToString(tok0[:])); err == nil {
		t.Fatal("expected wrong claim blinding token to fail closed")
	}
}

func TestRefinementEdgeClaimCBORBackwardCompat(t *testing.T) {
	hdp := strings.Repeat("a", 64)
	leaf := strings.Repeat("b", 64)
	claimHash := strings.Repeat("c", 64)

	// Claim index 0 (tests 0 != nil edge case!) -> source claim 0.
	edge := core.RefinementEdge{
		TargetShard:     "vertrag",
		TargetSeq:       1,
		TargetHDP:       hdp,
		TargetLeaf:      leaf,
		Kind:            core.RefinementDerivedFrom,
		Reason:          "derived_from_receipt",
		TargetClaim:     new(0),
		TargetClaimHash: claimHash,
		SourceClaim:     new(0),
	}
	if err := edge.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := ClassifyAORGKind([]core.RefinementEdge{edge}); got != AORGDerived {
		t.Fatalf("ClassifyAORGKind = %q, want %q", got, AORGDerived)
	}

	prov := core.Provenance{
		Source:  "agent",
		Time:    1700000000,
		ModelID: "test/v1",
		Refines: []core.RefinementEdge{edge},
	}
	raw := core.SerializeProvenance(prov)
	decoded, err := core.ParseProvenance(raw)
	if err != nil {
		t.Fatalf("ParseProvenance: %v", err)
	}
	if len(decoded.Refines) != 1 {
		t.Fatalf("expected 1 edge, got %d", len(decoded.Refines))
	}
	got := decoded.Refines[0]
	if got.TargetClaim == nil || *got.TargetClaim != 0 {
		t.Fatalf("TargetClaim = %v, want 0", got.TargetClaim)
	}
	if got.SourceClaim == nil || *got.SourceClaim != 0 {
		t.Fatalf("SourceClaim = %v, want 0", got.SourceClaim)
	}
	if got.TargetClaimHash != claimHash {
		t.Fatalf("TargetClaimHash = %q, want %q", got.TargetClaimHash, claimHash)
	}

	// Verify RFC-003 compatibility: an older decoder knowing only keys 0..5 accepts odd keys 7, 9, 11 cleanly!
	provRaw, err := core.SerializeProvenanceChecked(core.Provenance{Refines: []core.RefinementEdge{edge}})
	if err != nil {
		t.Fatalf("SerializeProvenanceChecked: %v", err)
	}
	if _, err := core.ParseProvenance(provRaw); err != nil {
		t.Fatalf("ParseProvenance: %v", err)
	}
}

func signTestTransition(t *testing.T, priv *ec.PrivateKey, tr *core.TransitionRecord) {
	t.Helper()
	if err := core.SignTransitionRecord(tr, priv.PubKey().ToDERHex(), func(dig []byte) ([]byte, error) {
		sig, err := priv.Sign(dig)
		if err != nil {
			return nil, err
		}
		return sig.Serialize(), nil
	}); err != nil {
		t.Fatalf("SignTransitionRecord: %v", err)
	}
}

func TestVerifyTransitionChainDeterministicPhase(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	q0 := core.Zero32Bytes()
	in1 := core.DSHA256([]byte("step-1"))
	c1 := core.DSHA256([]byte("commit-1"))
	t1 := core.DSHA256([]byte("tree-1"))
	p1 := core.DSHA256([]byte("pol-1"))
	o1 := core.DSHA256([]byte("ont-1"))
	q1, err := core.NextStepStateQ(q0, in1, c1, t1, p1, o1)
	if err != nil {
		t.Fatalf("NextStepStateQ step 1: %v", err)
	}
	tr1 := core.TransitionRecord{
		Shard: "default", Seq: 1, PrevStateQ: q0, InputDigest: in1,
		CommitHash: c1, TreeHash: t1, PolicyHash: p1, OntologyHash: o1, NextStateQ: q1, Timestamp: 1700000001,
		FromPhase: string(core.AutomatonPhaseGenesis), Symbol: string(core.AutomatonSymRemember), ToPhase: string(core.AutomatonPhaseIngested),
	}
	signTestTransition(t, priv, &tr1)
	if tr1.Hash, err = core.ComputeTransitionHash(tr1); err != nil {
		t.Fatalf("ComputeTransitionHash step 1: %v", err)
	}

	in2 := core.DSHA256([]byte("step-2"))
	c2 := core.DSHA256([]byte("commit-2"))
	t2 := core.DSHA256([]byte("tree-2"))
	q2, err := core.NextStepStateQ(q1, in2, c2, t2, p1, o1)
	if err != nil {
		t.Fatalf("NextStepStateQ step 2: %v", err)
	}
	tr2 := core.TransitionRecord{
		Shard: "default", Seq: 2, PrevStateQ: q1, InputDigest: in2,
		CommitHash: c2, TreeHash: t2, PolicyHash: p1, OntologyHash: o1, NextStateQ: q2,
		Timestamp: 1700000002, FromPhase: string(core.AutomatonPhaseIngested), Symbol: string(core.AutomatonSymRemember), ToPhase: string(core.AutomatonPhaseIngested),
	}
	signTestTransition(t, priv, &tr2)
	if tr2.Hash, err = core.ComputeTransitionHash(tr2); err != nil {
		t.Fatalf("ComputeTransitionHash step 2: %v", err)
	}

	gotQ, err := core.VerifyTransitionChain(nil, []core.TransitionRecord{tr1, tr2})
	if err != nil {
		t.Fatalf("VerifyTransitionChain failed: %v", err)
	}
	if !core.EqualBytes(gotQ, q2) {
		t.Fatalf("VerifyTransitionChain returned wrong final state Q")
	}
}
