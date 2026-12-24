package protocol

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func TestAdjudicationTransitionDetachedValidationAndChainReject(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	zero64 := strings.Repeat("0", 64)
	inputDig, err := ComputeAdjudicationInputDigest(`rx_approved("rx1")`, 0, nil)
	if err != nil {
		t.Fatalf("ComputeAdjudicationInputDigest: %v", err)
	}
	signFn := func(digest32 []byte) ([]byte, error) {
		sig, sErr := priv.Sign(digest32)
		if sErr != nil {
			return nil, sErr
		}
		return sig.Serialize(), nil
	}

	buildDetached := func() AdjudicationTransition {
		tr, fErr := FinalizeAdjudicationTransition(AdjudicationTransition{
			Shard:            "clinic-oracle",
			Seq:              0,
			Detached:         true,
			PreStateRoot:     zero64,
			QueryAtom:        `rx_approved("rx1")`,
			InputDigest:      inputDig,
			Verdict:          VerdictProven,
			RulesRoot:        strings.Repeat("a", 64),
			ABoxRoot:         strings.Repeat("b", 64),
			PolicyRoot:       strings.Repeat("c", 64),
			ClearanceRoot:    strings.Repeat("1", 64),
			DerivationDigest: strings.Repeat("d", 64),
			OutputDigest:     strings.Repeat("e", 64),
			TimestampMS:      1797400000000,
		}, pubHex, signFn)
		if fErr != nil {
			t.Fatalf("FinalizeAdjudicationTransition: %v", fErr)
		}
		return tr
	}

	tr1 := buildDetached()
	tr2 := buildDetached()

	// 1. Standalone verification passes on valid Detached transition.
	if err := VerifyAdjudicationTransition(tr1, pubHex); err != nil {
		t.Fatalf("VerifyAdjudicationTransition(tr1): %v", err)
	}
	// 2. Distinct UUIDv7 IDs produce distinct PostStateRoots even for identical query/timestamp (anti-replay for proofgate).
	if tr1.ID == tr2.ID || tr1.PostStateRoot == tr2.PostStateRoot {
		t.Fatalf("expected distinct IDs & PostStateRoots for distinct detached verdicts: id1=%s id2=%s q1=%s q2=%s", tr1.ID, tr2.ID, tr1.PostStateRoot, tr2.PostStateRoot)
	}
	// 3. JSON roundtrip preserves Detached flag and still verifies.
	rawJSON, err := json.Marshal(tr1)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var dec AdjudicationTransition
	if err := json.Unmarshal(rawJSON, &dec); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if !dec.Detached {
		t.Fatalf("expected Detached=true after JSON roundtrip")
	}
	if err := VerifyAdjudicationTransition(dec, pubHex); err != nil {
		t.Fatalf("VerifyAdjudicationTransition(dec): %v", err)
	}
	// 4. Unsigned CBOR differs when Detached flag flips (signature covers Detached!).
	flipped := tr1
	flipped.Detached = false
	if err := VerifyAdjudicationTransition(flipped, pubHex); err == nil {
		t.Fatal("expected signature/invariant failure when flipping Detached flag")
	}
	// 5. Detached transition with non-zero Seq must fail closed.
	badSeq := tr1
	badSeq.Seq = 1
	badSeq.PostStateRoot, _ = ComputeAdjudicationPostStateRoot(badSeq)
	digBad, _ := ComputeAdjudicationSigningDigest(badSeq)
	sigBad, _ := signFn(digBad)
	badSeq.SignatureHex = hex.EncodeToString(sigBad)
	if err := VerifyAdjudicationTransition(badSeq, pubHex); err == nil {
		t.Fatal("expected rejection for detached transition with Seq != 0")
	}
	// 6. VerifyAdjudicationChain must strictly reject any detached transition.
	if _, err := VerifyAdjudicationChain([]AdjudicationTransition{tr1}, pubHex); err == nil {
		t.Fatal("expected VerifyAdjudicationChain to reject detached transition")
	}
}

func TestAdjudicationTransitionS16InputFactsCausalLinksAndDelegations(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	signFn := func(digest32 []byte) ([]byte, error) {
		sig, sErr := priv.Sign(digest32)
		if sErr != nil {
			return nil, sErr
		}
		return sig.Serialize(), nil
	}

	// 1. ComputeAdjudicationInputDigestWithFacts is bit-identical to legacy when queryFacts is empty or whitespace.
	baseDig, err := ComputeAdjudicationInputDigest(`allow("tx1")`, 42, map[string]string{"env": "prod"})
	if err != nil {
		t.Fatal(err)
	}
	emptyFactsDig, err := ComputeAdjudicationInputDigestWithFacts(`allow("tx1")`, 42, map[string]string{"env": "prod"}, []string{"  ", ""})
	if err != nil {
		t.Fatal(err)
	}
	if baseDig != emptyFactsDig {
		t.Fatalf("expected bit-identical inputDigest when queryFacts empty: %s vs %s", baseDig, emptyFactsDig)
	}
	withFactsDig, err := ComputeAdjudicationInputDigestWithFacts(`allow("tx1")`, 42, map[string]string{"env": "prod"}, []string{`input_amount("tx1", 500).`})
	if err != nil {
		t.Fatal(err)
	}
	if withFactsDig == baseDig {
		t.Fatal("expected non-empty queryFacts to change inputDigest")
	}
	mutFactsDig, err := ComputeAdjudicationInputDigestWithFacts(`allow("tx1")`, 42, map[string]string{"env": "prod"}, []string{`input_amount("tx1", 501).`})
	if err != nil {
		t.Fatal(err)
	}
	if mutFactsDig == withFactsDig {
		t.Fatal("expected 1-byte queryFacts mutation to change inputDigest")
	}

	// 2. ComputeCausalLinksDigest determinism, role validation, and tamper sensitivity.
	emptyCausal, err := ComputeCausalLinksDigest(nil)
	if err != nil || emptyCausal != "" {
		t.Fatalf("expected empty causal digest, got %q err=%v", emptyCausal, err)
	}
	if _, err := ComputeCausalLinksDigest([]CausalLink{{Ref: "finance#1"}}); err == nil {
		t.Fatal("expected missing CausalRole to fail closed")
	}
	links := []CausalLink{
		{DecisionHash: strings.Repeat("1", 64), Role: CausalRolePriorDecision},
		{Delegator: pubHex, DecisionHash: strings.Repeat("2", 64), Role: CausalRoleDelegation},
		{Ref: "finance#7", Role: CausalRoleRefines},
		{Ref: "finance#3", Role: CausalRolePremise},
		{Ref: "rule:r1", Role: CausalRoleInferenceStep},
		{Ref: "branch:guarded", Role: CausalRoleConditionalBranch},
	}
	causalDig, err := ComputeCausalLinksDigest(links)
	if err != nil || len(causalDig) != 64 {
		t.Fatalf("ComputeCausalLinksDigest: %q err=%v", causalDig, err)
	}
	delDig := strings.Repeat("7", 64)

	// 3. Finalize & verify transition binding CausalLinksDigest + DelegationsDigest into PostStateRoot & CBOR.
	baseTr := AdjudicationTransition{
		Shard:            "finance",
		Seq:              1,
		PreStateRoot:     strings.Repeat("0", 64),
		QueryAtom:        `allow("tx1")`,
		AtAnchor:         42,
		InputDigest:      withFactsDig,
		ABoxRoot:         strings.Repeat("a", 64),
		RulesRoot:        strings.Repeat("b", 64),
		PolicyRoot:       strings.Repeat("c", 64),
		ClearanceRoot:    strings.Repeat("d", 64),
		Verdict:          VerdictProven,
		DerivationDigest: strings.Repeat("e", 64),
		OutputDigest:     strings.Repeat("f", 64),
		TimestampMS:      1797400001000,
	}
	noS16, err := FinalizeAdjudicationTransition(baseTr, pubHex, signFn)
	if err != nil {
		t.Fatalf("Finalize(no s16): %v", err)
	}
	s16In := baseTr
	s16In.CausalLinksDigest = strings.ToUpper(causalDig)
	s16In.DelegationsDigest = strings.ToUpper(delDig)
	withS16, err := FinalizeAdjudicationTransition(s16In, pubHex, signFn)
	if err != nil {
		t.Fatalf("Finalize(with s16): %v", err)
	}
	if withS16.CausalLinksDigest != causalDig || withS16.DelegationsDigest != delDig {
		t.Fatalf("expected lowercase normalization of s16 digests: %+v", withS16)
	}
	if withS16.PostStateRoot == noS16.PostStateRoot {
		t.Fatal("expected CausalLinksDigest & DelegationsDigest to change PostStateRoot")
	}
	if err := VerifyAdjudicationTransition(withS16, pubHex); err != nil {
		t.Fatalf("VerifyAdjudicationTransition(withS16): %v", err)
	}

	// 4. Tampering with either digest MUST fail closed.
	tampCausal := withS16
	tampCausal.CausalLinksDigest = strings.Repeat("5", 64)
	if err := VerifyAdjudicationTransition(tampCausal, pubHex); err == nil {
		t.Fatal("expected tampered CausalLinksDigest to fail verification")
	}
	tampDel := withS16
	tampDel.DelegationsDigest = strings.Repeat("6", 64)
	if err := VerifyAdjudicationTransition(tampDel, pubHex); err == nil {
		t.Fatal("expected tampered DelegationsDigest to fail verification")
	}
	badHex := baseTr
	badHex.CausalLinksDigest = "xyz"
	if _, err := ComputeAdjudicationPostStateRoot(badHex); err == nil {
		t.Fatal("expected non-64-hex CausalLinksDigest to fail closed")
	}
	badDelHex := baseTr
	badDelHex.DelegationsDigest = "1234"
	if _, err := ComputeAdjudicationPostStateRoot(badDelHex); err == nil {
		t.Fatal("expected non-64-hex DelegationsDigest to fail closed")
	}
}
