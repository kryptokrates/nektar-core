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
