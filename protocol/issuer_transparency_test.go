package protocol

import (
	"encoding/hex"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func signTestTransitionWithKey(t *testing.T, priv *ec.PrivateKey, base AdjudicationTransition) AdjudicationTransition {
	t.Helper()
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	out, err := FinalizeAdjudicationTransition(base, pubHex, func(d []byte) ([]byte, error) {
		sig, sErr := priv.Sign(d)
		if sErr != nil {
			return nil, sErr
		}
		return sig.Serialize(), nil
	})
	if err != nil {
		t.Fatalf("FinalizeAdjudicationTransition: %v", err)
	}
	return out
}

func TestIssuerLogBlindAdvanceAndEquivocationProof(t *testing.T) {
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	d1 := strings.Repeat("a", 64)
	d2 := strings.Repeat("b", 64)

	// Step 1: Cross-shard transition #1 ("pred-up")
	tr1 := AdjudicationTransition{
		Shard:            "pred-up",
		Seq:              1,
		QueryAtom:        `stock_up("ACME")`,
		InputDigest:      d1,
		RulesRoot:        d1,
		Verdict:          VerdictProven,
		DerivationDigest: d1,
		OutputDigest:     d1,
		TimestampMS:      1700000001000,
	}
	blind1, err := PrepareAdjudicationForIssuerLog(&tr1)
	if err != nil {
		t.Fatalf("PrepareAdjudicationForIssuerLog(1): %v", err)
	}
	root1, err := AdvanceIssuerLogRoot("", 1, blind1)
	if err != nil {
		t.Fatalf("AdvanceIssuerLogRoot(1): %v", err)
	}
	tr1.IssuerSeq = 1
	tr1.IssuerLogRoot = root1
	tr1 = signTestTransitionWithKey(t, priv, tr1)

	// Tampering with IssuerSeq post-signing MUST fail ECDSA verification!
	tampered := tr1
	tampered.IssuerSeq = 2
	if err := VerifyAdjudicationTransition(tampered, pubHex); err == nil {
		t.Fatal("expected ECDSA failure when tampering signed IssuerSeq")
	}

	// Step 2: Equivocating fork at IssuerSeq=1 on hidden shard ("pred-down")
	trFork := AdjudicationTransition{
		Shard:            "pred-down",
		Seq:              1,
		QueryAtom:        `stock_down("ACME")`,
		InputDigest:      d2,
		RulesRoot:        d1,
		Verdict:          VerdictProven,
		DerivationDigest: d2,
		OutputDigest:     d2,
		TimestampMS:      1700000001000,
	}
	blindFork, err := PrepareAdjudicationForIssuerLog(&trFork)
	if err != nil {
		t.Fatalf("PrepareAdjudicationForIssuerLog(fork): %v", err)
	}
	rootFork, err := AdvanceIssuerLogRoot("", 1, blindFork)
	if err != nil {
		t.Fatalf("AdvanceIssuerLogRoot(fork): %v", err)
	}
	trFork.IssuerSeq = 1
	trFork.IssuerLogRoot = rootFork
	trFork = signTestTransitionWithKey(t, priv, trFork)

	fp := OracleFraudProof{
		Kind:           FraudKindIssuerSeqEquivocation,
		ProviderPubHex: pubHex,
		TransitionA:    tr1,
		TransitionB:    &trFork,
	}
	if err := VerifyOracleFraudProof(fp); err != nil {
		t.Fatalf("expected valid equivocation fraud proof, got: %v", err)
	}

	// Adversarial check 1: identical transition twice is NOT an equivocation.
	if err := VerifyOracleFraudProof(OracleFraudProof{
		Kind:           FraudKindIssuerSeqEquivocation,
		ProviderPubHex: pubHex,
		TransitionA:    tr1,
		TransitionB:    &tr1,
	}); err == nil {
		t.Fatal("expected rejection when transitionA and transitionB are identical")
	}

	// Adversarial check 2: distinct legitimate sequential IssuerSeq=1 and IssuerSeq=2 is NOT fraud.
	tr2 := trFork
	tr2.SignatureHex = ""
	tr2.IssuerSeq = 2
	root2, err := AdvanceIssuerLogRoot(root1, 2, blindFork)
	if err != nil {
		t.Fatalf("AdvanceIssuerLogRoot(2): %v", err)
	}
	tr2.IssuerLogRoot = root2
	tr2 = signTestTransitionWithKey(t, priv, tr2)
	if err := VerifyOracleFraudProof(OracleFraudProof{
		Kind:           FraudKindIssuerSeqEquivocation,
		ProviderPubHex: pubHex,
		TransitionA:    tr1,
		TransitionB:    &tr2,
	}); err == nil {
		t.Fatal("expected rejection when transitions carry sequential IssuerSeq 1 vs 2")
	}

	// Adversarial check 3: forged reporter signature from wrong key is rejected.
	otherPriv, _ := ec.NewPrivateKey()
	forgedFork := signTestTransitionWithKey(t, otherPriv, AdjudicationTransition{
		Shard:            "pred-down",
		Seq:              1,
		QueryAtom:        `stock_down("ACME")`,
		InputDigest:      d2,
		RulesRoot:        d1,
		Verdict:          VerdictProven,
		DerivationDigest: d2,
		OutputDigest:     d2,
		IssuerSeq:        1,
		IssuerLogRoot:    rootFork,
		TimestampMS:      1700000001000,
	})
	if err := VerifyOracleFraudProof(OracleFraudProof{
		Kind:           FraudKindIssuerSeqEquivocation,
		ProviderPubHex: pubHex,
		TransitionA:    tr1,
		TransitionB:    &forgedFork,
	}); err == nil {
		t.Fatal("expected rejection when transitionB is signed by a different key")
	}
}
