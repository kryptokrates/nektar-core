package guard

import (
	"strings"
	"testing"
)

func TestVerifyDecisionReceiptFailClosedTamperMatrix(t *testing.T) {
	// Unsigned receipt fails closed.
	if err := VerifyDecisionReceipt(DecisionReceipt{Decision: "Allow"}); err == nil {
		t.Fatal("expected unsigned DecisionReceipt to fail closed")
	}
	// Invalid pubkey fails closed.
	if err := VerifyDecisionReceipt(DecisionReceipt{
		Decision:       "Allow",
		IssuerPub:      "deadbeef",
		Signature:      "30440220",
		AuthzRecordHex: "617a7201",
	}); err == nil {
		t.Fatal("expected invalid issuerPub to fail closed")
	}
	// Invalid hex record fails closed.
	if err := VerifyDecisionReceipt(DecisionReceipt{
		Decision:       "Allow",
		IssuerPub:      "02" + strings.Repeat("11", 32),
		Signature:      "not-hex",
		AuthzRecordHex: "not-hex",
	}); err == nil {
		t.Fatal("expected invalid hex to fail closed")
	}
}

func TestScrubPIIAndSecretBlockingInvariants(t *testing.T) {
	// Low-signal chatter dropped.
	if res := Scrub("ok done"); res.Verdict != ScrubDroppedLowSignal {
		t.Fatalf("expected dropped_low_signal, got %s", res.Verdict)
	}
	// Clean note passes untouched.
	clean := Scrub("AlpenCloud architecture uses zero-CGO Go services in Zurich.")
	if clean.Verdict != ScrubClean || !strings.Contains(clean.SanitizedText, "AlpenCloud") {
		t.Fatalf("expected clean verdict, got %+v", clean)
	}
	// Email + IBAN + local path get redacted (never left raw).
	pii := Scrub("Contact alice@example.com about IBAN CH9300762011623852957 stored in /Users/elena/vault.")
	if pii.Verdict != ScrubRedacted || strings.Contains(pii.SanitizedText, "alice@example.com") || strings.Contains(pii.SanitizedText, "CH9300762011623852957") || strings.Contains(pii.SanitizedText, "/Users/elena") {
		t.Fatalf("SECURITY FAILURE: PII leaked in ScrubRedacted output: %+v", pii)
	}
	// Hard secret (GitHub token) MUST be ScrubBlocked and NEVER echoed in Reason or SanitizedText!
	tok := "ghp_ObsidianSecret1234567890abcdef123456"
	blk := Scrub("Accidentally committed token " + tok + " in deployment note.")
	if blk.Verdict != ScrubBlocked {
		t.Fatalf("expected ScrubBlocked for ghp_ token, got %+v", blk)
	}
	if strings.Contains(blk.SanitizedText, tok) || strings.Contains(blk.Reason, tok) {
		t.Fatalf("SECURITY FAILURE: blocked secret echoed in ScrubResult: %+v", blk)
	}
}

func FuzzScrubSecretsAndPII(f *testing.F) {
	f.Add("Contact alice@example.com at 192.168.1.10 with IBAN CH9300762011623852957")
	f.Add("ghp_ObsidianSecret1234567890abcdef123456")
	f.Add("ok")
	f.Add("password=SuperSecretRandomValue9876543210XyZ!")
	f.Fuzz(func(t *testing.T, text string) {
		res := Scrub(text)
		if len(res.ContentHashHex) != 64 {
			t.Fatalf("expected 64-hex ContentHashHex, got %q", res.ContentHashHex)
		}
		if res.Verdict == ScrubBlocked && res.SanitizedText != "" {
			t.Fatalf("SECURITY FAILURE: ScrubBlocked emitted non-empty SanitizedText")
		}
	})
}
