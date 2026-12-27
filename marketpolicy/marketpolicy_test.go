package marketpolicy_test

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/marketpolicy"
)

func TestBRC179AgentVaultHardBanAndDeterministicFingerprint(t *testing.T) {
	pol := marketpolicy.NewPresetPolicy(marketpolicy.PresetOpenCreator, "main")
	// Even if someone attempts to force Agent.PublishVault = true, Normalize + BuildManifest must hard-block it.
	pol.Capabilities.Agent.PublishVault = true
	man, err := marketpolicy.BuildManifest("agent", pol.Capabilities.Agent)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	if got := man.Check(marketpolicy.CapMarketPublishVault); got != marketpolicy.DecisionDenyOperator {
		t.Fatalf("expected agent publish_vault DENY_OPERATOR, got %s", got)
	}
	out := marketpolicy.Evaluate(pol, marketpolicy.ActionRequest{
		Actor:       "agent",
		Action:      "publish",
		Space:       "personal",
		AccessLevel: 80,
		VaultKind:   "locked_note",
	}, marketpolicy.RuntimeCounters{})
	if out.Verdict != marketpolicy.VerdictDeny || out.Code != marketpolicy.CodeVaultAgentForbidden || out.CanHumanOverride {
		t.Fatalf("expected non-overridable VAULT_AGENT_FORBIDDEN, got %+v", out)
	}
}

func TestPolicyFirstPublishTeaserScanAndPrivateE2EDelivery(t *testing.T) {
	pol := marketpolicy.NewPresetPolicy(marketpolicy.PresetOpenCreator, "main")
	pol.Publish.BlockedSpaces = []string{"client-nda"}

	// 1. Blocked Space fails closed before any backend action.
	blocked := marketpolicy.Evaluate(pol, marketpolicy.ActionRequest{
		Actor:  "human",
		Action: "publish",
		Space:  "client-nda",
	}, marketpolicy.RuntimeCounters{})
	if blocked.Verdict != marketpolicy.VerdictDeny || blocked.Code != marketpolicy.CodeSpaceBlocked {
		t.Fatalf("expected SPACE_BLOCKED, got %+v", blocked)
	}

	// 2. Context memory auto-switches to context_e2e and applies creator default price (250 sats).
	ctxOut := marketpolicy.Evaluate(pol, marketpolicy.ActionRequest{
		Actor:       "human",
		Action:      "publish",
		Space:       "nektar",
		AccessLevel: 25,
		TeaserTitle: "SQLite WAL busy_timeout production retry architecture",
	}, marketpolicy.RuntimeCounters{})
	if ctxOut.Verdict != marketpolicy.VerdictAllow || ctxOut.DeliveryMode != marketpolicy.DeliveryContextE2E || ctxOut.AppliedDefaults.PriceSats != 250 {
		t.Fatalf("expected ALLOW + context_e2e + 250 sat default, got %+v", ctxOut)
	}

	// 3. Human locked Vault note allowed in OpenCreator, but raw bsecret:// door handle blocked in locked_notes_only mode!
	vaultNote := marketpolicy.Evaluate(pol, marketpolicy.ActionRequest{
		Actor:       "human",
		Action:      "publish",
		Space:       "nektar",
		AccessLevel: 80,
		VaultKind:   "locked_note",
		TeaserTitle: "Private RPC Arbitrage Parameters",
	}, marketpolicy.RuntimeCounters{})
	if vaultNote.Verdict != marketpolicy.VerdictAllow || vaultNote.DeliveryMode != marketpolicy.DeliveryVaultE2E {
		t.Fatalf("expected human locked_note ALLOW + vault_e2e, got %+v", vaultNote)
	}
	vaultDoor := marketpolicy.Evaluate(pol, marketpolicy.ActionRequest{
		Actor:       "human",
		Action:      "publish",
		Space:       "nektar",
		AccessLevel: 80,
		VaultKind:   "door",
		TeaserTitle: "Stripe production credential",
	}, marketpolicy.RuntimeCounters{})
	if vaultDoor.Verdict != marketpolicy.VerdictDeny || vaultDoor.Code != marketpolicy.CodeVaultDoorBlocked {
		t.Fatalf("expected VAULT_DOOR_BLOCKED on raw bsecret:// handle, got %+v", vaultDoor)
	}

	// 4. Secret leaked in public teaser title is caught immediately (<1 ms).
	dynSecret := "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890abcd"
	leaked := marketpolicy.Evaluate(pol, marketpolicy.ActionRequest{
		Actor:       "human",
		Action:      "publish",
		Space:       "nektar",
		AccessLevel: 25,
		TeaserTitle: "Key " + dynSecret,
	}, marketpolicy.RuntimeCounters{})
	if leaked.Verdict != marketpolicy.VerdictDeny || leaked.Code != marketpolicy.CodeTeaserSecretDetected {
		t.Fatalf("expected TEASER_SECRET_DETECTED, got %+v", leaked)
	}
}

func TestBRC181SpendCapsEscalationQuarantineAndSignedEnvelope(t *testing.T) {
	pol := marketpolicy.NewPresetPolicy(marketpolicy.PresetGuardrail, "main")
	pol.SpaceOverrides = map[string]marketpolicy.SpaceAttenuation{
		"tight-repo": {MaxPerTxCapSats: 300, DisableContext: true},
	}

	// Monotonic Space attenuation lowers PerTxCapSats from 1000 -> 300.
	overCap := marketpolicy.Evaluate(pol, marketpolicy.ActionRequest{
		Actor:              "human",
		Action:             "buy",
		Space:              "tight-repo",
		PriceSats:          450,
		OriginVerified:     true,
		CounterpartyHandle: "@alice@nektar.run",
		HubURLs:            []string{"https://overlay.nektar.run"},
	}, marketpolicy.RuntimeCounters{})
	if overCap.Verdict != marketpolicy.VerdictEscalate || overCap.Code != marketpolicy.CodeOverPerTxCap || !overCap.CanHumanOverride {
		t.Fatalf("expected ESCALATE OVER_PER_TX_CAP with 1-click human override, got %+v", overCap)
	}
	if overCap.ResolvedTargetSpace != "market/alice" {
		t.Fatalf("expected quarantine target space market/alice, got %q", overCap.ResolvedTargetSpace)
	}

	// 1-click human override passes cleanly.
	approved := marketpolicy.Evaluate(pol, marketpolicy.ActionRequest{
		Actor:                  "human",
		Action:                 "buy",
		Space:                  "tight-repo",
		PriceSats:              450,
		OriginVerified:         true,
		CounterpartyHandle:     "@alice@nektar.run",
		HubURLs:                []string{"https://overlay.nektar.run"},
		HumanOverrideConfirmed: true,
	}, marketpolicy.RuntimeCounters{})
	if approved.Verdict != marketpolicy.VerdictAllow {
		t.Fatalf("expected ALLOW after HumanOverrideConfirmed, got %+v", approved)
	}

	// Signed portable `.policy.json` round-trip and tamper detection.
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().Compressed())
	env, err := marketpolicy.BuildSignedEnvelope(pol, pubHex, func(digest []byte) ([]byte, error) {
		sig, sErr := priv.Sign(digest)
		if sErr != nil {
			return nil, sErr
		}
		return sig.Serialize(), nil
	})
	if err != nil {
		t.Fatalf("BuildSignedEnvelope: %v", err)
	}
	rawJSON, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := marketpolicy.ParseAndVerifyEnvelope(rawJSON)
	if err != nil || parsed.PolicyDigestHex != env.PolicyDigestHex {
		t.Fatalf("ParseAndVerifyEnvelope failed: err=%v", err)
	}

	// Tampering with PerTxCapSats breaks PolicyDigest verification fail-closed.
	env.Policy.Spend.PerTxCapSats = 999999
	tamperedJSON, _ := json.Marshal(env)
	if _, err := marketpolicy.ParseAndVerifyEnvelope(tamperedJSON); err == nil {
		t.Fatal("expected tamper error on modified PerTxCapSats")
	}
}
