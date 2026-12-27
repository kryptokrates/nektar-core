package marketpolicy

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

var (
	tagMarketPolicyEnvelope = []byte("nektar:market-policy:v1")

	ErrPolicyEnvelopeInvalid = errors.New("marketpolicy: invalid policy envelope")
	ErrPolicyEnvelopeTamper  = errors.New("marketpolicy: policy digest or BRC-179 fingerprint mismatch")
	ErrPolicySignatureBad    = errors.New("marketpolicy: invalid issuer signature")
)

// SignedMarketPolicyEnvelope is the portable, exportable/importable BRC-179 + BRC-181 policy container (`.policy.json`).
type SignedMarketPolicyEnvelope struct {
	Schema                   string       `json:"schema"`
	Policy                   MarketPolicy `json:"policy"`
	HumanManifestFingerprint string       `json:"humanManifestFingerprint"`
	AgentManifestFingerprint string       `json:"agentManifestFingerprint"`
	PolicyDigestHex          string       `json:"policyDigest"`
	IssuerPubHex             string       `json:"issuerPubHex,omitempty"`
	SignatureHex             string       `json:"signatureHex,omitempty"`
}

// ComputePolicyFingerprints returns the deterministic policy digest and BRC-179 human & agent manifest fingerprints.
func ComputePolicyFingerprints(pol MarketPolicy) (policyDigestHex, humanFP, agentFP string, err error) {
	pol.Normalize()
	hMan, err := BuildManifest("human", pol.Capabilities.Human)
	if err != nil {
		return "", "", "", err
	}
	aMan, err := BuildManifest("agent", pol.Capabilities.Agent)
	if err != nil {
		return "", "", "", err
	}
	canon, err := core.CanonicalJSON(struct {
		Policy  MarketPolicy `json:"policy"`
		HumanFP string       `json:"humanFp"`
		AgentFP string       `json:"agentFp"`
	}{
		Policy:  pol,
		HumanFP: hMan.FingerprintHex,
		AgentFP: aMan.FingerprintHex,
	})
	if err != nil {
		return "", "", "", err
	}
	digest := core.DSHA256(core.Concat(tagMarketPolicyEnvelope, canon))
	return hex.EncodeToString(digest), hMan.FingerprintHex, aMan.FingerprintHex, nil
}

// BuildSignedEnvelope normalizes pol, computes BRC-179 manifest fingerprints + policy digest, and optionally signs with signDigest.
func BuildSignedEnvelope(pol MarketPolicy, signerPubHex string, signDigest func([]byte) ([]byte, error)) (*SignedMarketPolicyEnvelope, error) {
	pol.Normalize()
	pub := strings.ToLower(strings.TrimSpace(signerPubHex))
	if pub != "" {
		pol.IssuerPubHex = pub
	}
	digestHex, humanFP, agentFP, err := ComputePolicyFingerprints(pol)
	if err != nil {
		return nil, err
	}
	env := &SignedMarketPolicyEnvelope{
		Schema:                   SchemaVersion,
		Policy:                   pol,
		HumanManifestFingerprint: humanFP,
		AgentManifestFingerprint: agentFP,
		PolicyDigestHex:          digestHex,
		IssuerPubHex:             pub,
	}
	if pub != "" && signDigest != nil {
		digestBytes, dErr := hex.DecodeString(digestHex)
		if dErr != nil {
			return nil, dErr
		}
		sig, sErr := signDigest(digestBytes)
		if sErr != nil {
			return nil, fmt.Errorf("marketpolicy: sign envelope: %w", sErr)
		}
		env.SignatureHex = hex.EncodeToString(sig)
	}
	return env, nil
}

// VerifySignedEnvelope validates schema, BRC-179 fingerprints, canonical policy digest, and ECDSA signature (when present).
func VerifySignedEnvelope(env *SignedMarketPolicyEnvelope) error {
	if env == nil || strings.TrimSpace(env.Schema) != SchemaVersion {
		return fmt.Errorf("%w: expected schema %q", ErrPolicyEnvelopeInvalid, SchemaVersion)
	}
	cp := env.Policy
	cp.Normalize()
	wantDigest, wantHumanFP, wantAgentFP, err := ComputePolicyFingerprints(cp)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(env.HumanManifestFingerprint), wantHumanFP) ||
		!strings.EqualFold(strings.TrimSpace(env.AgentManifestFingerprint), wantAgentFP) ||
		!strings.EqualFold(strings.TrimSpace(env.PolicyDigestHex), wantDigest) {
		return ErrPolicyEnvelopeTamper
	}
	sigHex := strings.TrimSpace(env.SignatureHex)
	pubHex := strings.ToLower(strings.TrimSpace(env.IssuerPubHex))
	if sigHex != "" {
		if pubHex == "" {
			return fmt.Errorf("%w: signature present without issuerPubHex", ErrPolicySignatureBad)
		}
		digestBytes, dErr := hex.DecodeString(wantDigest)
		if dErr != nil {
			return dErr
		}
		if err := core.FastVerifyStrictHex(pubHex, sigHex, digestBytes); err != nil {
			return fmt.Errorf("%w: %w", ErrPolicySignatureBad, err)
		}
	}
	return nil
}

// ParseAndVerifyEnvelope parses a portable `.policy.json` file (either full SignedMarketPolicyEnvelope or bare MarketPolicy)
// and verifies its integrity fail-closed.
func ParseAndVerifyEnvelope(raw []byte) (*SignedMarketPolicyEnvelope, error) {
	var peek struct {
		Policy          json.RawMessage `json:"policy"`
		PolicyDigestHex string          `json:"policyDigest"`
	}
	if err := json.Unmarshal(raw, &peek); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicyEnvelopeInvalid, err)
	}
	if len(peek.Policy) > 0 || peek.PolicyDigestHex != "" {
		var env SignedMarketPolicyEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrPolicyEnvelopeInvalid, err)
		}
		if err := VerifySignedEnvelope(&env); err != nil {
			return nil, err
		}
		env.Policy.Normalize()
		return &env, nil
	}
	var pol MarketPolicy
	if err := json.Unmarshal(raw, &pol); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicyEnvelopeInvalid, err)
	}
	return BuildSignedEnvelope(pol, "", nil)
}

// FormatPolicySummary renders a clean, readable plain-English summary of a SignedMarketPolicyEnvelope for CLI/MCP display.
func FormatPolicySummary(env *SignedMarketPolicyEnvelope) string {
	if env == nil {
		return "Market Policy: unavailable\n"
	}
	p := env.Policy
	p.Normalize()
	var b strings.Builder
	fmt.Fprintf(&b, "Market Policy · %s (%s)\n", firstLabel(p.Preset, "custom"), p.Schema)
	fmt.Fprintf(&b, "  Policy Digest:   %s\n", shortHex(env.PolicyDigestHex))
	fmt.Fprintf(&b, "  BRC-179 Human:   %s\n", shortHex(env.HumanManifestFingerprint))
	fmt.Fprintf(&b, "  BRC-179 Agent:   %s (Vault & Policy Admin permanently hard-blocked)\n", shortHex(env.AgentManifestFingerprint))
	fmt.Fprintf(&b, "  Publish Rules:   default=%d sats · TTL=%dh · Vault=%s · Refines=%v · BlockAIDrafts=%v\n",
		p.Publish.DefaultPriceSats, p.Publish.DefaultTTLHours, p.Publish.VaultSaleMode,
		p.Publish.AutoIncludeRefinesLineage, p.Publish.BlockUnverifiedAIDrafts)
	fmt.Fprintf(&b, "  BRC-181 Spend:   perTx=%d sats · 24h=%d sats · lifetime=%d sats · maxFee=%d sats · 0-conf<=%d sats\n",
		p.Spend.PerTxCapSats, p.Spend.PeriodCapSats, p.Spend.TotalBudgetSats, p.Spend.MaxFeeSats, p.Spend.ZeroConfMaxSats)
	fmt.Fprintf(&b, "  Incoming Trust:  adopt=%s · requireSig=%v · requireFreshUTXO=%v · neverAutoRules=%v\n",
		p.Incoming.DefaultAdoptMode, p.Incoming.RequireOriginSignature, p.Incoming.RequireFreshUTXO, p.Incoming.NeverAutoCompileRules)
	if len(p.SpaceOverrides) > 0 {
		fmt.Fprintf(&b, "  Space Overrides: %d tightened project Space(s)\n", len(p.SpaceOverrides))
	}
	return b.String()
}

func firstLabel(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

func shortHex(h string) string {
	h = strings.TrimSpace(h)
	if len(h) > 16 {
		return h[:16] + "..."
	}
	return h
}
