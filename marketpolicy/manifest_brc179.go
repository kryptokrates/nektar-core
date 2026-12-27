// Package marketpolicy implements the unified BRC-179 Capability Manifest
// ("bsv-capability-manifest/v1") and BRC-181 Spend & Market Policy engine
// ("nektar-market-policy/v1") for Policy-First fragment commerce across UI, CLI, and MCP.
//
// It is a pure Layer-1 deterministic package with zero network calls and zero raw private keys.
package marketpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// BRC179Domain is the normative BRC-179 §2 domain-separation string.
const BRC179Domain = "bsv-capability-manifest/v1"

// Tier is one of the eight normative BRC-179 §5 risk tiers in canonical sensitivity order.
type Tier string

const (
	TierRead     Tier = "READ"
	TierVerify   Tier = "VERIFY"
	TierOps      Tier = "OPS"
	TierCrypto   Tier = "CRYPTO"
	TierIdentity Tier = "IDENTITY"
	TierNetwork  Tier = "NETWORK"
	TierSpend    Tier = "SPEND"
	TierAdmin    Tier = "ADMIN"
)

// Valid reports whether t is one of the eight normative BRC-179 tiers.
func (t Tier) Valid() bool {
	switch t {
	case TierRead, TierVerify, TierOps, TierCrypto, TierIdentity, TierNetwork, TierSpend, TierAdmin:
		return true
	default:
		return false
	}
}

// DefaultEnabled implements BRC-179 §5: default_enabled(tier) iff tier in {READ, VERIFY}.
func (t Tier) DefaultEnabled() bool {
	return t == TierRead || t == TierVerify
}

// Decision is the four-valued fail-closed BRC-179 §10 capability decision enum.
type Decision string

const (
	DecisionAllow           Decision = "ALLOW"
	DecisionDenyUnknown     Decision = "DENY_UNKNOWN"
	DecisionDenyTierDefault Decision = "DENY_TIER_DEFAULT"
	DecisionDenyOperator    Decision = "DENY_OPERATOR"
)

var (
	ErrManifestStructural = errors.New("brc179: manifest structural error")
	ErrManifestTampered   = errors.New("brc179: manifest fingerprint mismatch")
)

// Canonical Nektar Market BRC-179 capability IDs (`nektar.market.<method>`).
const (
	CapMarketDiscover       = "nektar.market.discover"
	CapMarketDryRun         = "nektar.market.dry_run"
	CapMarketPublishPublic  = "nektar.market.publish_public"
	CapMarketPublishContext = "nektar.market.publish_context"
	CapMarketPublishVault   = "nektar.market.publish_vault"
	CapMarketRetract        = "nektar.market.retract"
	CapMarketBuyFree        = "nektar.market.buy_free"
	CapMarketBuyPaid        = "nektar.market.buy_paid"
	CapMarketBountyPost     = "nektar.market.bounty_post"
	CapMarketBountyFulfill  = "nektar.market.bounty_fulfill"
	CapMarketReclaim        = "nektar.market.reclaim"
	CapMarketPolicyRead     = "nektar.market.policy_read"
	CapMarketPolicyAdmin    = "nektar.market.policy_admin"
)

// Capability describes one exposed Market method per BRC-179 §3.
type Capability struct {
	ID          string `json:"id"`
	Product     string `json:"product"`
	Surface     string `json:"surface"`
	Method      string `json:"method"`
	Tier        Tier   `json:"tier"`
	Allow       *bool  `json:"allow,omitempty"`
	Description string `json:"description,omitempty"`
}

// EffectiveEnabled resolves effective(cap) per BRC-179 §5 and §7.1.
func (c Capability) EffectiveEnabled() bool {
	if c.Allow != nil {
		return *c.Allow
	}
	return c.Tier.DefaultEnabled()
}

// Validate enforces BRC-179 §3-§5 structural invariants.
func (c Capability) Validate() error {
	if c.Product == "" || c.Surface == "" || c.Method == "" || c.ID == "" {
		return fmt.Errorf("%w: id, product, surface, and method are required", ErrManifestStructural)
	}
	want := c.Product + "." + c.Surface + "." + c.Method
	if c.ID != want {
		return fmt.Errorf("%w: capability id %q != %q", ErrManifestStructural, c.ID, want)
	}
	if !c.Tier.Valid() {
		return fmt.Errorf("%w: invalid tier %q", ErrManifestStructural, c.Tier)
	}
	return nil
}

// Manifest is a BRC-179 §6 capability manifest container with a deterministic SHA-256 fingerprint.
type Manifest struct {
	Schema          string       `json:"schema"`
	ManifestVersion string       `json:"manifestVersion"`
	Actor           string       `json:"actor"` // "human" | "agent"
	FingerprintHex  string       `json:"fingerprint"`
	Capabilities    []Capability `json:"capabilities"`

	byID map[string]Capability
}

type fingerprintRow struct {
	ID      string `json:"id"`
	Tier    Tier   `json:"tier"`
	Enabled bool   `json:"enabled"`
}

// BuildManifest constructs, sorts, and fingerprints the BRC-179 capability manifest for actor ("human" or "agent").
// Safety invariant: autonomous AI agents ("agent") are permanently forced to Allow=false on CapMarketPublishVault
// and CapMarketPolicyAdmin regardless of configuration.
func BuildManifest(actor string, toggles ActorCapabilities) (*Manifest, error) {
	normActor := strings.ToLower(strings.TrimSpace(actor))
	if normActor != "agent" {
		normActor = "human"
	}
	isAgent := normActor == "agent"

	boolPtr := func(v bool) *bool { return &v }
	vaultAllow := toggles.PublishVault
	adminAllow := toggles.PolicyAdmin
	if isAgent {
		vaultAllow = false
		adminAllow = false
	}

	caps := []Capability{
		{ID: CapMarketDiscover, Product: "nektar", Surface: "market", Method: "discover", Tier: TierRead, Allow: boolPtr(toggles.Discover), Description: "Discover fragment listings and Wanted bounties across 1bsv Overlay Hubs."},
		{ID: CapMarketDryRun, Product: "nektar", Surface: "market", Method: "dry_run", Tier: TierVerify, Allow: boolPtr(true), Description: "Preview Shared vs. Kept Private trust boundary and policy verdict."},
		{ID: CapMarketPublishPublic, Product: "nektar", Surface: "market", Method: "publish_public", Tier: TierNetwork, Allow: boolPtr(toggles.PublishPublic), Description: "Publish Public (level 0) MemoryPacket bundles or KeyRing epoch passes."},
		{ID: CapMarketPublishContext, Product: "nektar", Surface: "market", Method: "publish_context", Tier: TierCrypto, Allow: boolPtr(toggles.PublishContext), Description: "Sell private Context (level 25) memories via redacted teaser + E2E buyer-sealed bbox envelope."},
		{ID: CapMarketPublishVault, Product: "nektar", Surface: "market", Method: "publish_vault", Tier: TierAdmin, Allow: boolPtr(vaultAllow), Description: "Human-only E2E buyer-sealed Vault sale with explicit OwnerVaultRelease signature."},
		{ID: CapMarketRetract, Product: "nektar", Surface: "market", Method: "retract", Tier: TierOps, Allow: boolPtr(toggles.Retract), Description: "Sweep L1 carrier funding slot and broadcast Hub RetirementAd."},
		{ID: CapMarketBuyFree, Product: "nektar", Surface: "market", Method: "buy_free", Tier: TierOps, Allow: boolPtr(toggles.BuyFree), Description: "Claim and verify 0-sat free MemoryPackets into quarantine/target Space."},
		{ID: CapMarketBuyPaid, Product: "nektar", Surface: "market", Method: "buy_paid", Tier: TierSpend, Allow: boolPtr(toggles.BuyPaid), Description: "Purchase paid fragment listings within BRC-181 spend policy bounds."},
		{ID: CapMarketBountyPost, Product: "nektar", Surface: "market", Method: "bounty_post", Tier: TierSpend, Allow: boolPtr(toggles.BountyPost), Description: "Post Wanted memory bounties funded via bcommon/race rank payouts."},
		{ID: CapMarketBountyFulfill, Product: "nektar", Surface: "market", Method: "bounty_fulfill", Tier: TierNetwork, Allow: boolPtr(toggles.BountyFulfill), Description: "Fulfill open Wanted bounties with verified local fragments."},
		{ID: CapMarketReclaim, Product: "nektar", Surface: "market", Method: "reclaim", Tier: TierOps, Allow: boolPtr(toggles.Reclaim), Description: "Reclaim expired unfulfilled envelopes or bounties back to local wallet."},
		{ID: CapMarketPolicyRead, Product: "nektar", Surface: "market", Method: "policy_read", Tier: TierRead, Allow: boolPtr(true), Description: "Inspect active Market Policy, defaults, and BRC-179 manifest fingerprint."},
		{ID: CapMarketPolicyAdmin, Product: "nektar", Surface: "market", Method: "policy_admin", Tier: TierAdmin, Allow: boolPtr(adminAllow), Description: "Mutate or import signed Market Policy settings (human operator only)."},
	}

	slices.SortFunc(caps, func(a, b Capability) int { return strings.Compare(a.ID, b.ID) })
	byID := make(map[string]Capability, len(caps))
	rows := make([]fingerprintRow, 0, len(caps))
	for _, c := range caps {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		byID[c.ID] = c
		rows = append(rows, fingerprintRow{ID: c.ID, Tier: c.Tier, Enabled: c.EffectiveEnabled()})
	}

	canon, err := core.CanonicalJSON(struct {
		Schema string           `json:"schema"`
		Actor  string           `json:"actor"`
		Rows   []fingerprintRow `json:"rows"`
	}{
		Schema: BRC179Domain,
		Actor:  normActor,
		Rows:   rows,
	})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte(BRC179Domain+"\x00"), canon...))

	return &Manifest{
		Schema:          BRC179Domain,
		ManifestVersion: "1.0.0",
		Actor:           normActor,
		FingerprintHex:  hex.EncodeToString(sum[:]),
		Capabilities:    caps,
		byID:            byID,
	}, nil
}

// Check evaluates capabilityID fail-closed per BRC-179 §10.
func (m *Manifest) Check(capabilityID string) Decision {
	if m == nil {
		return DecisionDenyUnknown
	}
	c, ok := m.byID[capabilityID]
	if !ok {
		for _, item := range m.Capabilities {
			if item.ID == capabilityID {
				c = item
				ok = true
				break
			}
		}
	}
	if !ok {
		return DecisionDenyUnknown
	}
	if c.Allow == nil {
		if c.Tier.DefaultEnabled() {
			return DecisionAllow
		}
		return DecisionDenyTierDefault
	}
	if *c.Allow {
		return DecisionAllow
	}
	return DecisionDenyOperator
}
