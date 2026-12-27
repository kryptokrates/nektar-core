package marketpolicy

import (
	"slices"
	"strings"
)

// SchemaVersion identifies the unified portable BRC-179 + BRC-181 Market Policy JSON envelope.
const SchemaVersion = "nektar-market-policy/v1"

// VaultSaleMode controls whether human owners may marketize Vault items via E2E buyer-encrypted delivery.
const (
	VaultSaleDisabled            = "disabled"
	VaultSaleLockedNotesOnly     = "locked_notes_only"
	VaultSaleAllWithConfirmation = "all_with_confirmation"
)

// AdoptDestinationMode controls where purchased/adopted cross-user fragments land by default.
const (
	AdoptModeQuarantineBySeller = "quarantine_by_seller" // market/<seller> (Tainted=true, unpinned)
	AdoptModeActiveSpace        = "active_space"
)

// ActorCapabilities holds the BRC-179 method switches for one actor class ("human" or "agent").
type ActorCapabilities struct {
	Discover       bool `json:"discover"`
	PublishPublic  bool `json:"publishPublic"`
	PublishContext bool `json:"publishContext"`
	PublishVault   bool `json:"publishVault"`
	Retract        bool `json:"retract"`
	BuyFree        bool `json:"buyFree"`
	BuyPaid        bool `json:"buyPaid"`
	BountyPost     bool `json:"bountyPost"`
	BountyFulfill  bool `json:"bountyFulfill"`
	Reclaim        bool `json:"reclaim"`
	PolicyAdmin    bool `json:"policyAdmin"`
}

// CapabilityMatrix pairs Human (UI/CLI) and Autonomous AI Agent (MCP) BRC-179 switches.
type CapabilityMatrix struct {
	Human ActorCapabilities `json:"human"`
	Agent ActorCapabilities `json:"agent"`
}

// DestCap binds a tighter per-transaction satoshi ceiling to a specific Hub URL or @handle counterparty (BRC-181 `dest_caps`).
type DestCap struct {
	Dest    string `json:"dest"`
	CapSats uint64 `json:"capSats"`
}

// PublishRules governs what memories may be listed, how private memories are protected, and pre-filled publish defaults.
type PublishRules struct {
	AllowedSpaces              []string `json:"allowedSpaces,omitempty"`
	BlockedSpaces              []string `json:"blockedSpaces,omitempty"`
	AllowedDomains             []string `json:"allowedDomains,omitempty"`
	BlockedDomains             []string `json:"blockedDomains,omitempty"`
	BlockUnverifiedAIDrafts    bool     `json:"blockUnverifiedAiDrafts"`
	ScanPublicTeaserForSecrets bool     `json:"scanPublicTeaserForSecrets"`
	VaultSaleMode              string   `json:"vaultSaleMode"` // disabled | locked_notes_only | all_with_confirmation
	VaultAllowedBuyers         []string `json:"vaultAllowedBuyers,omitempty"`
	AutoIncludeRefinesLineage  bool     `json:"autoIncludeRefinesLineage"`

	// Pre-filled defaults applied automatically so users never re-enter repetitive fields.
	DefaultPriceSats   uint64   `json:"defaultPriceSats"`
	DefaultTTLHours    int      `json:"defaultTtlHours"`
	DefaultHubs        []string `json:"defaultHubs,omitempty"`
	DefaultProductKind string   `json:"defaultProductKind"` // memory_packet | keyring_pass
	DefaultEpochSpan   uint64   `json:"defaultEpochSpan"`
}

// SpendRules implements BRC-181 quantitative caps, counterparty allowlists, circuit breakers, and 0-conf bounds.
type SpendRules struct {
	PerTxCapSats           uint64    `json:"perTxCapSats"`
	PeriodCapSats          uint64    `json:"periodCapSats"`
	PeriodWindowSec        int64     `json:"periodWindowSec"`
	TotalBudgetSats        uint64    `json:"totalBudgetSats,omitempty"` // 0 = no lifetime ceiling beyond period cap
	MaxFeeSats             uint64    `json:"maxFeeSats"`
	ZeroConfMaxSats        uint64    `json:"zeroConfMaxSats"`
	DestAllowlist          []string  `json:"destAllowlist,omitempty"`
	BlockedHandles         []string  `json:"blockedHandles,omitempty"`
	DestCaps               []DestCap `json:"destCaps,omitempty"`
	RateLimitPerMin        int       `json:"rateLimitPerMin"`
	CBBurstPerMin          int       `json:"cbBurstPerMin"`
	CBMaxNewCounterparties int       `json:"cbMaxNewCounterparties"`
	EscalateOverPerTx      bool      `json:"escalateOverPerTx"`
	EscalateOffAllowlist   bool      `json:"escalateOffAllowlist"`
}

// IncomingTrustRules governs verification, freshness, and quarantine isolation of adopted fragments.
type IncomingTrustRules struct {
	RequireOriginSignature bool   `json:"requireOriginSignature"`
	RequireFreshUTXO       bool   `json:"requireFreshUtxo"`
	DefaultAdoptMode       string `json:"defaultAdoptMode"` // quarantine_by_seller | active_space
	NeverAutoCompileRules  bool   `json:"neverAutoCompileRules"`
}

// SpaceAttenuation defines an optional per-Space tighter policy override (BRC-181 monotonic attenuation).
type SpaceAttenuation struct {
	DisablePublish  bool     `json:"disablePublish,omitempty"`
	DisableContext  bool     `json:"disableContext,omitempty"`
	DisableVault    bool     `json:"disableVault,omitempty"`
	MaxPerTxCapSats uint64   `json:"maxPerTxCapSats,omitempty"`
	BlockedDomains  []string `json:"blockedDomains,omitempty"`
}

// MarketPolicy is the unified BRC-179 + BRC-181 configuration applied everywhere (App, CLI, MCP).
type MarketPolicy struct {
	Schema         string                      `json:"schema"`
	Preset         string                      `json:"preset"`
	Network        string                      `json:"network"`
	IssuerPubHex   string                      `json:"issuerPubHex,omitempty"`
	IssuerHandle   string                      `json:"issuerHandle,omitempty"`
	UpdatedAt      int64                       `json:"updatedAt"`
	Capabilities   CapabilityMatrix            `json:"capabilities"`
	Publish        PublishRules                `json:"publish"`
	Spend          SpendRules                  `json:"spend"`
	Incoming       IncomingTrustRules          `json:"incoming"`
	SpaceOverrides map[string]SpaceAttenuation `json:"spaceOverrides,omitempty"`
}

// Normalize sanitizes defaults, enforces hard safety invariants (AI agents never get Vault/PolicyAdmin),
// and canonicalizes lists so fingerprints and evaluations are 100% deterministic.
func (p *MarketPolicy) Normalize() {
	if p == nil {
		return
	}
	if strings.TrimSpace(p.Schema) == "" {
		p.Schema = SchemaVersion
	}
	if strings.TrimSpace(p.Preset) == "" {
		p.Preset = PresetGuardrail
	}
	if strings.TrimSpace(p.Network) == "" {
		p.Network = "main"
	}
	// Hard invariant: AI agents can NEVER publish Vault secrets or mutate Policy.
	p.Capabilities.Agent.PublishVault = false
	p.Capabilities.Agent.PolicyAdmin = false
	p.Capabilities.Human.PolicyAdmin = true

	switch p.Publish.VaultSaleMode {
	case VaultSaleDisabled, VaultSaleLockedNotesOnly, VaultSaleAllWithConfirmation:
	default:
		p.Publish.VaultSaleMode = VaultSaleDisabled
	}
	if p.Publish.VaultSaleMode == VaultSaleDisabled {
		p.Capabilities.Human.PublishVault = false
	}
	if p.Publish.DefaultTTLHours <= 0 {
		p.Publish.DefaultTTLHours = 168
	}
	if p.Publish.DefaultProductKind != "keyring_pass" {
		p.Publish.DefaultProductKind = "memory_packet"
	}
	if p.Publish.DefaultEpochSpan == 0 {
		p.Publish.DefaultEpochSpan = 5
	}
	if p.Spend.PeriodWindowSec <= 0 {
		p.Spend.PeriodWindowSec = 86400
	}
	if p.Spend.MaxFeeSats == 0 {
		p.Spend.MaxFeeSats = 50
	}
	if p.Spend.ZeroConfMaxSats == 0 || p.Spend.ZeroConfMaxSats > 10_000 {
		p.Spend.ZeroConfMaxSats = 10_000
	}
	if p.Incoming.DefaultAdoptMode != AdoptModeActiveSpace {
		p.Incoming.DefaultAdoptMode = AdoptModeQuarantineBySeller
	}
	p.Publish.AllowedSpaces = cleanSortedStrings(p.Publish.AllowedSpaces)
	p.Publish.BlockedSpaces = cleanSortedStrings(p.Publish.BlockedSpaces)
	p.Publish.AllowedDomains = cleanSortedStrings(p.Publish.AllowedDomains)
	p.Publish.BlockedDomains = cleanSortedStrings(p.Publish.BlockedDomains)
	p.Publish.VaultAllowedBuyers = cleanSortedStrings(p.Publish.VaultAllowedBuyers)
	p.Publish.DefaultHubs = cleanSortedStrings(p.Publish.DefaultHubs)
	p.Spend.DestAllowlist = cleanSortedStrings(p.Spend.DestAllowlist)
	p.Spend.BlockedHandles = cleanSortedStrings(p.Spend.BlockedHandles)
}

// AttenuateForSpace applies monotonic BRC-181 tightening for a specific project Space.
// A Space override can ONLY restrict capabilities, add blocked domains, or lower caps — never widen them.
func AttenuateForSpace(base MarketPolicy, space string) MarketPolicy {
	out := base
	out.Normalize()
	sp := strings.TrimSpace(space)
	if sp == "" || len(base.SpaceOverrides) == 0 {
		return out
	}
	var ov *SpaceAttenuation
	for k, v := range base.SpaceOverrides {
		if strings.EqualFold(strings.TrimSpace(k), sp) {
			cp := v
			ov = &cp
			break
		}
	}
	if ov == nil {
		return out
	}
	if ov.DisablePublish {
		out.Capabilities.Human.PublishPublic = false
		out.Capabilities.Human.PublishContext = false
		out.Capabilities.Human.PublishVault = false
		out.Capabilities.Agent.PublishPublic = false
		out.Capabilities.Agent.PublishContext = false
	}
	if ov.DisableContext {
		out.Capabilities.Human.PublishContext = false
		out.Capabilities.Agent.PublishContext = false
	}
	if ov.DisableVault {
		out.Capabilities.Human.PublishVault = false
		out.Publish.VaultSaleMode = VaultSaleDisabled
	}
	if ov.MaxPerTxCapSats > 0 && (out.Spend.PerTxCapSats == 0 || ov.MaxPerTxCapSats < out.Spend.PerTxCapSats) {
		out.Spend.PerTxCapSats = ov.MaxPerTxCapSats
	}
	if len(ov.BlockedDomains) > 0 {
		out.Publish.BlockedDomains = cleanSortedStrings(append(append([]string(nil), out.Publish.BlockedDomains...), ov.BlockedDomains...))
	}
	return out
}

func cleanSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		c := strings.TrimSpace(s)
		low := strings.ToLower(c)
		if c == "" || seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, c)
	}
	slices.Sort(out)
	if len(out) == 0 {
		return nil
	}
	return out
}
