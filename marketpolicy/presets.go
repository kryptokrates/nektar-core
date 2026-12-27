package marketpolicy

import (
	"strings"
	"time"
)

// Built-in 1-click Market Policy presets.
const (
	PresetGuardrail     = "guardrail"
	PresetOpenCreator   = "open_creator"
	PresetStrictBuyer   = "strict_buyer"
	PresetFreeZeroSpend = "free_zero_spend"
)

// PresetDescriptor summarizes a built-in preset for UI, CLI, and MCP discovery.
type PresetDescriptor struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// ListPresets returns the four built-in Market Policy presets in display order.
func ListPresets() []PresetDescriptor {
	return []PresetDescriptor{
		{
			ID:          PresetGuardrail,
			Label:       "Guardrail (Default)",
			Description: "Balanced daily safety: Public & E2E Context enabled for you, Vault locked, 1,000 sat/tx & 5,000 sat/day caps with 1-click escalation, quarantine adoption.",
		},
		{
			ID:          PresetOpenCreator,
			Label:       "Open Creator",
			Description: "Pre-fills 250 sat pricing, auto-includes Refines lineage, enables E2E Context & human-confirmed Vault [!LOCK] note sales, 2,500 sat/tx & 15,000 sat/day caps.",
		},
		{
			ID:          PresetStrictBuyer,
			Label:       "Strict Buyer",
			Description: "Hard allowlist on trusted Hubs & @nektar.run sellers (no off-allowlist spend), 500 sat/tx & 2,000 sat/day caps, strict signed-origin + fresh-UTXO checks.",
		},
		{
			ID:          PresetFreeZeroSpend,
			Label:       "Free / Zero-Spend",
			Description: "100% wallet-free: allows 0-sat public drops, free adoption, and discovery while hard-blocking every paid purchase, bounty spend, and private/Vault export.",
		},
	}
}

// NewPresetPolicy constructs a complete pre-populated MarketPolicy for presetID.
func NewPresetPolicy(presetID, network string) MarketPolicy {
	id := strings.ToLower(strings.TrimSpace(presetID))
	netName := strings.TrimSpace(network)
	if netName == "" {
		netName = "main"
	}
	defaultHubs := []string{"https://overlay.nektar.run", "https://overlay2.nektar.run"}
	if strings.EqualFold(netName, "testnet") || strings.EqualFold(netName, "test") {
		defaultHubs = []string{"https://testnet.nektar.run"}
	}

	pol := MarketPolicy{
		Schema:    SchemaVersion,
		Preset:    PresetGuardrail,
		Network:   netName,
		UpdatedAt: time.Now().Unix(),
		Capabilities: CapabilityMatrix{
			Human: ActorCapabilities{
				Discover:       true,
				PublishPublic:  true,
				PublishContext: true,
				PublishVault:   false,
				Retract:        true,
				BuyFree:        true,
				BuyPaid:        true,
				BountyPost:     true,
				BountyFulfill:  true,
				Reclaim:        true,
				PolicyAdmin:    true,
			},
			Agent: ActorCapabilities{
				Discover:       true,
				PublishPublic:  false,
				PublishContext: false,
				PublishVault:   false,
				Retract:        false,
				BuyFree:        true,
				BuyPaid:        true,
				BountyPost:     true,
				BountyFulfill:  true,
				Reclaim:        false,
				PolicyAdmin:    false,
			},
		},
		Publish: PublishRules{
			BlockUnverifiedAIDrafts:    true,
			ScanPublicTeaserForSecrets: true,
			VaultSaleMode:              VaultSaleDisabled,
			AutoIncludeRefinesLineage:  true,
			DefaultPriceSats:           0,
			DefaultTTLHours:            168,
			DefaultHubs:                defaultHubs,
			DefaultProductKind:         "memory_packet",
			DefaultEpochSpan:           5,
		},
		Spend: SpendRules{
			PerTxCapSats:           1000,
			PeriodCapSats:          5000,
			PeriodWindowSec:        86400,
			MaxFeeSats:             50,
			ZeroConfMaxSats:        10000,
			DestAllowlist:          defaultHubs,
			RateLimitPerMin:        12,
			CBBurstPerMin:          6,
			CBMaxNewCounterparties: 5,
			EscalateOverPerTx:      true,
			EscalateOffAllowlist:   true,
		},
		Incoming: IncomingTrustRules{
			RequireOriginSignature: true,
			RequireFreshUTXO:       true,
			DefaultAdoptMode:       AdoptModeQuarantineBySeller,
			NeverAutoCompileRules:  true,
		},
	}

	switch id {
	case PresetOpenCreator:
		pol.Preset = PresetOpenCreator
		pol.Capabilities.Human.PublishVault = true
		pol.Capabilities.Agent.PublishPublic = true
		pol.Publish.VaultSaleMode = VaultSaleLockedNotesOnly
		pol.Publish.DefaultPriceSats = 250
		pol.Spend.PerTxCapSats = 2500
		pol.Spend.PeriodCapSats = 15000
	case PresetStrictBuyer:
		pol.Preset = PresetStrictBuyer
		pol.Capabilities.Agent.BuyPaid = false
		pol.Capabilities.Agent.BountyPost = false
		pol.Spend.PerTxCapSats = 500
		pol.Spend.PeriodCapSats = 2000
		pol.Spend.EscalateOverPerTx = false
		pol.Spend.EscalateOffAllowlist = false
	case PresetFreeZeroSpend:
		pol.Preset = PresetFreeZeroSpend
		pol.Capabilities.Human.PublishContext = false
		pol.Capabilities.Human.PublishVault = false
		pol.Capabilities.Human.BuyPaid = false
		pol.Capabilities.Human.BountyPost = false
		pol.Capabilities.Agent.BuyPaid = false
		pol.Capabilities.Agent.BountyPost = false
		pol.Spend.PerTxCapSats = 0
		pol.Spend.PeriodCapSats = 0
		pol.Spend.EscalateOverPerTx = false
	}

	pol.Normalize()
	return pol
}
