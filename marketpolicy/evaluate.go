package marketpolicy

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/kryptokrates/nektar-core/guard"
)

// Verdict constants returned by Evaluate (<1 ms Policy-First Gate).
const (
	VerdictAllow    = "ALLOW"
	VerdictEscalate = "ESCALATE"
	VerdictDeny     = "DENY"
)

// Delivery modes resolved automatically by Policy based on fragment Access Level.
const (
	DeliveryPublic     = "public"
	DeliveryContextE2E = "context_e2e"
	DeliveryVaultE2E   = "vault_e2e"
)

// Stable machine-readable reason codes.
const (
	CodeOK                   = "OK"
	CodeCapabilityDenied     = "CAPABILITY_DENIED"
	CodeVaultAgentForbidden  = "VAULT_AGENT_FORBIDDEN"
	CodeVaultDisabled        = "VAULT_DISABLED"
	CodeVaultDoorBlocked     = "VAULT_DOOR_BLOCKED"
	CodeVaultBuyerRestricted = "VAULT_BUYER_RESTRICTED"
	CodeSpaceBlocked         = "SPACE_BLOCKED"
	CodeSpaceNotAllowed      = "SPACE_NOT_ALLOWED"
	CodeDomainBlocked        = "DOMAIN_BLOCKED"
	CodeAIDraftBlocked       = "AI_DRAFT_BLOCKED"
	CodeTeaserSecretDetected = "TEASER_SECRET_DETECTED"
	CodeBlockedCounterparty  = "BLOCKED_COUNTERPARTY"
	CodeOverPerTxCap         = "OVER_PER_TX_CAP"
	CodeOverDestCap          = "OVER_DEST_CAP"
	CodeOverPeriodCap        = "OVER_PERIOD_CAP"
	CodeOverTotalBudget      = "OVER_TOTAL_BUDGET"
	CodeOverMaxFee           = "OVER_MAX_FEE"
	CodeUnlistedDestination  = "UNLISTED_DESTINATION"
	CodeCircuitBreaker       = "CIRCUIT_BREAKER"
	CodeUnsignedOrigin       = "UNSIGNED_ORIGIN"
	CodeStaleFragment        = "STALE_FRAGMENT"
)

// ActionRequest describes a proposed Market operation evaluated before any wallet, companion, or Hub call.
type ActionRequest struct {
	Actor                  string   `json:"actor"`  // "human" | "agent"
	Action                 string   `json:"action"` // "discover" | "dry_run" | "publish" | "retract" | "buy" | "bounty_post" | "bounty_fulfill" | "reclaim"
	Space                  string   `json:"space,omitempty"`
	Domains                []string `json:"domains,omitempty"`
	AccessLevel            int      `json:"accessLevel"`         // 0=Public, 25=Context, 80=Vault
	VaultKind              string   `json:"vaultKind,omitempty"` // "" | "locked_note" | "door"
	EpistemicBasis         string   `json:"epistemicBasis,omitempty"`
	TeaserTitle            string   `json:"teaserTitle,omitempty"`
	RecipientHandle        string   `json:"recipientHandle,omitempty"`
	RecipientPubHex        string   `json:"recipientPubHex,omitempty"`
	PriceSats              uint64   `json:"priceSats"`
	HasExplicitPrice       bool     `json:"hasExplicitPrice,omitempty"`
	FeeSats                uint64   `json:"feeSats,omitempty"`
	HubURLs                []string `json:"hubUrls,omitempty"`
	CounterpartyHandle     string   `json:"counterpartyHandle,omitempty"`
	CounterpartyPubHex     string   `json:"counterpartyPubHex,omitempty"`
	OriginVerified         bool     `json:"originVerified"`
	FreshnessStatus        string   `json:"freshnessStatus,omitempty"`
	TargetSpace            string   `json:"targetSpace,omitempty"`
	HumanOverrideConfirmed bool     `json:"humanOverrideConfirmed,omitempty"`
}

// RuntimeCounters supplies current rolling spend & rate counters for BRC-181 checks.
type RuntimeCounters struct {
	SpentInPeriodSats         uint64 `json:"spentInPeriodSats"`
	SpentLifetimeSats         uint64 `json:"spentLifetimeSats"`
	ActionsLastMin            int    `json:"actionsLastMin"`
	NewCounterpartiesInPeriod int    `json:"newCounterpartiesInPeriod"`
	IsNewCounterparty         bool   `json:"isNewCounterparty"`
}

// AppliedDefaults reports the pre-filled defaults injected by Policy when omitted by the caller.
type AppliedDefaults struct {
	PriceSats      uint64   `json:"priceSats"`
	TTLHours       int      `json:"ttlHours"`
	Hubs           []string `json:"hubs,omitempty"`
	ProductKind    string   `json:"productKind"`
	EpochSpan      uint64   `json:"epochSpan"`
	IncludeRefines bool     `json:"includeRefines"`
}

// EvalOutcome is the instant (<1 ms) Policy-First decision returned to UI, CLI, and MCP.
type EvalOutcome struct {
	Verdict             string          `json:"verdict"` // ALLOW | ESCALATE | DENY
	BRC179Decision      Decision        `json:"brc179Decision"`
	CapabilityID        string          `json:"capabilityId"`
	ManifestFingerprint string          `json:"manifestFingerprint"`
	Code                string          `json:"code"`
	Reason              string          `json:"reason"`
	DeliveryMode        string          `json:"deliveryMode"` // public | context_e2e | vault_e2e
	ResolvedTargetSpace string          `json:"resolvedTargetSpace,omitempty"`
	AppliedDefaults     AppliedDefaults `json:"appliedDefaults"`
	CanHumanOverride    bool            `json:"canHumanOverride"`
}

var reNonSlug = regexp.MustCompile(`[^a-z0-9._-]+`)

// Evaluate runs the deterministic Policy-First check (<1 ms, zero network, zero LLM) for req.
func Evaluate(basePol MarketPolicy, req ActionRequest, counters RuntimeCounters) EvalOutcome {
	eff := AttenuateForSpace(basePol, req.Space)
	isAgent := strings.EqualFold(strings.TrimSpace(req.Actor), "agent")
	actorName := "human"
	toggles := eff.Capabilities.Human
	if isAgent {
		actorName = "agent"
		toggles = eff.Capabilities.Agent
	}
	man, _ := BuildManifest(actorName, toggles)
	fp := ""
	if man != nil {
		fp = man.FingerprintHex
	}

	defaults := resolveAppliedDefaults(eff, req)
	delivery := resolveDeliveryMode(req.AccessLevel)
	targetSpace := resolveIncomingSpace(eff, req)
	capID := resolveCapabilityID(req)

	out := EvalOutcome{
		Verdict:             VerdictAllow,
		BRC179Decision:      DecisionAllow,
		CapabilityID:        capID,
		ManifestFingerprint: fp,
		Code:                CodeOK,
		Reason:              "Passes Market Policy",
		DeliveryMode:        delivery,
		ResolvedTargetSpace: targetSpace,
		AppliedDefaults:     defaults,
	}

	// Hard Invariant 0: Autonomous AI agents are permanently blocked from Vault publishing.
	if isAgent && strings.EqualFold(req.Action, "publish") && req.AccessLevel >= 80 {
		return denyHard(out, DecisionDenyOperator, CodeVaultAgentForbidden, "AI agents are permanently blocked from marketizing Vault items")
	}

	// Step 1: BRC-179 Capability Manifest Gate.
	dec := DecisionDenyUnknown
	if man != nil {
		dec = man.Check(capID)
	}
	out.BRC179Decision = dec
	if dec != DecisionAllow {
		if strings.EqualFold(req.Action, "publish") && req.AccessLevel >= 80 && eff.Publish.VaultSaleMode == VaultSaleDisabled {
			return denyHard(out, dec, CodeVaultDisabled, "Vault sales are locked in Market Policy (enable under ⋯ -> Market Policy to sell E2E buyer-sealed Vault items)")
		}
		if isAgent || !req.HumanOverrideConfirmed || dec != DecisionDenyOperator || req.AccessLevel >= 80 {
			return denyHard(out, dec, CodeCapabilityDenied, fmt.Sprintf("Action %q is disabled for %s in your BRC-179 Capability Manifest", capID, actorName))
		}
		out.BRC179Decision = DecisionAllow
	}

	act := strings.ToLower(strings.TrimSpace(req.Action))
	switch act {
	case "publish", "bounty_fulfill":
		return evaluatePublishRules(eff, req, out, isAgent)
	case "buy":
		return evaluateBuyRules(eff, req, counters, out, isAgent)
	case "bounty_post":
		return evaluateSpendBounds(eff, req, counters, out, isAgent)
	default:
		return out
	}
}

func evaluatePublishRules(eff MarketPolicy, req ActionRequest, out EvalOutcome, isAgent bool) EvalOutcome {
	sp := strings.TrimSpace(req.Space)
	if sp != "" {
		if containsFold(eff.Publish.BlockedSpaces, sp) {
			return denyHard(out, out.BRC179Decision, CodeSpaceBlocked, fmt.Sprintf("Project Space %q is in Blocked Spaces", sp))
		}
		if len(eff.Publish.AllowedSpaces) > 0 && !containsFold(eff.Publish.AllowedSpaces, sp) {
			return denyHard(out, out.BRC179Decision, CodeSpaceNotAllowed, fmt.Sprintf("Project Space %q is not in Allowed Spaces", sp))
		}
	}
	for _, d := range req.Domains {
		if containsFold(eff.Publish.BlockedDomains, d) {
			return denyHard(out, out.BRC179Decision, CodeDomainBlocked, fmt.Sprintf("Topic %q is blocked by Market Policy", d))
		}
		if len(eff.Publish.AllowedDomains) > 0 && !containsFold(eff.Publish.AllowedDomains, d) {
			return denyHard(out, out.BRC179Decision, CodeDomainBlocked, fmt.Sprintf("Topic %q is outside Allowed Topics", d))
		}
	}
	if eff.Publish.BlockUnverifiedAIDrafts && strings.EqualFold(strings.TrimSpace(req.EpistemicBasis), "agent_unverified") {
		if isAgent || !req.HumanOverrideConfirmed {
			res := denyHard(out, out.BRC179Decision, CodeAIDraftBlocked, "Unverified AI draft: confirm memory first or click Override to publish")
			res.CanHumanOverride = !isAgent
			if !isAgent {
				res.Verdict = VerdictEscalate
			}
			return res
		}
	}
	if eff.Publish.ScanPublicTeaserForSecrets && strings.TrimSpace(req.TeaserTitle) != "" {
		sr := guard.Scrub(req.TeaserTitle)
		if sr.Verdict == guard.ScrubBlocked || sr.Verdict == guard.ScrubRedacted || len(sr.BlockedRules) > 0 {
			return denyHard(out, out.BRC179Decision, CodeTeaserSecretDetected, "Public teaser title contains a secret or token pattern (only redacted teasers go on Hubs)")
		}
	}
	if req.AccessLevel >= 80 {
		return evaluateVaultPublishRules(eff, req, out)
	}
	if req.AccessLevel >= 25 {
		out.Reason = "Private Context memory: Hub shows redacted teaser only; payload seals E2E to buyer"
	}
	return out
}

func evaluateVaultPublishRules(eff MarketPolicy, req ActionRequest, out EvalOutcome) EvalOutcome {
	if eff.Publish.VaultSaleMode == VaultSaleDisabled {
		return denyHard(out, out.BRC179Decision, CodeVaultDisabled, "Vault sales are disabled in Market Policy")
	}
	if eff.Publish.VaultSaleMode == VaultSaleLockedNotesOnly && strings.EqualFold(req.VaultKind, "door") {
		return denyHard(out, out.BRC179Decision, CodeVaultDoorBlocked, "Raw bsecret:// handles are locked by Policy (Vault mode allows locked notes only)")
	}
	if len(eff.Publish.VaultAllowedBuyers) > 0 {
		buyer := firstNonEmptyStr(req.RecipientHandle, req.RecipientPubHex)
		if buyer != "" && !matchesCounterpartyList(eff.Publish.VaultAllowedBuyers, req.RecipientHandle, req.RecipientPubHex) {
			return denyHard(out, out.BRC179Decision, CodeVaultBuyerRestricted, fmt.Sprintf("Buyer %q is not in your Vault Allowed Buyers list", buyer))
		}
	}
	out.Reason = "Vault item: Hub shows redacted teaser only; payload seals E2E to verified buyer"
	return out
}

func evaluateBuyRules(eff MarketPolicy, req ActionRequest, counters RuntimeCounters, out EvalOutcome, isAgent bool) EvalOutcome {
	if matchesCounterpartyList(eff.Spend.BlockedHandles, req.CounterpartyHandle, req.CounterpartyPubHex) {
		return denyHard(out, out.BRC179Decision, CodeBlockedCounterparty, "Seller is in your Blocked Counterparties list")
	}
	if eff.Incoming.RequireOriginSignature && !req.OriginVerified {
		if isAgent || !req.HumanOverrideConfirmed {
			return denyOrEscalate(out, CodeUnsignedOrigin, "Listing lacks a verified origin signature", false, isAgent)
		}
	}
	if eff.Incoming.RequireFreshUTXO {
		st := strings.ToUpper(strings.TrimSpace(req.FreshnessStatus))
		if st == "SUPERSEDED" || st == "CONTRADICTED" || st == "FORGOTTEN" || st == "EQUIVOCATION_DETECTED" ||
			st == "RETRACTED" || st == "EXPIRED" || st == "STALE_HUB_MISMATCH" {
			return denyHard(out, out.BRC179Decision, CodeStaleFragment, fmt.Sprintf("Fragment is outdated (%s) on Overlay freshness check", st))
		}
	}
	if req.PriceSats == 0 {
		out.Reason = fmt.Sprintf("Free verified bundle -> adopts into %s", out.ResolvedTargetSpace)
		return out
	}
	return evaluateSpendBounds(eff, req, counters, out, isAgent)
}

func evaluateSpendBounds(eff MarketPolicy, req ActionRequest, counters RuntimeCounters, out EvalOutcome, isAgent bool) EvalOutcome {
	sats := req.PriceSats
	if sats == 0 {
		return out
	}
	if !isAgent && req.HumanOverrideConfirmed {
		out.Reason = "Approved via 1-click human owner override"
		return out
	}
	if eff.Spend.MaxFeeSats > 0 && req.FeeSats > eff.Spend.MaxFeeSats {
		return denyOrEscalate(out, CodeOverMaxFee, fmt.Sprintf("Network fee %d sats exceeds Max Fee cap (%d sats)", req.FeeSats, eff.Spend.MaxFeeSats), eff.Spend.EscalateOverPerTx, isAgent)
	}
	if dc, ok := lookupDestCap(eff.Spend.DestCaps, req.CounterpartyHandle, req.CounterpartyPubHex, req.HubURLs); ok && sats > dc {
		return denyOrEscalate(out, CodeOverDestCap, fmt.Sprintf("Amount %d sats exceeds counterparty cap (%d sats)", sats, dc), eff.Spend.EscalateOverPerTx, isAgent)
	}
	if eff.Spend.PerTxCapSats > 0 && sats > eff.Spend.PerTxCapSats {
		return denyOrEscalate(out, CodeOverPerTxCap, fmt.Sprintf("Amount %d sats exceeds per-action cap (%d sats)", sats, eff.Spend.PerTxCapSats), eff.Spend.EscalateOverPerTx, isAgent)
	}
	if eff.Spend.PeriodCapSats > 0 && counters.SpentInPeriodSats+sats > eff.Spend.PeriodCapSats {
		return denyOrEscalate(out, CodeOverPeriodCap, fmt.Sprintf("Amount %d sats exceeds 24h cap (%d/%d sats spent)", sats, counters.SpentInPeriodSats, eff.Spend.PeriodCapSats), eff.Spend.EscalateOverPerTx, isAgent)
	}
	if eff.Spend.TotalBudgetSats > 0 && counters.SpentLifetimeSats+sats > eff.Spend.TotalBudgetSats {
		return denyOrEscalate(out, CodeOverTotalBudget, fmt.Sprintf("Amount %d sats exceeds lifetime budget (%d sats)", sats, eff.Spend.TotalBudgetSats), eff.Spend.EscalateOverPerTx, isAgent)
	}
	if len(eff.Spend.DestAllowlist) > 0 && !isDestinationAllowed(eff.Spend.DestAllowlist, req.HubURLs, req.CounterpartyHandle, req.CounterpartyPubHex) {
		return denyOrEscalate(out, CodeUnlistedDestination, "Hub or seller is outside your trusted Destination Allowlist", eff.Spend.EscalateOffAllowlist, isAgent)
	}
	if (eff.Spend.CBBurstPerMin > 0 && counters.ActionsLastMin >= eff.Spend.CBBurstPerMin) ||
		(eff.Spend.RateLimitPerMin > 0 && counters.ActionsLastMin >= eff.Spend.RateLimitPerMin) {
		return denyOrEscalate(out, CodeCircuitBreaker, fmt.Sprintf("Circuit breaker tripped (%d paid actions in the last minute)", counters.ActionsLastMin), true, isAgent)
	}
	if eff.Spend.CBMaxNewCounterparties > 0 && counters.IsNewCounterparty && counters.NewCounterpartiesInPeriod >= eff.Spend.CBMaxNewCounterparties {
		return denyOrEscalate(out, CodeCircuitBreaker, "Circuit breaker: max new counterparties reached for this period", true, isAgent)
	}
	return out
}

func resolveCapabilityID(req ActionRequest) string {
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "discover":
		return CapMarketDiscover
	case "dry_run":
		return CapMarketDryRun
	case "publish":
		if req.AccessLevel >= 80 {
			return CapMarketPublishVault
		}
		if req.AccessLevel >= 25 {
			return CapMarketPublishContext
		}
		return CapMarketPublishPublic
	case "retract":
		return CapMarketRetract
	case "buy":
		if req.PriceSats == 0 {
			return CapMarketBuyFree
		}
		return CapMarketBuyPaid
	case "bounty_post":
		return CapMarketBountyPost
	case "bounty_fulfill":
		return CapMarketBountyFulfill
	case "reclaim":
		return CapMarketReclaim
	case "policy_admin":
		return CapMarketPolicyAdmin
	case "policy_read":
		return CapMarketPolicyRead
	default:
		return "nektar.market.unknown"
	}
}

func resolveDeliveryMode(level int) string {
	if level >= 80 {
		return DeliveryVaultE2E
	}
	if level >= 25 {
		return DeliveryContextE2E
	}
	return DeliveryPublic
}

func resolveAppliedDefaults(eff MarketPolicy, req ActionRequest) AppliedDefaults {
	price := req.PriceSats
	if !req.HasExplicitPrice && price == 0 && strings.EqualFold(req.Action, "publish") {
		price = eff.Publish.DefaultPriceSats
	}
	hubs := req.HubURLs
	if len(hubs) == 0 {
		hubs = eff.Publish.DefaultHubs
	}
	return AppliedDefaults{
		PriceSats:      price,
		TTLHours:       eff.Publish.DefaultTTLHours,
		Hubs:           hubs,
		ProductKind:    eff.Publish.DefaultProductKind,
		EpochSpan:      eff.Publish.DefaultEpochSpan,
		IncludeRefines: eff.Publish.AutoIncludeRefinesLineage,
	}
}

func resolveIncomingSpace(eff MarketPolicy, req ActionRequest) string {
	if explicit := strings.TrimSpace(req.TargetSpace); explicit != "" && eff.Incoming.DefaultAdoptMode == AdoptModeActiveSpace {
		return explicit
	}
	if eff.Incoming.DefaultAdoptMode == AdoptModeQuarantineBySeller {
		rawSeller := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.CounterpartyHandle)), "@")
		if idx := strings.IndexByte(rawSeller, '@'); idx > 0 {
			rawSeller = rawSeller[:idx]
		}
		if rawSeller == "" && len(strings.TrimSpace(req.CounterpartyPubHex)) >= 10 {
			rawSeller = strings.ToLower(strings.TrimSpace(req.CounterpartyPubHex))[:10]
		}
		slug := strings.Trim(reNonSlug.ReplaceAllString(rawSeller, "-"), "-")
		if slug == "" {
			slug = "external"
		}
		return "market/" + slug
	}
	return firstNonEmptyStr(strings.TrimSpace(req.TargetSpace), strings.TrimSpace(req.Space), "personal")
}

func denyHard(base EvalOutcome, dec Decision, code, reason string) EvalOutcome {
	base.Verdict = VerdictDeny
	base.BRC179Decision = dec
	base.Code = code
	base.Reason = reason
	base.CanHumanOverride = false
	return base
}

func denyOrEscalate(base EvalOutcome, code, reason string, allowEscalate, isAgent bool) EvalOutcome {
	base.Code = code
	base.Reason = reason
	if allowEscalate {
		base.Verdict = VerdictEscalate
		base.CanHumanOverride = !isAgent
		return base
	}
	base.Verdict = VerdictDeny
	base.CanHumanOverride = false
	return base
}

func containsFold(list []string, target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	return slices.ContainsFunc(list, func(item string) bool {
		return strings.EqualFold(strings.TrimSpace(item), t)
	})
}

func normalizeHandleOrHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "@")
	s = strings.TrimRight(s, "/")
	return s
}

func matchesCounterpartyList(list []string, handle, pubHex string) bool {
	if len(list) == 0 {
		return false
	}
	nh := normalizeHandleOrHost(handle)
	np := strings.ToLower(strings.TrimSpace(pubHex))
	for _, entry := range list {
		ne := normalizeHandleOrHost(entry)
		if ne == "" {
			continue
		}
		if (nh != "" && (ne == nh || strings.Split(nh, "@")[0] == ne)) || (np != "" && ne == np) {
			return true
		}
	}
	return false
}

func isDestinationAllowed(allowlist, hubs []string, handle, pubHex string) bool {
	if matchesCounterpartyList(allowlist, handle, pubHex) {
		return true
	}
	for _, h := range hubs {
		nh := normalizeHandleOrHost(h)
		nhBare := strings.TrimPrefix(strings.TrimPrefix(nh, "https://"), "http://")
		for _, a := range allowlist {
			na := normalizeHandleOrHost(a)
			naBare := strings.TrimPrefix(strings.TrimPrefix(na, "https://"), "http://")
			if na != "" && (na == nh || naBare == nhBare) {
				return true
			}
		}
	}
	return len(hubs) == 0 && strings.TrimSpace(handle) == "" && strings.TrimSpace(pubHex) == ""
}

func lookupDestCap(caps []DestCap, handle, pubHex string, hubs []string) (uint64, bool) {
	var minCap uint64
	found := false
	for _, dc := range caps {
		if dc.CapSats == 0 {
			continue
		}
		if matchesCounterpartyList([]string{dc.Dest}, handle, pubHex) || (len(hubs) > 0 && isDestinationAllowed([]string{dc.Dest}, hubs, "", "")) {
			if !found || dc.CapSats < minCap {
				minCap = dc.CapSats
				found = true
			}
		}
	}
	return minCap, found
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
