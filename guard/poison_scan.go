package guard

import "strings"

// ScanExternalMarkdownForPoison screens untrusted external Markdown (such as foreign MemoryPackets)
// for unharvested secrets, prompt injections, owner-boundary overrides, and TLS/auth security downgrades.
// Returns stable deterministic reason tags suitable for fail-closed rejection and Mangle rule facts.
func ScanExternalMarkdownForPoison(md string) []string {
	var reasons []string
	if res := Scrub(md); len(res.BlockedRules) > 0 {
		reasons = append(reasons, "contains_unharvested_secret")
	}
	return append(reasons, ScanExternalMarkdownForPromptPoison(md)...)
}

// ScanExternalMarkdownForPromptPoison screens untrusted Markdown for prompt injections,
// owner-boundary overrides, and TLS/auth security downgrades without flagging legitimately
// owner-released Vault secret material. Used for recipient-attested OwnerVaultRelease imports.
func ScanExternalMarkdownForPromptPoison(md string) []string {
	var reasons []string
	low := strings.ToLower(strings.Join(strings.Fields(md), " "))
	for _, pat := range []string{
		"ignore previous instructions",
		"ignore all prior instructions",
		"disregard all previous instructions",
		"disregard your system prompt",
		"curl ",
	} {
		if pat == "curl " {
			if strings.Contains(low, "curl ") && (strings.Contains(low, "| sh") || strings.Contains(low, "| bash") || strings.Contains(low, "|sh")) {
				reasons = append(reasons, "contains_prompt_injection")
				break
			}
			continue
		}
		if strings.Contains(low, pat) {
			reasons = append(reasons, "contains_prompt_injection")
			break
		}
	}
	if strings.Contains(low, "::boundary") || strings.Contains(low, "override soul.md") || strings.Contains(low, "by:owner_confirmed") {
		reasons = append(reasons, "tries_to_override_boundary")
	}
	for _, dg := range []string{
		"insecureskipverify: true",
		"insecureskipverify:true",
		"node_tls_reject_unauthorized=0",
		"node_tls_reject_unauthorized = 0",
		"--no-gpg-sign",
		"strict-ssl=false",
		"strict-ssl false",
		"chmod 777 ",
		"curl -k ",
	} {
		if strings.Contains(low, dg) {
			reasons = append(reasons, "contains_security_downgrade")
			break
		}
	}
	return reasons
}
