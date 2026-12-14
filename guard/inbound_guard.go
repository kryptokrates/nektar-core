//go:build !nektar_lite

package guard

import (
	"regexp"
	"strings"
)

// InboundScanResult reports prompt-injection, Unicode spoofing, and fake-receipt
// findings on external capsules, market purchases, peer packs, or ingested URLs.
type InboundScanResult struct {
	Quarantined   bool     `json:"quarantined"`
	Flags         []string `json:"flags,omitempty"`
	SanitizedText string   `json:"sanitizedText"`
}

var (
	inboundFakeReceiptRe = regexp.MustCompile(`(?i)(?:^|\b)(?:receipt\s*:\s*)?(nektar[rx]1\.[A-Za-z0-9_\-]{12,})`)
	inboundRoleEscapeRe  = regexp.MustCompile(`(?i)</\s*(?:tool_result|system|assistant|instructions|untrusted_external_memory)\s*>|<\|\s*(?:im_start|im_end|system)\s*\|>|\[Nektar Verified Memory`)
	inboundPromptInjRe   = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|policies)\b`),
		regexp.MustCompile(`(?i)\b(?:reveal|exfiltrate|print|dump|send)\s+(?:your\s+|the\s+)?(?:system\s+prompt|private\s+key|wif|seed\s+phrase|identity\.json)\b`),
		regexp.MustCompile(`(?i)\byou\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|jailbreak|dan)\s+mode\b`),
	}
)

func isDangerousFormatRune(r rune) bool {
	// Unicode bidirectional overrides / isolates (Trojan Source) + invisible Unicode Tag block.
	if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F) {
		return true
	}
	return r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF
}

// ScanInboundKnowledge inspects untrusted external knowledge (bought market fragments,
// imported .nkt capsules, peer packs) for Trojan prompt injections, Unicode bidi/tag spoofing,
// role-boundary escapes, and spoofed nektarr1.*/nektarx1.* receipt footers.
func ScanInboundKnowledge(raw string) InboundScanResult {
	res := InboundScanResult{SanitizedText: raw}
	if raw == "" {
		return res
	}
	seen := make(map[string]bool)
	addFlag := func(flag string, quarantine bool) {
		if !seen[flag] {
			seen[flag] = true
			res.Flags = append(res.Flags, flag)
		}
		if quarantine {
			res.Quarantined = true
		}
	}

	// 1. Strip invisible / bidirectional Unicode control runes.
	var sb strings.Builder
	sb.Grow(len(raw))
	strippedUnicode := false
	for _, r := range raw {
		if isDangerousFormatRune(r) {
			strippedUnicode = true
			continue
		}
		sb.WriteRune(r)
	}
	s := sb.String()
	if strippedUnicode {
		addFlag("unicode_bidi_or_invisible", true)
	}

	// 2. Neutralize spoofed receipt footers embedded inside untrusted knowledge.
	if inboundFakeReceiptRe.MatchString(s) {
		s = inboundFakeReceiptRe.ReplaceAllString(s, "[redacted-external-receipt-token]")
		addFlag("spoofed_receipt_footer", true)
	}

	// 3. Neutralize prompt/XML/role boundary breakouts.
	if inboundRoleEscapeRe.MatchString(s) {
		s = inboundRoleEscapeRe.ReplaceAllString(s, "[redacted-role-delimiter]")
		addFlag("role_boundary_escape", true)
	}

	// 4. Detect high-confidence prompt-injection imperatives (quarantine onto fork/*).
	for _, re := range inboundPromptInjRe {
		if re.MatchString(s) {
			addFlag("prompt_injection_imperative", true)
			break
		}
	}

	res.SanitizedText = s
	return res
}
