package sysutil

import (
	"strings"
	"unicode"
)

// SanitizeUntrustedText strips ASCII control characters, Unicode format/zero-width/bidi/tag
// characters (unicode.Cf — blocking invisible prompt-injection smuggling such as U+200B..U+200F,
// U+202A..U+202E, U+2066..U+2069, U+FEFF, and U+E0000..U+E007F), private-use and surrogate runes,
// normalizes whitespace to single ASCII spaces, and truncates cleanly by rune count.
func SanitizeUntrustedText(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	lastSpace := true
	runeCount := 0
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
				runeCount++
				if maxRunes > 0 && runeCount >= maxRunes {
					break
				}
			}
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) || r == unicode.ReplacementChar {
			continue
		}
		if maxRunes > 0 && runeCount >= maxRunes {
			break
		}
		b.WriteRune(r)
		lastSpace = false
		runeCount++
	}
	return strings.TrimSpace(b.String())
}

// FirstNonEmpty returns the first non-whitespace-empty string in vals, trimmed, or "".
func FirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// SlugifyHeading produces a deterministic URL-safe section anchor slug (`Pricing & Strategy` -> `pricing-strategy`).
// When maxLen > 0, the resulting slug is truncated to maxLen bytes with trailing '-' trimmed.
func SlugifyHeading(title string, maxLen int) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(title)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "section"
	}
	if maxLen > 0 && len(s) > maxLen {
		s = strings.Trim(s[:maxLen], "-")
	}
	return s
}

// DisciplineConfig stores deterministic zero-token workflow discipline rules
// (`requireVerify` on Stop, `tdd` on PreToolUse, and `freezePaths` edit-scope lock).
type DisciplineConfig struct {
	RequireVerify bool     `json:"requireVerify"`
	TDD           bool     `json:"tdd"`
	FreezePaths   []string `json:"freezePaths,omitempty"`
	UpdatedAt     int64    `json:"updatedAt,omitempty"`
}

// ExtractPatchTargetPaths extracts deduplicated target file paths from apply_patch or unified-diff text.
func ExtractPatchTargetPaths(patchText string) []string {
	var paths []string
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(strings.ReplaceAll(patchText, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(line)
		var candidate string
		for _, prefix := range []string{
			"*** Update File:",
			"*** Add File:",
			"*** Delete File:",
			"*** Move to:",
			"+++ b/",
			"+++ ",
		} {
			if after, ok := strings.CutPrefix(l, prefix); ok {
				candidate = strings.TrimSpace(after)
				break
			}
		}
		if candidate == "" || candidate == "/dev/null" {
			continue
		}
		if !seen[candidate] {
			seen[candidate] = true
			paths = append(paths, candidate)
		}
	}
	return paths
}
