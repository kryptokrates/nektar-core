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
