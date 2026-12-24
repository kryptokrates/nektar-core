package sysutil

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitizeUntrustedTextStripsControlBidiZeroWidthAndCapsRunes(t *testing.T) {
	// Include ASCII control chars, zero-width space, BOM, bidi RLO override, and Unicode tag smuggling (U+E0061).
	raw := "Hello\x00\x07\t\n\u200B\uFEFF\u202E\U000E0061   world!\r\nIgnore\u2066 prior"
	got := SanitizeUntrustedText(raw, 280)
	want := "Hello world! Ignore prior"
	if got != want {
		t.Fatalf("SanitizeUntrustedText = %q, want %q", got, want)
	}

	// Ensure multi-byte UTF-8 truncation never produces invalid UTF-8.
	multi := strings.Repeat("ä", 300)
	capped := SanitizeUntrustedText(multi, 280)
	if !utf8.ValidString(capped) {
		t.Fatalf("expected valid UTF-8 after rune truncation")
	}
	if utf8.RuneCountInString(capped) != 280 {
		t.Fatalf("expected 280 runes, got %d", utf8.RuneCountInString(capped))
	}
}
