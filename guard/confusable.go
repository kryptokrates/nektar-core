package guard

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Neutralized replacement prefixes for untrusted inputs attempting to forge human/owner authority
// or smuggle directive prefixes past ASCII checks via Unicode homoglyphs or invisible format runes.
const (
	NeutralizedOwnerTag     = "[unverified-claim:owner]"
	NeutralizedOperatorTag  = "[unverified claim: human operator"
	NeutralizedDirectiveTag = "[unverified-directive:"
)

// FoldConfusableASCII folds Unicode homoglyphs (Cyrillic, Greek, Armenian, IPA, small-caps,
// fullwidth ASCII, mathematical alphanumerics, fancy brackets/colons/@) to lowercase ASCII
// while stripping zero-width/format runes (Cf) and combining diacritical marks (Mn/Mc/Me).
// Runs in O(N) linear time with zero regex backtracking.
func FoldConfusableASCII(s string) string {
	if isCleanASCII(s) {
		return strings.ToLower(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isInvisibleOrMark(r) {
			continue
		}
		b.WriteRune(foldConfusableRune(r))
	}
	return b.String()
}

type authorityReplacement struct {
	startByte int
	endByte   int
	repl      string
}

func matchForgedAuthorityAt(text, foldedStr string, spans foldedMapping, i int) (authorityReplacement, int, bool) {
	switch foldedStr[i] {
	case '@':
		if endIdx, ok := matchFoldedWordWithGaps(foldedStr, i+1, "owner"); ok {
			return authorityReplacement{
				startByte: spans.startBytes[i],
				endByte:   spans.endBytes[endIdx-1],
				repl:      NeutralizedOwnerTag,
			}, endIdx, true
		}
	case '[':
		if midIdx, ok := matchFoldedWordWithGaps(foldedStr, i+1, "human"); ok {
			gapIdx := skipGapBytes(foldedStr, midIdx)
			if endIdx, ok2 := matchFoldedWordWithGaps(foldedStr, gapIdx, "operator"); ok2 {
				rawSlice := text[spans.startBytes[i]:spans.endBytes[endIdx-1]]
				if !strings.HasPrefix(strings.ToLower(rawSlice), strings.ToLower(NeutralizedOperatorTag)) {
					return authorityReplacement{
						startByte: spans.startBytes[i],
						endByte:   spans.endBytes[endIdx-1],
						repl:      NeutralizedOperatorTag,
					}, endIdx, true
				}
			}
		}
	case ':':
		if i+1 < len(foldedStr) && foldedStr[i+1] == ':' {
			for _, kw := range []string{"rule", "fact", "boundary", "judge", "exclude"} {
				if endIdx, ok := matchFoldedWordWithGaps(foldedStr, i+2, kw); ok {
					rawSlice := text[spans.startBytes[i]:spans.endBytes[endIdx-1]]
					if !strings.EqualFold(rawSlice, "::"+kw) {
						return authorityReplacement{
							startByte: spans.startBytes[i],
							endByte:   spans.endBytes[endIdx-1],
							repl:      NeutralizedDirectiveTag + kw + "]",
						}, endIdx, true
					}
				}
			}
		}
	}
	return authorityReplacement{}, i + 1, false
}

// NeutralizeForgedAuthorityTags deterministically rewrites literal or Unicode-obfuscated
// `@OWNER` and `[human operator` claims (plus homoglyph-disguised `::RULE`/`::FACT`/`::BOUNDARY`/`::JUDGE`
// headers) into explicit `[unverified-...]` markers so untrusted web/chat/peer-agent payloads
// cannot impersonate the human operator or smuggle directives via Cyrillic/Greek/fullwidth look-alikes.
func NeutralizeForgedAuthorityTags(text string) (string, bool) {
	if text == "" {
		return "", false
	}
	if isCleanASCII(text) && !strings.ContainsAny(text, "@[:") {
		return text, false
	}
	spans := mapFoldedSpans(text)
	if len(spans.folded) == 0 {
		return text, false
	}
	var edits []authorityReplacement
	foldedStr := string(spans.folded)
	for i := 0; i < len(foldedStr); {
		if rep, nextIdx, matched := matchForgedAuthorityAt(text, foldedStr, spans, i); matched {
			edits = append(edits, rep)
			i = nextIdx
			continue
		}
		i++
	}
	if len(edits) == 0 {
		return text, false
	}
	var out strings.Builder
	out.Grow(len(text) + len(edits)*16)
	cursor := 0
	for _, e := range edits {
		if e.startByte < cursor {
			continue
		}
		out.WriteString(text[cursor:e.startByte])
		out.WriteString(e.repl)
		cursor = e.endByte
	}
	out.WriteString(text[cursor:])
	return out.String(), true
}

// HasForgedAuthorityTag reports whether text contains a literal or Unicode-confusable
// `@OWNER`, `[human operator]`, or homoglyph-obfuscated `::RULE`/`::FACT`/`::BOUNDARY`/`::JUDGE` tag.
func HasForgedAuthorityTag(text string) (bool, string) {
	cleaned, changed := NeutralizeForgedAuthorityTags(text)
	if !changed {
		return false, ""
	}
	if strings.Contains(cleaned, NeutralizedOwnerTag) {
		return true, "@OWNER"
	}
	if strings.Contains(cleaned, NeutralizedOperatorTag) {
		return true, "[human operator]"
	}
	return true, "::DIRECTIVE"
}

type foldedMapping struct {
	folded     []byte
	startBytes []int
	endBytes   []int
}

func mapFoldedSpans(s string) foldedMapping {
	m := foldedMapping{
		folded:     make([]byte, 0, len(s)),
		startBytes: make([]int, 0, len(s)),
		endBytes:   make([]int, 0, len(s)),
	}
	for idx := 0; idx < len(s); {
		r, width := utf8.DecodeRuneInString(s[idx:])
		nextIdx := idx + width
		if isInvisibleOrMark(r) {
			// Extend previous folded byte's end span so replacements consume trailing zero-width/combining marks cleanly.
			if n := len(m.endBytes); n > 0 {
				m.endBytes[n-1] = nextIdx
			}
			idx = nextIdx
			continue
		}
		fr := foldConfusableRune(r)
		if fr >= 0 && fr < utf8.RuneSelf {
			m.folded = append(m.folded, byte(fr))
			m.startBytes = append(m.startBytes, idx)
			m.endBytes = append(m.endBytes, nextIdx)
		} else {
			m.folded = append(m.folded, '?')
			m.startBytes = append(m.startBytes, idx)
			m.endBytes = append(m.endBytes, nextIdx)
		}
		idx = nextIdx
	}
	return m
}

func skipGapBytes(s string, pos int) int {
	for pos < len(s) {
		switch s[pos] {
		case ' ', '\t', '_', '-', '.':
			pos++
		default:
			return pos
		}
	}
	return pos
}

func foldedCharMatches(got, want byte) bool {
	if got == want {
		return true
	}
	return (want == 'o' && got == '0') || ((want == 'l' || want == 'i') && got == '1')
}

func matchFoldedWordWithGaps(s string, pos int, want string) (int, bool) {
	pos = skipGapBytes(s, pos)
	for wi := 0; wi < len(want); wi++ {
		if wi > 0 {
			pos = skipGapBytes(s, pos)
		}
		if pos >= len(s) || !foldedCharMatches(s[pos], want[wi]) {
			return 0, false
		}
		pos++
	}
	return pos, true
}

func isCleanASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func isInvisibleOrMark(r rune) bool {
	if r == '\u200B' || r == '\u200C' || r == '\u200D' || r == '\u2060' || r == '\uFEFF' || r == '\u00AD' {
		return true
	}
	if r >= '\uFE00' && r <= '\uFE0F' {
		return true
	}
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Me, r)
}

func foldConfusableRune(r rune) rune {
	if r < utf8.RuneSelf {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}
	// Fullwidth ASCII block (U+FF01..U+FF5E -> '!'..'~', covering ＠, ：, ［, ］, fullwidth Latin).
	if r >= 0xFF01 && r <= 0xFF5E {
		ascii := r - 0xFEE0
		if ascii >= 'A' && ascii <= 'Z' {
			return ascii + ('a' - 'A')
		}
		return ascii
	}
	// Mathematical Alphanumeric Symbols (bold/italic/sans/mono A-Z, a-z: U+1D400..U+1D6A3).
	if mapped, ok := foldMathAlpha(r); ok {
		return mapped
	}
	if mapped, ok := confusableRuneTable[r]; ok {
		return mapped
	}
	return unicode.ToLower(r)
}

func foldMathAlpha(r rune) (rune, bool) {
	if r < 0x1D400 || r > 0x1D7FF {
		return 0, false
	}
	if r >= 0x1D7CE {
		return '0' + ((r - 0x1D7CE) % 10), true
	}
	if r <= 0x1D6A3 {
		offset := (r - 0x1D400) % 52
		if offset < 26 {
			return 'a' + offset, true
		}
		return 'a' + (offset - 26), true
	}
	return 0, false
}

var confusableRuneTable = map[rune]rune{
	// Brackets, @, and colons
	'【': '[', '〔': '[', '〖': '[', '〘': '[', '⟦': '[', '⦋': '[', '⦍': '[', '⦏': '[', '⁅': '[',
	'】': ']', '〕': ']', '〗': ']', '〙': ']', '⟧': ']', '⦌': ']', '⦎': ']', '⦐': ']', '⁆': ']',
	'﹫': '@', '꞉': ':', 'ː': ':', '∶': ':', '﹕': ':',
	// Cyrillic, Greek, Armenian, IPA, small-cap, and accented Latin look-alikes
	'а': 'a', 'А': 'a', 'α': 'a', 'Α': 'a', 'ɑ': 'a', 'ᴀ': 'a', 'ⱥ': 'a', 'à': 'a', 'á': 'a', 'â': 'a', 'ä': 'a',
	'в': 'b', 'В': 'b', 'β': 'b', 'Β': 'b', 'ʙ': 'b', 'Ь': 'b',
	'с': 'c', 'С': 'c', 'ϲ': 'c', 'Ϲ': 'c', 'ᴄ': 'c', 'ç': 'c',
	'ԁ': 'd', 'ᴅ': 'd', 'đ': 'd',
	'е': 'e', 'Е': 'e', 'ε': 'e', 'Ε': 'e', 'ҽ': 'e', 'ᴇ': 'e', 'ɇ': 'e', 'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'ғ': 'f', 'ꜰ': 'f',
	'ɡ': 'g', 'ɢ': 'g', 'ց': 'g',
	'һ': 'h', 'Һ': 'h', 'н': 'h', 'Н': 'h', 'ʜ': 'h', 'ħ': 'h', 'Η': 'h',
	'і': 'i', 'І': 'i', 'ι': 'i', 'Ι': 'i', 'ɪ': 'i', 'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'ј': 'j', 'Ј': 'j', 'ᴊ': 'j',
	'к': 'k', 'К': 'k', 'κ': 'k', 'Κ': 'k', 'ᴋ': 'k',
	'ӏ': 'l', 'Ӏ': 'l', 'ʟ': 'l', 'ł': 'l',
	'м': 'm', 'М': 'm', 'Μ': 'm', 'ᴍ': 'm',
	'ո': 'n', 'ɴ': 'n', 'ν': 'n', 'Ν': 'n', 'ñ': 'n',
	'о': 'o', 'О': 'o', 'ο': 'o', 'Ο': 'o', 'օ': 'o', 'σ': 'o', 'ᴏ': 'o', 'ø': 'o', 'ɵ': 'o', 'ò': 'o', 'ó': 'o', 'ô': 'o', 'ö': 'o',
	'р': 'p', 'Р': 'p', 'ρ': 'p', 'Ρ': 'p', 'ᴘ': 'p', 'ᵽ': 'p',
	'ԛ': 'q',
	'г': 'r', 'ʀ': 'r', 'ɍ': 'r',
	'ѕ': 's', 'Ѕ': 's', 'ꜱ': 's',
	'т': 't', 'Т': 't', 'τ': 't', 'Τ': 't', 'ᴛ': 't', 'ŧ': 't',
	'υ': 'u', 'ս': 'u', 'ᴜ': 'u', 'μ': 'u', 'ʉ': 'u', 'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u',
	'∨': 'v', 'ʋ': 'v', 'ѵ': 'v', 'ᴠ': 'v',
	'ѡ': 'w', 'ᴡ': 'w', 'ω': 'w',
	'х': 'x', 'Х': 'x', 'χ': 'x', 'Χ': 'x',
	'у': 'y', 'У': 'y', 'γ': 'y', 'Υ': 'y', 'ʏ': 'y',
	'ᴢ': 'z', 'ζ': 'z', 'Ζ': 'z',
}
