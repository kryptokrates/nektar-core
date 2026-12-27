package sysutil

import "bytes"

// StripJSONC converts JSON with Comments (JSONC — `//` line comments, `/* ... */` block comments,
// trailing commas before `}` or `]`, and optional UTF-8 BOM) into strict RFC 8259 JSON suitable for
// encoding/json.Unmarshal. String literals (e.g. "http://127.0.0.1:18420" or "aws/*") are preserved
// byte-for-byte, and newlines inside comments are kept so error line numbers remain accurate.
func StripJSONC(raw []byte) []byte {
	src := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if len(src) == 0 {
		return src
	}
	noComments := stripJSONCComments(src)
	return stripJSONCTrailingCommas(noComments)
}

func stepJSONCStringState(c byte, escaped bool) (stillInStr, nextEscaped bool) {
	switch {
	case escaped:
		return true, false
	case c == '\\':
		return true, true
	case c == '"':
		return false, false
	default:
		return true, false
	}
}

func skipJSONCComment(src []byte, i int, out []byte) ([]byte, int, bool) {
	n := len(src)
	if src[i] != '/' || i+1 >= n {
		return out, i, false
	}
	switch src[i+1] {
	case '/':
		i += 2
		for i < n && src[i] != '\n' {
			i++
		}
		if i < n && src[i] == '\n' {
			out = append(out, '\n')
		}
		return out, i, true
	case '*':
		i += 2
		for i < n {
			if src[i] == '\n' {
				out = append(out, '\n')
			}
			if src[i] == '*' && i+1 < n && src[i+1] == '/' {
				return out, i + 1, true
			}
			i++
		}
		return out, i, true
	default:
		return out, i, false
	}
}

func stripJSONCComments(src []byte) []byte {
	out := make([]byte, 0, len(src))
	inStr, escaped := false, false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			out = append(out, c)
			inStr, escaped = stepJSONCStringState(c, escaped)
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		if nextOut, nextIdx, skipped := skipJSONCComment(src, i, out); skipped {
			out = nextOut
			i = nextIdx
			continue
		}
		out = append(out, c)
	}
	return out
}

func isTrailingJSONCComma(src []byte, commaIdx int) bool {
	for j := commaIdx + 1; j < len(src); j++ {
		switch src[j] {
		case ' ', '\t', '\r', '\n':
			continue
		case '}', ']':
			return true
		default:
			return false
		}
	}
	return false
}

func stripJSONCTrailingCommas(src []byte) []byte {
	out := make([]byte, 0, len(src))
	inStr, escaped := false, false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			out = append(out, c)
			inStr, escaped = stepJSONCStringState(c, escaped)
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		if c == ',' && isTrailingJSONCComma(src, i) {
			continue
		}
		out = append(out, c)
	}
	return out
}
