package sysutil

import (
	"path"
	"strings"
)

type gitIgnoreRule struct {
	negate      bool
	dirOnly     bool
	anchored    bool
	pattern     string
	patternSegs []string
}

// GitIgnoreMatcher evaluates .gitignore / .nektarignore patterns in pure Go (zero external deps).
type GitIgnoreMatcher struct {
	rules []gitIgnoreRule
}

// ParseGitIgnore compiles newline-separated or slice-supplied gitignore lines into a GitIgnoreMatcher.
func ParseGitIgnore(lines []string) *GitIgnoreMatcher {
	var rules []gitIgnoreRule
	for _, raw := range lines {
		ln := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		var r gitIgnoreRule
		if strings.HasPrefix(ln, "!") {
			r.negate = true
			ln = ln[1:]
		} else if strings.HasPrefix(ln, `\#`) || strings.HasPrefix(ln, `\!`) {
			ln = ln[1:]
		}
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if strings.HasSuffix(ln, "/") {
			r.dirOnly = true
			ln = strings.TrimRight(ln, "/")
		}
		if ln == "" {
			continue
		}
		if strings.HasPrefix(ln, "/") {
			r.anchored = true
			ln = strings.TrimLeft(ln, "/")
		} else if strings.Contains(ln, "/") {
			r.anchored = true
		}
		r.pattern = ln
		r.patternSegs = strings.Split(ln, "/")
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return nil
	}
	return &GitIgnoreMatcher{rules: rules}
}

// Match reports whether the relative path components in parts (slash-split) are ignored.
// Follows standard gitignore precedence where later matching rules (including `!` negations) win.
func (m *GitIgnoreMatcher) Match(parts []string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 || len(parts) == 0 {
		return false
	}
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && p != "." {
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return false
	}
	ignored := false
	for _, r := range m.rules {
		if r.matches(clean, isDir) {
			ignored = !r.negate
		}
	}
	return ignored
}

func (r gitIgnoreRule) matches(parts []string, isDir bool) bool {
	if r.dirOnly && !isDir {
		// A dirOnly rule like `build/` also ignores files inside `build/...`.
		if len(parts) <= 1 {
			return false
		}
		for i := 1; i < len(parts); i++ {
			if r.matchCore(parts[:i]) {
				return true
			}
		}
		return false
	}
	return r.matchCore(parts)
}

func (r gitIgnoreRule) matchCore(parts []string) bool {
	if !r.anchored && !strings.Contains(r.pattern, "**") {
		base := parts[len(parts)-1]
		ok, err := path.Match(r.pattern, base)
		return err == nil && ok
	}
	if !r.anchored && strings.Contains(r.pattern, "**") {
		if matchSegments(r.patternSegs, parts) {
			return true
		}
		for i := 1; i < len(parts); i++ {
			if matchSegments(r.patternSegs, parts[i:]) {
				return true
			}
		}
		return false
	}
	return matchSegments(r.patternSegs, parts)
}

func matchSegments(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		if matchSegments(pat[1:], segs) {
			return true
		}
		if len(segs) > 0 && matchSegments(pat, segs[1:]) {
			return true
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	ok, err := path.Match(pat[0], segs[0])
	if err != nil || !ok {
		return false
	}
	return matchSegments(pat[1:], segs[1:])
}
