package core

import "strings"

func cleanDoorToken(raw string) (string, bool) {
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "@"), "{{"), "}}"))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f || c == '\\' || c == ':' || c == '?' || c == '#' || c == '@' || c == '*' {
			return "", false
		}
	}
	return s, s != "" && s != "." && s != ".."
}

func normalizeDoorFolderSegment(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "." || s == ".." {
		return ""
	}
	var b strings.Builder
	lastSep := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
			lastSep = false
		case (c == '-' || c == '_' || c == '.') && b.Len() > 0 && !lastSep:
			b.WriteByte(c)
			lastSep = true
		default:
			return ""
		}
	}
	return strings.TrimRight(b.String(), "-_.")
}

// NormalizeDoorPath canonicalizes a Vault secret door identifier while preserving slash subpaths.
func NormalizeDoorPath(raw string) string {
	s, ok := cleanDoorToken(raw)
	if !ok {
		return ""
	}
	if !strings.Contains(s, "/") {
		return NormalizeDoorIdentifier(s)
	}
	s = strings.TrimPrefix(s, "/")
	if s == "" || strings.HasSuffix(s, "/") {
		return ""
	}
	parts := strings.Split(s, "/")
	segs := make([]string, 0, len(parts))
	for i := 0; i < len(parts)-1; i++ {
		seg := normalizeDoorFolderSegment(parts[i])
		if seg == "" {
			return ""
		}
		segs = append(segs, seg)
	}
	leaf := strings.TrimSpace(parts[len(parts)-1])
	if leaf == "" || leaf == "." || leaf == ".." {
		return ""
	}
	normLeaf := NormalizeDoorIdentifier(leaf)
	if normLeaf == "" {
		return ""
	}
	return strings.Join(append(segs, normLeaf), "/")
}

// NormalizeDoorFolderPrefix canonicalizes a slash-separated Vault folder prefix ("aws/prod/*" -> "aws/prod").
func NormalizeDoorFolderPrefix(raw string) string {
	s, ok := cleanDoorToken(strings.Trim(strings.TrimSuffix(strings.TrimSpace(raw), "/*"), "/"))
	if !ok {
		return ""
	}
	parts := strings.Split(s, "/")
	segs := make([]string, 0, len(parts))
	for _, p := range parts {
		seg := normalizeDoorFolderSegment(p)
		if seg == "" {
			return ""
		}
		segs = append(segs, seg)
	}
	return strings.Join(segs, "/")
}

// SplitVaultURIOrDoorPattern splits an optional `bsecret://<vault>/` URI prefix from a door path or subpath wildcard.
func SplitVaultURIOrDoorPattern(raw string) (vault, target string, isSubtree, isWildcardAll bool) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(s), "bsecret://") {
		vPart, pPart, hasSlash := strings.Cut(s[len("bsecret://"):], "/")
		vClean := normalizeDoorFolderSegment(vPart)
		switch {
		case hasSlash && vClean != "":
			vault, s = vClean, strings.TrimSpace(pPart)
		case !hasSlash:
			s = strings.TrimSpace(vPart)
		default:
			return "", "", false, false
		}
	}
	if s == "" || s == "*" || s == "/*" {
		return vault, "*", true, true
	}
	if strings.HasSuffix(s, "/*") || strings.HasSuffix(s, "/") {
		pref := NormalizeDoorFolderPrefix(s)
		return vault, pref, pref != "", false
	}
	return vault, NormalizeDoorPath(s), false, false
}

// HasDoorSubpathPrefix checks whether doorPath lies inside folder prefix on `/` segment boundaries.
func HasDoorSubpathPrefix(doorPath, prefix string) bool {
	dp, pf := strings.ToLower(NormalizeDoorPath(doorPath)), strings.ToLower(NormalizeDoorFolderPrefix(prefix))
	return dp != "" && pf != "" && (dp == pf || strings.HasPrefix(dp, pf+"/"))
}

// DoorSubpathDir returns the slash-separated folder prefix of a normalized door path.
func DoorSubpathDir(doorPath string) string {
	norm := NormalizeDoorPath(doorPath)
	if idx := strings.LastIndexByte(norm, '/'); idx > 0 {
		return norm[:idx]
	}
	return ""
}
