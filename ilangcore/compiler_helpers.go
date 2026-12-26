package ilangcore

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

func compileVerbChainLine(lineNum int, trimmed string, opts CompileOptions, unit *CompiledUnit) error {
	m := reChainStep.FindStringSubmatch(trimmed)
	if m == nil {
		return nil
	}
	rawVerb := m[1]
	rawTarget := strings.TrimSpace(m[2])
	rawMods := strings.TrimSpace(m[3])
	outcome := strings.ToUpper(strings.TrimSpace(m[4]))

	canonVerb, ok := ResolveGovernanceVerb(rawVerb)
	if !ok {
		return fmt.Errorf("ilangcore: line %d: unknown verb %q in chain %s", lineNum, rawVerb, trimmed)
	}
	switch outcome {
	case "ALLOW", "PERMIT", "DENY", "FORBID", "STOP":
	default:
		return nil
	}

	unit.BlockCount++
	mods, negFlags := parseChainModifiers(rawMods)

	if outcome == "DENY" || outcome == "FORBID" || outcome == "STOP" {
		kv := map[string]string{"verb": canonVerb}
		if v, exists := mods["target_contains"]; exists {
			kv["target_contains"] = v
		} else if v, exists := mods["match"]; exists {
			kv["target_contains"] = v
		} else if v, exists := mods["mch"]; exists {
			kv["target_contains"] = v
		} else if v, exists := mods["target_prefix"]; exists {
			kv["target_prefix"] = v
		} else if v, exists := mods["path"]; exists {
			kv["target_contains"] = v
		} else if rawTarget != "" && !strings.HasPrefix(rawTarget, "@") && rawTarget != "*" {
			kv["target"] = rawTarget
		}
		if jur, exists := mods["jurisdiction"]; exists {
			kv["jurisdiction"] = jur
		}
		dummy := &core.CanonicalProvenanceBlock{Kind: "BOUNDARY", Raw: trimmed}
		return compileBoundaryBlock(lineNum, dummy, kv, opts, unit)
	}

	if canonVerb == "PAY" {
		cur := strings.ToLower(strings.TrimSpace(firstNonEmpty(mods["currency"], mods["cur"], "sats")))
		var premises []string
		head := fmt.Sprintf("can_spend(Actor, %s, Amt)", strconv.Quote(cur))
		if _, hasSats := mods["max_sats"]; hasSats || cur == "sats" {
			if dest := cleanTargetLiteral(rawTarget); dest != "" {
				head = fmt.Sprintf("can_spend_sats(Actor, %s, Amt)", strconv.Quote(dest))
				premises = append(premises, fmt.Sprintf("spend_request(Actor, %s, Amt)", strconv.Quote(dest)))
			} else {
				head = "can_spend_sats(Actor, Dest, Amt)"
				premises = append(premises, "spend_request(Actor, Dest, Amt)")
			}
		} else {
			premises = append(premises, fmt.Sprintf("request_spend(Actor, %s, Amt)", strconv.Quote(cur)))
		}
		if role := strings.TrimSpace(mods["role"]); role != "" {
			premises = append(premises, fmt.Sprintf("entity_role(Actor, %s)", strconv.Quote(role)))
		}
		if maxStr := strings.TrimSpace(firstNonEmpty(mods["max_sats"], mods["max"], mods["lim"])); maxStr != "" {
			maxVal, err := strconv.ParseInt(maxStr, 10, 64)
			if err != nil {
				return fmt.Errorf("ilangcore: line %d: invalid integer max=%q in [PAY:...] chain", lineNum, maxStr)
			}
			premises = append(premises, fmt.Sprintf(":le(Amt, %d)", maxVal))
		}
		for _, nf := range negFlags {
			ident := sanitizeMangleIdent(nf, "")
			if !reStrictPredIdent.MatchString(ident) {
				return fmt.Errorf("ilangcore: line %d: invalid negated predicate %q in chain", lineNum, nf)
			}
			premises = append(premises, fmt.Sprintf("!%s(Actor)", ident))
		}
		if len(negFlags) == 0 {
			premises = append(premises, "!revoked(Actor)")
		}
		unit.LawBookRulesTier = append(unit.LawBookRulesTier, fmt.Sprintf("%s :- %s.", head, strings.Join(premises, ", ")))
		return nil
	}

	premises := []string{fmt.Sprintf("verb_request(Actor, %s, Target)", strconv.Quote(canonVerb))}
	if role := strings.TrimSpace(mods["role"]); role != "" {
		premises = append(premises, fmt.Sprintf("entity_role(Actor, %s)", strconv.Quote(role)))
	}
	if pat := strings.TrimSpace(firstNonEmpty(mods["target_contains"], mods["match"], mods["mch"])); pat != "" {
		premises = append(premises, fmt.Sprintf(":string:contains(Target, %s)", strconv.Quote(pat)))
	} else if pref := strings.TrimSpace(firstNonEmpty(mods["target_prefix"], mods["path"])); pref != "" {
		premises = append(premises, fmt.Sprintf(":string:starts_with(Target, %s)", strconv.Quote(pref)))
	} else if lit := cleanTargetLiteral(rawTarget); lit != "" {
		premises = append(premises, fmt.Sprintf("Target = %s", strconv.Quote(lit)))
	}
	for _, nf := range negFlags {
		ident := sanitizeMangleIdent(nf, "")
		if !reStrictPredIdent.MatchString(ident) {
			return fmt.Errorf("ilangcore: line %d: invalid negated predicate %q in chain", lineNum, nf)
		}
		premises = append(premises, fmt.Sprintf("!%s(Actor)", ident))
	}
	premises = append(premises, fmt.Sprintf("!forbid_verb(Actor, %s, Target)", strconv.Quote(canonVerb)))
	unit.LawBookRulesTier = append(unit.LawBookRulesTier,
		fmt.Sprintf("allow_verb(Actor, %s, Target) :- %s.", strconv.Quote(canonVerb), strings.Join(premises, ", ")))

	if opts.EmitLegacyToolAliases {
		if legacyTC := VerbToLegacyGateToolClass(canonVerb); legacyTC != "" {
			tPrem := append([]string{fmt.Sprintf("tool_request(Actor, %s, Target)", strconv.Quote(legacyTC))}, premises[1:len(premises)-1]...)
			tPrem = append(tPrem, fmt.Sprintf("!forbid_tool(Actor, %s, Target)", strconv.Quote(legacyTC)))
			unit.LawBookRulesTier = append(unit.LawBookRulesTier,
				fmt.Sprintf("allow_tool(Actor, %s, Target) :- %s.", strconv.Quote(legacyTC), strings.Join(tPrem, ", ")))
		}
	}
	return nil
}

func parseFlexibleProvenanceBlock(rawLine string) (*core.CanonicalProvenanceBlock, map[string]string, error) {
	blk, err := core.ParseProvenanceBlock(rawLine)
	if err != nil {
		return nil, nil, err
	}
	kv := make(map[string]string, len(blk.KV)+4)
	for k, v := range blk.KV {
		kv[strings.ToLower(strings.TrimSpace(k))] = unquoteTrim(v)
	}

	inner := extractRawBraceInner(rawLine)
	if blk.Kind != "STATE" && !strings.Contains(inner, "|") && strings.Contains(inner, ",") {
		var order []string
		for _, seg := range splitTopLevel(inner, ',') {
			k, v, ok := strings.Cut(strings.TrimSpace(seg), ":")
			if !ok {
				continue
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			kv[kl] = unquoteTrim(v)
			order = append(order, kl)
		}
		if len(order) > 0 {
			blk.KeyOrder = order
		}
	}

	if sc := kv["scope"]; strings.Contains(sc, ":") {
		for part := range strings.SplitSeq(sc, "|") {
			sk, sv, ok := strings.Cut(strings.TrimSpace(part), ":")
			if !ok {
				continue
			}
			skl := strings.ToLower(strings.TrimSpace(sk))
			if _, already := kv[skl]; !already {
				kv[skl] = unquoteTrim(sv)
			}
		}
	}
	return blk, kv, nil
}

func parseChainModifiers(raw string) (map[string]string, []string) {
	mods := make(map[string]string)
	var negs []string
	if strings.TrimSpace(raw) == "" {
		return mods, negs
	}
	for _, seg := range splitTopLevel(raw, ',') {
		s := strings.TrimSpace(seg)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "!") {
			negs = append(negs, strings.TrimSpace(s[1:]))
			continue
		}
		if k, v, ok := strings.Cut(s, "="); ok {
			mods[strings.ToLower(strings.TrimSpace(k))] = unquoteTrim(v)
		} else if k, v, ok := strings.Cut(s, ":"); ok {
			mods[strings.ToLower(strings.TrimSpace(k))] = unquoteTrim(v)
		}
	}
	return mods, negs
}

func expandModeRange(spec string) ([]string, error) {
	startStr, endStr, hasDash := strings.Cut(spec, "-")
	if !hasDash {
		m := NormalizeMode(spec)
		if m == "" {
			return nil, fmt.Errorf("invalid iLang mode %q (expected M1..M8 or M5-M8)", spec)
		}
		return []string{m}, nil
	}
	r1 := ModeSeverityRank(startStr)
	r2 := ModeSeverityRank(endStr)
	if r1 == 0 || r2 == 0 || r1 > r2 {
		return nil, fmt.Errorf("invalid iLang mode range %q", spec)
	}
	var out []string
	for r := r1; r <= r2; r++ {
		out = append(out, fmt.Sprintf("M%d", r))
	}
	return out, nil
}

func splitTopLevel(s string, sep byte) []string {
	var out []string
	depthParen := 0
	depthBrack := 0
	inQuote := false
	escaped := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		switch c {
		case '(':
			depthParen++
		case ')':
			if depthParen > 0 {
				depthParen--
			}
		case '[':
			depthBrack++
		case ']':
			if depthBrack > 0 {
				depthBrack--
			}
		default:
			if c == sep && depthParen == 0 && depthBrack == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func extractRawBraceInner(rawLine string) string {
	closeIdx := strings.LastIndexByte(rawLine, '}')
	if closeIdx <= 0 {
		return ""
	}
	openIdx := strings.LastIndexByte(rawLine[:closeIdx], '{')
	if openIdx < 0 || closeIdx <= openIdx {
		return ""
	}
	return strings.TrimSpace(rawLine[openIdx+1 : closeIdx])
}

func cleanEntityName(raw string) string {
	s := unquoteTrim(raw)
	s = strings.TrimPrefix(s, "@")
	return strings.TrimSpace(s)
}

func cleanTargetLiteral(raw string) string {
	s := unquoteTrim(raw)
	if s == "" || s == "*" || strings.HasPrefix(s, "@") {
		return ""
	}
	return s
}

func unquoteTrim(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		if uq, err := strconv.Unquote(s); err == nil {
			return strings.TrimSpace(uq)
		}
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func sanitizeMangleIdent(raw, fallback string) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	clean = reIdentClean.ReplaceAllString(clean, "_")
	clean = strings.Trim(clean, "_")
	if clean == "" {
		return fallback
	}
	if clean[0] >= '0' && clean[0] <= '9' {
		return "p_" + clean
	}
	return clean
}

func sanitizeUpperID(raw string) string {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	var b strings.Builder
	lastUS := false
	for _, r := range clean {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastUS = false
		} else if !lastUS && b.Len() > 0 {
			b.WriteByte('_')
			lastUS = true
		}
	}
	out := strings.Trim(b.String(), "_")
	if len(out) > 36 {
		out = out[:36]
	}
	if out == "" {
		return "ID"
	}
	return out
}

func isProhibitionPred(symbol string) bool {
	switch strings.ToLower(strings.TrimSpace(symbol)) {
	case "forbid", "revoked", "retracted_key", "prohibited",
		"deontic_violation", "policy_conflict", "ontology_conflict", "schema_violation":
		return true
	default:
		return false
	}
}

func expandBoundaryMemoryOps(lineNum int, raw string) ([]string, error) {
	switch raw {
	case "write", "unseal", "export":
		return []string{raw}, nil
	case "all", "*":
		return []string{"write", "unseal", "export"}, nil
	default:
		return nil, fmt.Errorf("ilangcore: line %d: invalid memory_op %q in ::BOUNDARY (expected write|unseal|export|all)", lineNum, raw)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func dedupStringsPreserveOrder(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}
