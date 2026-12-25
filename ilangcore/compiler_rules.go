package ilangcore

import (
	"errors"
	"fmt"
	"github.com/kryptokrates/nektar-core/core"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/protocol"
)

func compileDecideBlock(lineNum int, blk *core.CanonicalProvenanceBlock, kv map[string]string, unit *CompiledUnit) error {
	subj := cleanEntityName(blk.Entity)
	if subj == "" {
		subj = "owner"
	}
	what := strings.TrimSpace(firstNonEmpty(kv["what"], kv["choice"]))
	if what == "" && len(blk.Positional) > 0 {
		what = strings.TrimSpace(blk.Positional[0])
	}
	if what == "" {
		return fmt.Errorf("ilangcore: line %d: ::DECIDE requires what: attribute (%s)", lineNum, blk.Raw)
	}
	if len(what) > 7 && strings.EqualFold(what[:7], "retire ") {
		return nil
	}
	unit.Assertions = append(unit.Assertions, protocol.CanonicalAssertion{
		Subject:    subj,
		Predicate:  "decided",
		Object:     what,
		ObjectType: "decision",
		Polarity:   "affirmative",
	})
	return nil
}

func compileLessonBlock(blk *core.CanonicalProvenanceBlock, kv map[string]string, bodyProse string, unit *CompiledUnit) error {
	lid := strings.TrimSpace(firstNonEmpty(kv["id"], blk.Entity))
	if lid == "" {
		return nil
	}
	summary := strings.TrimSpace(firstNonEmpty(bodyProse, kv["summary"], kv["type"], "recorded"))
	unit.Assertions = append(unit.Assertions, protocol.CanonicalAssertion{
		Subject:    cleanEntityName(lid),
		Predicate:  "learned_lesson",
		Object:     summary,
		ObjectType: "lesson",
		Polarity:   "affirmative",
	})
	return nil
}

func compileBoundaryBlock(lineNum int, blk *core.CanonicalProvenanceBlock, kv map[string]string, opts CompileOptions, unit *CompiledUnit) error {
	if _, hasWhen := kv["when"]; hasWhen {
		return fmt.Errorf("ilangcore: line %d: ::BOUNDARY cannot carry conditional release when: (%s)", lineNum, blk.Raw)
	}

	bndID := sanitizeUpperID(firstNonEmpty(kv["id"], kv["never"], "BOUNDARY"))
	actionExpr := "A"
	if act := strings.ToLower(strings.TrimSpace(kv["action"])); act != "" && act != "*" {
		if !reStrictPredIdent.MatchString(act) {
			return fmt.Errorf("ilangcore: line %d: invalid action identifier %q in ::BOUNDARY", lineNum, act)
		}
		actionExpr = strconv.Quote(act)
	}

	var baseConds []string
	baseConds = append(baseConds, fmt.Sprintf("requested_action(P, %s, R)", actionExpr))

	if jur := strings.TrimSpace(kv["jurisdiction"]); jur != "" {
		baseConds = append(baseConds, fmt.Sprintf("active_jurisdiction(%s)", strconv.Quote(sanitizeUpperID(jur))))
	}
	if pType := strings.TrimSpace(kv["principal_type"]); pType != "" {
		baseConds = append(baseConds, fmt.Sprintf("principal_type(P, %s)", strconv.Quote(pType)))
	}
	if strings.EqualFold(strings.TrimSpace(kv["require_spv"]), "true") {
		baseConds = append(baseConds, `context_attr("spv_settled", "false")`)
	}
	if strings.EqualFold(strings.TrimSpace(kv["require_quorum"]), "true") {
		baseConds = append(baseConds, `context_attr("quorum_signed", "false")`)
	}
	if door := strings.TrimSpace(kv["door"]); door != "" {
		normDoor := core.NormalizeDoorIdentifier(door)
		if normDoor != "" {
			qDoor := strconv.Quote(normDoor)
			baseConds = append(baseConds, fmt.Sprintf(`context_attr("door_name", %s)`, qDoor))
			unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
				fmt.Sprintf(`forbid_door(Caller, Vault, %s) :- door_request_verified(Caller, Vault, %s).`, qDoor, qDoor),
				fmt.Sprintf(`forbid_door(Caller, Vault, %s) :- req_door_unlock(Caller, Vault, %s).`, qDoor, qDoor))
		}
	}

	var targetConds []string
	var lawBookTargetConds []string
	if pat := strings.TrimSpace(firstNonEmpty(kv["target_contains"], kv["match"])); pat != "" {
		targetConds = append(targetConds,
			`context_attr("gate_target", Target)`,
			fmt.Sprintf(`:string:contains(Target, %s)`, strconv.Quote(pat)))
		lawBookTargetConds = append(lawBookTargetConds,
			fmt.Sprintf(`:string:contains(Target, %s)`, strconv.Quote(pat)))
	} else if pref := strings.TrimSpace(kv["target_prefix"]); pref != "" {
		targetConds = append(targetConds,
			`context_attr("gate_target", Target)`,
			fmt.Sprintf(`:string:starts_with(Target, %s)`, strconv.Quote(pref)))
		lawBookTargetConds = append(lawBookTargetConds,
			fmt.Sprintf(`:string:starts_with(Target, %s)`, strconv.Quote(pref)))
	} else if exact := strings.TrimSpace(kv["target"]); exact != "" && exact != "*" {
		targetConds = append(targetConds,
			fmt.Sprintf(`context_attr("gate_target", %s)`, strconv.Quote(exact)))
		lawBookTargetConds = append(lawBookTargetConds,
			fmt.Sprintf(`Target = %s`, strconv.Quote(exact)))
	}

	if minEpStr := strings.TrimSpace(kv["min_epoch"]); minEpStr != "" {
		minEp, err := strconv.Atoi(minEpStr)
		if err != nil || minEp < 1 || minEp > 32 {
			return fmt.Errorf("ilangcore: line %d: invalid min_epoch %q (expected integer 1..32)", lineNum, minEpStr)
		}
		for ep := range minEp {
			conds := append([]string(nil), baseConds...)
			conds = append(conds, fmt.Sprintf(`context_attr("keyring_epoch", %s)`, strconv.Quote(strconv.Itoa(ep))))
			conds = append(conds, targetConds...)
			unit.PolicyDAGRules = append(unit.PolicyDAGRules,
				fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(conds, ", ")))
		}
		return nil
	}

	if maxTierStr := strings.TrimSpace(kv["max_tier"]); maxTierStr != "" {
		maxTier, err := strconv.Atoi(maxTierStr)
		if err != nil || maxTier < 0 || maxTier > 100 {
			return fmt.Errorf("ilangcore: line %d: invalid max_tier %q (expected 0..100)", lineNum, maxTierStr)
		}
		actions := []string{`"disclose"`, `"sell"`}
		if actionExpr != "A" {
			actions = []string{actionExpr}
		}
		for _, tier := range CanonicalClearanceTiers {
			if tier <= maxTier {
				continue
			}
			for _, actQ := range actions {
				conds := []string{fmt.Sprintf("requested_action(P, %s, R)", actQ)}
				conds = append(conds, baseConds[1:]...)
				conds = append(conds, fmt.Sprintf("resource_level(R, %s)", strconv.Quote(strconv.Itoa(tier))))
				unit.PolicyDAGRules = append(unit.PolicyDAGRules,
					fmt.Sprintf("forbid(P, %s, R) :- %s.", actQ, strings.Join(conds, ", ")))
			}
		}
		unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
			fmt.Sprintf("forbid_zone_export(Actor, Space, Tier) :- req_zone_export(Actor, Space, Tier), :gt(Tier, %d).", maxTier))
		return nil
	}

	if memOpRaw := strings.ToLower(strings.TrimSpace(kv["memory_op"])); memOpRaw != "" {
		ops, mErr := expandBoundaryMemoryOps(lineNum, memOpRaw)
		if mErr != nil {
			return mErr
		}
		chanSpec := strings.ToLower(strings.TrimSpace(kv["channel"]))
		if chanSpec != "" && chanSpec != "untrusted" && chanSpec != "any" && chanSpec != "*" {
			return fmt.Errorf("ilangcore: line %d: invalid channel %q in ::BOUNDARY (expected untrusted|any)", lineNum, chanSpec)
		}
		untrustedOnly := chanSpec == "untrusted"
		for _, op := range ops {
			qOp := strconv.Quote(op)
			pConds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("memory_op", %s)`, qOp))
			if untrustedOnly {
				pConds = append(pConds, `context_attr("untrusted_channel", "true")`)
			}
			pConds = append(pConds, targetConds...)
			unit.PolicyDAGRules = append(unit.PolicyDAGRules,
				fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(pConds, ", ")))

			lbPrem := []string{fmt.Sprintf("req_memory_op(%s, Actor, Space, Target)", qOp)}
			if untrustedOnly {
				lbPrem = append(lbPrem, "untrusted_channel(Actor)")
			}
			lbPrem = append(lbPrem, lawBookTargetConds...)
			unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
				fmt.Sprintf("forbid_memory_op(%s, Actor, Space, Target) :- %s.", qOp, strings.Join(lbPrem, ", ")))
		}
		return nil
	}

	modeSpec := strings.ToUpper(strings.TrimSpace(kv["mode"]))
	if modeSpec == "" && strings.EqualFold(strings.TrimSpace(kv["restrictive"]), "true") {
		modeSpec = "M5-M8"
	}
	if modeSpec != "" {
		switch modeSpec {
		case "M5-M8", "RESTRICTIVE":
			conds := append(append([]string(nil), baseConds...), `context_attr("ilang_restrictive", "true")`)
			conds = append(conds, targetConds...)
			unit.PolicyDAGRules = append(unit.PolicyDAGRules,
				fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(conds, ", ")))
		default:
			modes, mErr := expandModeRange(modeSpec)
			if mErr != nil {
				return fmt.Errorf("ilangcore: line %d: %w", lineNum, mErr)
			}
			for _, m := range modes {
				conds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("ilang_mode", %s)`, strconv.Quote(m)))
				conds = append(conds, targetConds...)
				unit.PolicyDAGRules = append(unit.PolicyDAGRules,
					fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(conds, ", ")))
			}
		}
		return nil
	}

	verbRaw := strings.TrimSpace(kv["verb"])
	toolRaw := strings.TrimSpace(kv["tool"])
	if verbRaw != "" {
		canonVerb, ok := ResolveGovernanceVerb(verbRaw)
		if !ok {
			return fmt.Errorf("ilangcore: line %d: unknown iLang governance verb %q in ::BOUNDARY", lineNum, verbRaw)
		}
		qVerb := strconv.Quote(canonVerb)
		conds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("ilang_verb", %s)`, qVerb))
		conds = append(conds, targetConds...)
		unit.PolicyDAGRules = append(unit.PolicyDAGRules,
			fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(conds, ", ")))

		for _, vPred := range []string{"verb_request", "req_verb"} {
			lbPremises := append([]string{fmt.Sprintf("%s(Actor, %s, Target)", vPred, qVerb)}, lawBookTargetConds...)
			unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
				fmt.Sprintf("forbid_verb(Actor, %s, Target) :- %s.", qVerb, strings.Join(lbPremises, ", ")))
		}

		if opts.EmitLegacyToolAliases && toolRaw == "" {
			if legacyTC := VerbToLegacyGateToolClass(canonVerb); legacyTC != "" {
				qTC := strconv.Quote(legacyTC)
				lConds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("gate_tool_class", %s)`, qTC))
				lConds = append(lConds, targetConds...)
				unit.PolicyDAGRules = append(unit.PolicyDAGRules,
					fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(lConds, ", ")))
				for _, tPred := range []string{"tool_request", "req_tool"} {
					tPremises := append([]string{fmt.Sprintf("%s(Actor, %s, Target)", tPred, qTC)}, lawBookTargetConds...)
					unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
						fmt.Sprintf("forbid_tool(Actor, %s, Target) :- %s.", qTC, strings.Join(tPremises, ", ")))
				}
			} else {
				bridgePrem := append([]string{
					"req_tool(Actor, TC, Target)",
					fmt.Sprintf("req_verb(Actor, %s, Target)", qVerb),
				}, lawBookTargetConds...)
				unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
					fmt.Sprintf("forbid_tool(Actor, TC, Target) :- %s.", strings.Join(bridgePrem, ", ")))
			}
		}
		return nil
	}

	if toolRaw != "" {
		tc := sanitizeMangleIdent(toolRaw, "")
		if !reStrictPredIdent.MatchString(tc) {
			return fmt.Errorf("ilangcore: line %d: invalid tool class %q in ::BOUNDARY", lineNum, toolRaw)
		}
		qTC := strconv.Quote(tc)
		conds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("gate_tool_class", %s)`, qTC))
		conds = append(conds, targetConds...)
		unit.PolicyDAGRules = append(unit.PolicyDAGRules,
			fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(conds, ", ")))

		for _, tPred := range []string{"tool_request", "req_tool"} {
			tPremises := append([]string{fmt.Sprintf("%s(Actor, %s, Target)", tPred, qTC)}, lawBookTargetConds...)
			unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
				fmt.Sprintf("forbid_tool(Actor, %s, Target) :- %s.", qTC, strings.Join(tPremises, ", ")))
		}

		if tc != "mcp" {
			canonVerb := MapToolActionToVerb(tc, kv["target_contains"])
			vConds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("ilang_verb", %s)`, strconv.Quote(canonVerb)))
			vConds = append(vConds, targetConds...)
			unit.PolicyDAGRules = append(unit.PolicyDAGRules,
				fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(vConds, ", ")))
		}
		return nil
	}

	if len(baseConds) > 1 || len(targetConds) > 0 {
		conds := append(append([]string(nil), baseConds...), targetConds...)
		unit.PolicyDAGRules = append(unit.PolicyDAGRules,
			fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(conds, ", ")))
		return nil
	}

	never := strings.TrimSpace(kv["never"])
	if never == "" {
		return fmt.Errorf("ilangcore: line %d: ::BOUNDARY requires never: or structured verb/mode/jurisdiction clause (%s)", lineNum, blk.Raw)
	}
	unit.PolicyDAGRules = append(unit.PolicyDAGRules,
		fmt.Sprintf(`forbid(P, %s, R) :- requested_action(P, %s, R), context_attr("boundary_trigger", %s).`,
			actionExpr, actionExpr, strconv.Quote(bndID)))
	unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
		fmt.Sprintf(`deontic_violation(Actor, %s) :- performed_action(Actor, Act), :string:contains(Act, %s).`,
			strconv.Quote(bndID), strconv.Quote(never)))
	return nil
}

func compileExcludeBlock(lineNum int, blk *core.CanonicalProvenanceBlock, kv map[string]string, unit *CompiledUnit) error {
	entity := cleanEntityName(firstNonEmpty(blk.Entity, kv["id"], kv["entity"], "exclude_gap"))

	if cw := strings.TrimSpace(kv["conflicts_with"]); cw != "" {
		p2Raw, v2, ok2 := strings.Cut(cw, ":")
		p2 := sanitizeMangleIdent(p2Raw, "")
		p1 := sanitizeMangleIdent(firstNonEmpty(kv["pred"], kv["predicate"]), "")
		v1 := strings.TrimSpace(firstNonEmpty(kv["val"], kv["value"]))
		if p1 == "" || v1 == "" {
			for _, k := range blk.KeyOrder {
				kl := strings.ToLower(strings.TrimSpace(k))
				if reservedMetaKeys[kl] || kl == "conflicts_with" || kl == "entity" {
					continue
				}
				p1 = sanitizeMangleIdent(kl, "")
				v1 = strings.TrimSpace(kv[k])
				break
			}
		}
		if !ok2 || !reStrictPredIdent.MatchString(p1) || !reStrictPredIdent.MatchString(p2) || v1 == "" || strings.TrimSpace(v2) == "" {
			return fmt.Errorf("ilangcore: line %d: malformed relational ::EXCLUDE conflicts_with (%s)", lineNum, blk.Raw)
		}
		code := "EXCLUDE_CONFLICT_" + sanitizeUpperID(p1+"_"+p2)
		unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
			fmt.Sprintf(`deontic_violation(Subj, %s) :- %s(Subj, %s), %s(Subj, %s).`,
				strconv.Quote(code), p1, strconv.Quote(v1), p2, strconv.Quote(strings.TrimSpace(v2))))
		return nil
	}

	outs := core.SplitSemicolonItems(kv["out"])
	if len(outs) == 0 {
		return fmt.Errorf("ilangcore: line %d: ::EXCLUDE requires conflicts_with: or out: refutations (%s)", lineNum, blk.Raw)
	}
	for _, o := range outs {
		cand := strings.TrimSpace(o)
		ref := "REFUTED"
		if m := reEliminatedEntry.FindStringSubmatch(o); m != nil {
			cand = strings.TrimSpace(m[1])
			ref = strings.TrimSpace(m[2])
		}
		if cand == "" {
			continue
		}
		code := fmt.Sprintf("EXCLUDED_%s_BY_%s", sanitizeUpperID(cand), sanitizeUpperID(ref))
		unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
			fmt.Sprintf(`deontic_violation(%s, %s) :- candidate_selected(%s, %s).`,
				strconv.Quote(entity), strconv.Quote(code), strconv.Quote(entity), strconv.Quote(cand)))
	}
	if left := strings.TrimSpace(kv["left"]); left != "" && !strings.EqualFold(left, "none") {
		if strings.EqualFold(strings.TrimSpace(kv["conf"]), "confirmed") || core.IsOwnerProvenanceSource(kv["by"]) {
			unit.Assertions = append(unit.Assertions, protocol.CanonicalAssertion{
				Subject:    entity,
				Predicate:  "excluded_winner",
				Object:     left,
				ObjectType: "entity",
				Polarity:   "affirmative",
			})
		}
	}
	return nil
}

// isAllowedClosedRuleHead enforces Trap 2's closed ::RULE head scope guard:
// only explicit governance/decision heads (`allow_*`, `can_*`, `forbid_*`, `permit`, `forbid`,
// `eligible_*`, `approved_*`, `authorized_*`, `deontic_violation`) are accepted; general Datalog
// pipelines, recursive helper predicates, and `fn:sum` aggregations belong in native `.mg`.
func isAllowedClosedRuleHead(pred string) bool {
	if !reStrictPredIdent.MatchString(pred) {
		return false
	}
	switch pred {
	case "permit", "forbid", "deontic_violation":
		return true
	}
	for _, pref := range []string{"allow_", "can_", "forbid_", "eligible_", "approved_", "authorized_"} {
		if strings.HasPrefix(pred, pref) && len(pred) > len(pref) {
			return true
		}
	}
	return false
}

func validateClosedTerm(raw string, allowWildcard bool) (canon string, varName string, isConst bool, err error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", "", false, errors.New("empty term")
	}
	if t == "_" {
		if !allowWildcard {
			return "", "", false, errors.New("wildcard '_' is not allowed in rule head or comparison")
		}
		return "_", "", false, nil
	}
	if reStrictVarIdent.MatchString(t) {
		return t, t, false, nil
	}
	if reStrictIntLiteral.MatchString(t) {
		if _, pErr := strconv.ParseInt(t, 10, 64); pErr != nil {
			return "", "", false, fmt.Errorf("integer overflow in %q", t)
		}
		return t, "", true, nil
	}
	if len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"' {
		uq, uErr := strconv.Unquote(t)
		if uErr != nil {
			return "", "", false, fmt.Errorf("invalid string literal %s", t)
		}
		return strconv.Quote(uq), "", true, nil
	}
	return "", "", false, fmt.Errorf("disallowed term %q in closed ::RULE grammar (expected Variable, int64, or \"string\")", t)
}

func validateClosedAtom(raw string, allowBuiltins, allowWildcard bool) (canonAtom, pred string, vars []string, err error) {
	s := strings.TrimSpace(raw)
	openIdx := strings.IndexByte(s, '(')
	if openIdx <= 0 || !strings.HasSuffix(s, ")") {
		return "", "", nil, fmt.Errorf("malformed atom %q", raw)
	}
	pred = strings.TrimSpace(s[:openIdx])
	argsRaw := splitTopLevel(s[openIdx+1:len(s)-1], ',')
	if strings.HasPrefix(pred, ":") {
		wantArity, ok := allowedClosedBuiltins[pred]
		if !allowBuiltins || !ok || len(argsRaw) != wantArity {
			return "", "", nil, fmt.Errorf("unsupported built-in %q in closed ::RULE grammar", pred)
		}
	} else if !reStrictPredIdent.MatchString(pred) {
		return "", "", nil, fmt.Errorf("invalid predicate identifier %q", pred)
	}
	if len(argsRaw) == 0 || len(argsRaw) > 8 {
		return "", "", nil, fmt.Errorf("atom %q must have 1..8 arguments", raw)
	}
	canonArgs := make([]string, 0, len(argsRaw))
	for _, ar := range argsRaw {
		ct, vName, _, tErr := validateClosedTerm(ar, allowWildcard && !strings.HasPrefix(pred, ":"))
		if tErr != nil {
			return "", "", nil, fmt.Errorf("in %s: %w", pred, tErr)
		}
		canonArgs = append(canonArgs, ct)
		if vName != "" {
			vars = append(vars, vName)
		}
	}
	return fmt.Sprintf("%s(%s)", pred, strings.Join(canonArgs, ", ")), pred, vars, nil
}

// compileClosedRuleBlock enforces Trap 2's small, closed, injection-proof ::RULE grammar:
// - Head: single positive governance atom (`allow_*`, `can_*`, `forbid_*`, `permit`, `forbid`, `deontic_violation`, etc.)
// - Body: positive atoms, `!negated` atoms, and binary comparisons (`<=`, `<`, `>=`, `>`, `==`, `=`, `!=`)
// - Range-restricted: every head, negated, and comparison variable must be positively bound
// - Rejects `|>`, `fn:*`, `;`, `Decl`, comments, and multi-clause `:-` injection breakouts.
func compileClosedRuleBlock(lineNum int, blk *core.CanonicalProvenanceBlock, kv map[string]string, unit *CompiledUnit) error {
	headRaw := strings.TrimSuffix(strings.TrimSpace(kv["head"]), ".")
	bodyRaw := strings.TrimSuffix(strings.TrimSpace(firstNonEmpty(kv["if"], kv["when"], kv["body"])), ".")

	if headRaw == "" || bodyRaw == "" {
		inner := extractRawBraceInner(blk.Raw)
		switch {
		case strings.Count(inner, ":-") == 1:
			lhs, rhs, _ := strings.Cut(inner, ":-")
			headRaw = strings.TrimSpace(lhs)
			bodyRaw = strings.TrimSuffix(strings.TrimSpace(rhs), ".")
		case strings.Contains(inner, "=>") || strings.Contains(inner, "⇒"):
			sep := "=>"
			if strings.Contains(inner, "⇒") {
				sep = "⇒"
			}
			condPart, actPart, _ := strings.Cut(inner, sep)
			bodyRaw = strings.TrimSpace(condPart)
			headRaw = strings.TrimSuffix(strings.TrimSpace(actPart), ".")
		default:
			return fmt.Errorf("ilangcore: line %d: ::RULE requires head:/if: or condition => action (%s)", lineNum, blk.Raw)
		}
	}

	for _, bad := range []string{":-", "|>", "fn:", ";", "\n", "\r", "//"} {
		if strings.Contains(headRaw, bad) || strings.Contains(bodyRaw, bad) {
			return fmt.Errorf("ilangcore: line %d: %q is outside ::RULE's closed safety grammar (write complex joins or fn:sum aggregations in native .mg)", lineNum, bad)
		}
	}

	canonHead, headPred, headVars, err := validateClosedAtom(headRaw, false, false)
	if err != nil {
		return fmt.Errorf("ilangcore: line %d: invalid ::RULE head: %w", lineNum, err)
	}
	if !isAllowedClosedRuleHead(headPred) {
		return fmt.Errorf("ilangcore: line %d: ::RULE head %q is outside closed governance prefix whitelist (allow_*, can_*, forbid_*, permit, forbid, deontic_violation; use native .mg for general IDB predicates)", lineNum, headPred)
	}

	tokens := splitTopLevel(bodyRaw, ',')
	var canonPremises []string
	boundVars := make(map[string]bool)
	var neededVars []string
	neededVars = append(neededVars, headVars...)

	for _, tok := range tokens {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "!") && strings.Contains(t, "(") {
			ca, pred, vs, aErr := validateClosedAtom(strings.TrimSpace(t[1:]), false, true)
			if aErr != nil {
				return fmt.Errorf("ilangcore: line %d: invalid negated premise %q: %w", lineNum, t, aErr)
			}
			if strings.HasPrefix(pred, ":") {
				return fmt.Errorf("ilangcore: line %d: invalid negated builtin premise %q", lineNum, t)
			}
			canonPremises = append(canonPremises, "!"+ca)
			neededVars = append(neededVars, vs...)
			continue
		}
		if strings.Contains(t, "(") {
			ca, pred, vs, aErr := validateClosedAtom(t, true, true)
			if aErr != nil {
				return fmt.Errorf("ilangcore: line %d: invalid premise %q: %w", lineNum, t, aErr)
			}
			canonPremises = append(canonPremises, ca)
			if strings.HasPrefix(pred, ":") {
				neededVars = append(neededVars, vs...)
			} else {
				for _, v := range vs {
					boundVars[v] = true
				}
			}
			continue
		}
		m := reInfixCompare.FindStringSubmatch(t)
		if m == nil {
			return fmt.Errorf("ilangcore: line %d: unsupported premise %q in closed ::RULE grammar", lineNum, t)
		}
		lhs, lhsVar, lhsConst, err1 := validateClosedTerm(m[1], false)
		rhs, rhsVar, rhsConst, err2 := validateClosedTerm(m[3], false)
		if err1 != nil {
			return fmt.Errorf("ilangcore: line %d: invalid comparison lhs %q: %w", lineNum, t, err1)
		}
		if err2 != nil {
			return fmt.Errorf("ilangcore: line %d: invalid comparison rhs %q: %w", lineNum, t, err2)
		}
		op := m[2]
		switch op {
		case "<=":
			canonPremises = append(canonPremises, fmt.Sprintf(":le(%s, %s)", lhs, rhs))
			if lhsVar != "" {
				neededVars = append(neededVars, lhsVar)
			}
			if rhsVar != "" {
				neededVars = append(neededVars, rhsVar)
			}
		case "<":
			canonPremises = append(canonPremises, fmt.Sprintf(":lt(%s, %s)", lhs, rhs))
			if lhsVar != "" {
				neededVars = append(neededVars, lhsVar)
			}
			if rhsVar != "" {
				neededVars = append(neededVars, rhsVar)
			}
		case ">=":
			canonPremises = append(canonPremises, fmt.Sprintf(":ge(%s, %s)", lhs, rhs))
			if lhsVar != "" {
				neededVars = append(neededVars, lhsVar)
			}
			if rhsVar != "" {
				neededVars = append(neededVars, rhsVar)
			}
		case ">":
			canonPremises = append(canonPremises, fmt.Sprintf(":gt(%s, %s)", lhs, rhs))
			if lhsVar != "" {
				neededVars = append(neededVars, lhsVar)
			}
			if rhsVar != "" {
				neededVars = append(neededVars, rhsVar)
			}
		case "==", "=":
			canonPremises = append(canonPremises, fmt.Sprintf("%s = %s", lhs, rhs))
			if lhsVar != "" && rhsConst {
				boundVars[lhsVar] = true
			} else if rhsVar != "" && lhsConst {
				boundVars[rhsVar] = true
			} else {
				if lhsVar != "" {
					neededVars = append(neededVars, lhsVar)
				}
				if rhsVar != "" {
					neededVars = append(neededVars, rhsVar)
				}
			}
		case "!=":
			canonPremises = append(canonPremises, fmt.Sprintf("%s != %s", lhs, rhs))
			if lhsVar != "" {
				neededVars = append(neededVars, lhsVar)
			}
			if rhsVar != "" {
				neededVars = append(neededVars, rhsVar)
			}
		}
	}

	if len(canonPremises) == 0 {
		return fmt.Errorf("ilangcore: line %d: ::RULE requires at least one body premise", lineNum)
	}
	for _, nv := range neededVars {
		if !boundVars[nv] {
			return fmt.Errorf("ilangcore: line %d: unsafe unbound variable %q in ::RULE %s", lineNum, nv, canonHead)
		}
	}

	clause := fmt.Sprintf("%s :- %s.", canonHead, strings.Join(canonPremises, ", "))
	if headPred == "permit" || (headPred == "forbid" && strings.Contains(clause, "requested_action(")) {
		unit.PolicyDAGRules = append(unit.PolicyDAGRules, clause)
		return nil
	}
	if isProhibitionPred(headPred) || strings.HasPrefix(headPred, "forbid_") {
		unit.LawBookRulesL0 = append(unit.LawBookRulesL0, clause)
	} else {
		unit.LawBookRulesTier = append(unit.LawBookRulesTier, clause)
	}
	return nil
}

// compilePolicyBlock strictly rejects raw Mangle clause passthrough (Trap 2 anti-injection)
// and compiles structured ::POLICY{...} attributes via compileBoundaryBlock.
func compilePolicyBlock(lineNum int, blk *core.CanonicalProvenanceBlock, kv map[string]string, opts CompileOptions, unit *CompiledUnit) error {
	if _, hasRawClause := kv["clause"]; hasRawClause || strings.Contains(extractRawBraceInner(blk.Raw), ":-") {
		return fmt.Errorf("ilangcore: line %d: raw Mangle clauses are forbidden inside ::POLICY (use structured ::BOUNDARY/::POLICY keys or native .mg)", lineNum)
	}
	return compileBoundaryBlock(lineNum, blk, kv, opts, unit)
}
