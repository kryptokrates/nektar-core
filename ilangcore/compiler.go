package ilangcore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// CompilerVersion pins the deterministic iLang-to-Mangle lowering specification so offline auditors
// can verify Compile(policy.ilang, CompilerVersion) == policy.mg bit-for-bit (Trap 2 drift binding).
const CompilerVersion = "nektar-ilangcore/v1.0.0"

// CanonicalClearanceTiers enumerates Nektar's standard clearance tiers used when lowering
// max_tier:<T> boundaries into exact PolicyDAG resource_level(R, "<L>") forbid clauses.
var CanonicalClearanceTiers = []int{0, 10, 25, 50, 80, 100}

// CompileOptions configures deterministic lowering of iLang v5.0 declarations and verb chains
// into Mangle ground assertions, stratified Horn clauses, and L0 PolicyDAG rules.
type CompileOptions struct {
	Shard                   string `json:"shard,omitempty"`
	Space                   string `json:"space,omitempty"`
	DefaultTier             int    `json:"defaultTier,omitempty"`
	PinnedOwnerPubHex       string `json:"pinnedOwnerPubHex,omitempty"`
	RequireOwnerSig         bool   `json:"requireOwnerSig,omitempty"`
	RequireOwnerSigForL0    bool   `json:"requireOwnerSigForL0,omitempty"`
	SkipImportedOrTentative bool   `json:"skipImportedOrTentative,omitempty"`
	EmitLegacyToolAliases   bool   `json:"emitLegacyToolAliases,omitempty"`
}

func (o CompileOptions) provenanceSpace() string {
	if s := strings.TrimSpace(o.Space); s != "" {
		return s
	}
	if s := strings.TrimSpace(o.Shard); s != "" {
		return s
	}
	return "default"
}

// CompiledUnit holds the deterministic Mangle outputs lowered from an iLang v5.0 document.
// Prohibition outputs (GroundAtomsL0, LawBookRulesL0, PolicyDAGRules) are strictly segregated
// so callers commit them at L0 (Prohibition Monotonicity).
type CompiledUnit struct {
	CompilerVersion   string                    `json:"compilerVersion"`
	SourceSHA256      string                    `json:"sourceSha256"`
	CompiledMGSHA256  string                    `json:"compiledMgSha256"`
	Assertions        []core.CanonicalAssertion `json:"assertions,omitempty"`
	GroundAtomsL0     []string                  `json:"groundAtomsL0,omitempty"`
	GroundAtomsTiered []string                  `json:"groundAtomsTiered,omitempty"`
	LawBookRulesL0    []string                  `json:"lawBookRulesL0,omitempty"`
	LawBookRulesTier  []string                  `json:"lawBookRulesTier,omitempty"`
	PolicyDAGRules    []string                  `json:"policyDagRules,omitempty"`
	JudgeBlocks       []JudgeBlockFixed         `json:"judgeBlocks,omitempty"`
	Warnings          []string                  `json:"warnings,omitempty"`
	BlockCount        int                       `json:"blockCount"`
}

// AllGroundAtoms returns the deduplicated, sorted union of L0 atoms, tiered atoms, and materialized assertion atoms.
func (u *CompiledUnit) AllGroundAtoms() []string {
	if u == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(a string) {
		a = strings.TrimSuffix(strings.TrimSpace(a), ".")
		if a == "" || seen[a] {
			return
		}
		seen[a] = true
		out = append(out, a)
	}
	for _, a := range u.GroundAtomsL0 {
		add(a)
	}
	for _, a := range u.GroundAtomsTiered {
		add(a)
	}
	for _, ca := range u.Assertions {
		for _, ma := range ca.ToMangleAtoms() {
			add(ma)
		}
	}
	sort.Strings(out)
	return out
}

// AllLawBookRules returns the deduplicated list of L0 and tiered Law Book Mangle Horn clauses.
func (u *CompiledUnit) AllLawBookRules() []string {
	if u == nil {
		return nil
	}
	return dedupStringsPreserveOrder(append(append([]string(nil), u.LawBookRulesL0...), u.LawBookRulesTier...))
}

// CanonicalMangleBytecode renders the deterministic canonical `.mg` output committed by CompiledMGSHA256.
func (u *CompiledUnit) CanonicalMangleBytecode() string {
	if u == nil {
		return ""
	}
	var lines []string
	for _, a := range u.AllGroundAtoms() {
		lines = append(lines, a+".")
	}
	lines = append(lines, u.AllLawBookRules()...)
	pol := append([]string(nil), u.PolicyDAGRules...)
	sort.Strings(pol)
	lines = append(lines, pol...)
	return strings.Join(lines, "\n")
}

var (
	reIdentClean       = regexp.MustCompile(`[^a-z0-9_]+`)
	reStrictPredIdent  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	reStrictVarIdent   = regexp.MustCompile(`^[A-Z][A-Za-z0-9_]{0,31}$`)
	reStrictIntLiteral = regexp.MustCompile(`^-?[0-9]{1,18}$`)
	reChainStep        = regexp.MustCompile(`^\[([A-Za-z_]{2,12}|[∂Σλφ∇ξζθΔμΩΠ])(?:\:([^|\]]+))?(?:\|([^\]]*))?\]\s*(?:=>|⇒)\s*\[([A-Za-z_]+)(?:\:([^|\]]+))?(?:\|([^\]]*))?\]\s*$`)
	reInfixCompare     = regexp.MustCompile(`^(.+?)\s*(<=|>=|!=|==|<|>|=)\s*(.+)$`)
	reEliminatedEntry  = regexp.MustCompile(`^(.*?)\((.+)\)\s*$`)

	allowedClosedBuiltins = map[string]int{
		":lt":                 2,
		":le":                 2,
		":gt":                 2,
		":ge":                 2,
		":string:contains":    2,
		":string:starts_with": 2,
		":string:ends_with":   2,
	}

	reservedMetaKeys = map[string]bool{
		"by": true, "conf": true, "sig": true, "pub": true, "last": true,
		"seen": true, "from": true, "to": true, "id": true, "scope": true,
		"type": true, "epoch": true, "polarity": true, "deontic": true,
	}
)

// LooksLikeILangSource reports whether src contains canonical iLang headers, ::DECLARATION{...} blocks,
// or [VERB:...] => [...] operation chains.
func LooksLikeILangSource(src string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(src), "\r\n", "\n")
	for rawLine := range strings.SplitSeq(norm, "\n") {
		ln := strings.TrimSpace(rawLine)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") {
			continue
		}
		if strings.HasPrefix(ln, "::") {
			return true
		}
		if strings.HasPrefix(ln, "[") && (strings.Contains(ln, "=>") || strings.Contains(ln, "⇒")) {
			return true
		}
	}
	return false
}

// CompileILangUnit deterministically compiles an iLang v5.0 source document (or Mem-Forever Markdown file)
// into typed CanonicalAssertions, ground Mangle atoms, stratified Law Book Horn clauses, and L0 PolicyDAG rules.
func CompileILangUnit(src string, opts CompileOptions) (*CompiledUnit, error) {
	norm := strings.ReplaceAll(strings.TrimPrefix(src, "\xef\xbb\xbf"), "\r\n", "\n")
	sum := sha256.Sum256([]byte(norm))
	unit := &CompiledUnit{
		CompilerVersion: CompilerVersion,
		SourceSHA256:    hex.EncodeToString(sum[:]),
	}
	if strings.TrimSpace(norm) == "" {
		return nil, errors.New("ilangcore: empty iLang source")
	}

	// Parse any ::JUDGE{v5.0} blocks first using 100% integer fixed-point f_v5.
	if strings.Contains(norm, "::JUDGE{") {
		jbs, err := ParseJudgeBlocksFixed(norm)
		if err != nil {
			return nil, err
		}
		for idx, jb := range jbs {
			if !jb.ModeMatch {
				return nil, fmt.Errorf("ilangcore: ::JUDGE block #%d declares M:%s but deterministic f_v5(V) = %s",
					idx+1, jb.DeclaredMode, jb.Computed.Mode)
			}
		}
		unit.JudgeBlocks = jbs
	}

	lines := strings.Split(norm, "\n")
	inFence := false
	for i := 0; i < len(lines); i++ {
		lineNum := i + 1
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "-") {
			continue
		}
		if strings.HasPrefix(trimmed, "::ILANG::") {
			continue
		}
		if strings.HasPrefix(trimmed, "::JUDGE{") {
			unit.BlockCount++
			for i+1 < len(lines) {
				nxt := strings.TrimSpace(lines[i+1])
				if strings.HasPrefix(nxt, "V:[") || strings.HasPrefix(nxt, "M:") || strings.HasPrefix(nxt, "R:") {
					i++
				} else {
					break
				}
			}
			continue
		}

		if strings.HasPrefix(trimmed, "::") {
			var lessonBody string
			if strings.HasPrefix(trimmed, "::LESSON{") && i+1 < len(lines) {
				nxt := strings.TrimSpace(lines[i+1])
				if nxt != "" && !strings.HasPrefix(nxt, "::") && !strings.HasPrefix(nxt, "#") && !strings.HasPrefix(nxt, "```") {
					lessonBody = nxt
					i++
				}
			}
			if err := compileDeclarationLine(lineNum, trimmed, lessonBody, opts, unit); err != nil {
				return nil, err
			}
			continue
		}

		if strings.HasPrefix(trimmed, "[") && (strings.Contains(trimmed, "=>") || strings.Contains(trimmed, "⇒")) {
			if opts.RequireOwnerSig || opts.RequireOwnerSigForL0 {
				return nil, fmt.Errorf("ilangcore: line %d: unsigned verb chain %q is not permitted when BRC-100 owner signature is required", lineNum, trimmed)
			}
			if err := compileVerbChainLine(lineNum, trimmed, opts, unit); err != nil {
				return nil, err
			}
			continue
		}
	}

	unit.GroundAtomsL0 = dedupStringsPreserveOrder(unit.GroundAtomsL0)
	unit.GroundAtomsTiered = dedupStringsPreserveOrder(unit.GroundAtomsTiered)
	unit.LawBookRulesL0 = dedupStringsPreserveOrder(unit.LawBookRulesL0)
	unit.LawBookRulesTier = dedupStringsPreserveOrder(unit.LawBookRulesTier)
	unit.PolicyDAGRules = dedupStringsPreserveOrder(unit.PolicyDAGRules)
	for idx := range unit.Assertions {
		unit.Assertions[idx].Index = idx
		unit.Assertions[idx] = core.NormalizeAssertion(unit.Assertions[idx])
	}
	mgDigest := sha256.Sum256([]byte(unit.CanonicalMangleBytecode()))
	unit.CompiledMGSHA256 = hex.EncodeToString(mgDigest[:])
	return unit, nil
}

func isL0GovernanceBlockKind(kind string) bool {
	switch kind {
	case "BOUNDARY", "EXCLUDE", "RULE", "POLICY":
		return true
	default:
		return false
	}
}

func compileDeclarationLine(lineNum int, rawLine, bodyProse string, opts CompileOptions, unit *CompiledUnit) error {
	blk, kv, err := parseFlexibleProvenanceBlock(rawLine)
	if err != nil {
		return fmt.Errorf("ilangcore: line %d: %w", lineNum, err)
	}

	by := strings.ToLower(strings.TrimSpace(kv["by"]))
	conf := strings.ToLower(strings.TrimSpace(kv["conf"]))

	// Quarantined agent_inferred / imported blocks can NEVER compile into L0 rules or boundaries (Decision 2 Option A).
	if (by == "imported" || by == "agent_inferred") && isL0GovernanceBlockKind(blk.Kind) {
		return fmt.Errorf("ilangcore: line %d: quarantined by:%s block cannot define L0 ::%s rules", lineNum, by, blk.Kind)
	}
	if opts.SkipImportedOrTentative {
		if by == "imported" || by == "agent_inferred" {
			unit.Warnings = append(unit.Warnings, fmt.Sprintf("line %d: skipped quarantined by:%s ::%s", lineNum, by, blk.Kind))
			return nil
		}
		if conf == "tentative" && !isL0GovernanceBlockKind(blk.Kind) {
			unit.Warnings = append(unit.Warnings, fmt.Sprintf("line %d: skipped conf:tentative ::%s", lineNum, blk.Kind))
			return nil
		}
	}

	// Enforce BRC-100 owner provenance signature (Trap 3):
	// - RequireOwnerSig enforces ECDSA signature on every declaration block.
	// - RequireOwnerSigForL0 enforces ECDSA signature on every ::BOUNDARY / ::EXCLUDE / ::RULE / ::POLICY block.
	// - PinnedOwnerPubHex also verifies any block claiming owner_confirmed / owner_verbatim / sig:.
	claimsOwner := core.IsOwnerProvenanceSource(by) || blk.SigHex != ""
	needSig := opts.RequireOwnerSig ||
		(opts.RequireOwnerSigForL0 && isL0GovernanceBlockKind(blk.Kind)) ||
		(opts.PinnedOwnerPubHex != "" && claimsOwner)
	if needSig {
		if strings.TrimSpace(opts.PinnedOwnerPubHex) == "" {
			return fmt.Errorf("ilangcore: line %d: BRC-100 owner signature verification required on ::%s without PinnedOwnerPubHex", lineNum, blk.Kind)
		}
		if _, vErr := core.VerifyProvenanceBlockSignature(opts.PinnedOwnerPubHex, opts.provenanceSpace(), rawLine); vErr != nil {
			return fmt.Errorf("ilangcore: line %d: BRC-100 provenance verification failed on ::%s: %w", lineNum, blk.Kind, vErr)
		}
	}

	unit.BlockCount++
	switch blk.Kind {
	case "FACT":
		return compileFactBlock(lineNum, blk, kv, unit)
	case "STATE":
		return compileStateBlock(lineNum, blk, kv, unit)
	case "DECIDE":
		return compileDecideBlock(lineNum, blk, kv, unit)
	case "LESSON":
		return compileLessonBlock(blk, kv, bodyProse, unit)
	case "BOUNDARY":
		return compileBoundaryBlock(lineNum, blk, kv, opts, unit)
	case "EXCLUDE":
		return compileExcludeBlock(lineNum, blk, kv, unit)
	case "RULE":
		return compileClosedRuleBlock(lineNum, blk, kv, unit)
	case "POLICY":
		return compilePolicyBlock(lineNum, blk, kv, opts, unit)
	default:
		return nil
	}
}

// parseStrictClosedGroundAtom validates `::FACT{atom:...}` against a strict anti-injection whitelist:
// `pred(const1, const2, ...)` where `pred` is `^[a-z][a-z0-9_]{0,63}$` and each argument is strictly
// an int64 literal or a double-quoted string re-encoded via strconv.Quote (Trap 2).
func parseStrictClosedGroundAtom(raw string) (canonAtom, pred string, err error) {
	s := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if strings.Contains(s, ":-") || strings.Contains(s, "|>") || strings.Contains(s, ";") || strings.Contains(s, "\n") {
		return "", "", fmt.Errorf("clause injection token forbidden in ground atom %q", raw)
	}
	openIdx := strings.IndexByte(s, '(')
	if openIdx <= 0 || !strings.HasSuffix(s, ")") {
		return "", "", fmt.Errorf("malformed ground atom %q", raw)
	}
	pred = strings.TrimSpace(s[:openIdx])
	if !reStrictPredIdent.MatchString(pred) {
		return "", "", fmt.Errorf("invalid ground atom predicate %q", pred)
	}
	argsRaw := splitTopLevel(s[openIdx+1:len(s)-1], ',')
	if len(argsRaw) == 0 || len(argsRaw) > 8 {
		return "", "", fmt.Errorf("ground atom %q must have 1..8 constant arguments", raw)
	}
	canonArgs := make([]string, 0, len(argsRaw))
	for _, ar := range argsRaw {
		at := strings.TrimSpace(ar)
		if reStrictIntLiteral.MatchString(at) {
			if _, pErr := strconv.ParseInt(at, 10, 64); pErr != nil {
				return "", "", fmt.Errorf("integer overflow in atom %q", raw)
			}
			canonArgs = append(canonArgs, at)
			continue
		}
		if len(at) >= 2 && at[0] == '"' && at[len(at)-1] == '"' {
			uq, uErr := strconv.Unquote(at)
			if uErr != nil {
				return "", "", fmt.Errorf("invalid string literal %s in atom %q", at, raw)
			}
			canonArgs = append(canonArgs, strconv.Quote(uq))
			continue
		}
		return "", "", fmt.Errorf("non-constant or unquoted argument %q forbidden in ground atom %q", at, raw)
	}
	return fmt.Sprintf("%s(%s)", pred, strings.Join(canonArgs, ", ")), pred, nil
}

func compileFactBlock(lineNum int, blk *core.CanonicalProvenanceBlock, kv map[string]string, unit *CompiledUnit) error {
	if rawAtom := strings.TrimSpace(kv["atom"]); rawAtom != "" {
		canonAtom, pred, aErr := parseStrictClosedGroundAtom(rawAtom)
		if aErr != nil {
			return fmt.Errorf("ilangcore: line %d: %w", lineNum, aErr)
		}
		if isProhibitionPred(pred) {
			unit.GroundAtomsL0 = append(unit.GroundAtomsL0, canonAtom)
		} else {
			unit.GroundAtomsTiered = append(unit.GroundAtomsTiered, canonAtom)
		}
		return nil
	}

	subj := cleanEntityName(firstNonEmpty(kv["subject"], kv["entity"], blk.Entity))
	pred := sanitizeMangleIdent(firstNonEmpty(kv["predicate"], kv["pred"]), "")
	obj := strings.TrimSpace(firstNonEmpty(kv["object"], kv["val"], kv["value"]))
	keyField := strings.TrimSpace(kv["key"])

	if keyField != "" && obj != "" && pred == "" {
		if sPart, pPart, hasColon := strings.Cut(keyField, ":"); hasColon {
			if subj == "" {
				subj = strings.TrimSpace(pPart)
			}
			pred = sanitizeMangleIdent(sPart, "fact_kv")
		} else {
			if subj == "" {
				subj = "brain"
			}
			pred = sanitizeMangleIdent(keyField, "fact_kv")
		}
	}
	if pred == "" || obj == "" {
		for _, k := range blk.KeyOrder {
			kl := strings.ToLower(strings.TrimSpace(k))
			if reservedMetaKeys[kl] || kl == "subject" || kl == "entity" || kl == "predicate" || kl == "pred" || kl == "object" || kl == "value" || kl == "val" || kl == "key" {
				continue
			}
			if v := strings.TrimSpace(kv[k]); v != "" {
				pred = sanitizeMangleIdent(kl, "fact_kv")
				obj = v
				break
			}
		}
	}
	if subj == "" {
		subj = "brain"
	}
	if pred == "" || obj == "" {
		return fmt.Errorf("ilangcore: line %d: ::FACT requires key/value or subject/predicate/object (%s)", lineNum, blk.Raw)
	}
	if !reStrictPredIdent.MatchString(pred) {
		return fmt.Errorf("ilangcore: line %d: invalid predicate identifier %q", lineNum, pred)
	}

	if isProhibitionPred(pred) {
		unit.GroundAtomsL0 = append(unit.GroundAtomsL0, fmt.Sprintf("%s(%s)", pred, strconv.Quote(subj)))
		return nil
	}

	objType := sanitizeMangleIdent(kv["type"], "")
	if objType == "" {
		if _, err := strconv.ParseInt(obj, 10, 64); err == nil {
			objType = "number"
		} else {
			objType = "value"
		}
	}
	pol := "affirmative"
	if strings.EqualFold(strings.TrimSpace(kv["polarity"]), "negative") {
		pol = "negative"
	}

	var quals []core.AssertionQualifier
	if by := strings.TrimSpace(kv["by"]); by != "" {
		quals = append(quals, core.AssertionQualifier{Key: "by", Value: by})
	}
	if conf := strings.TrimSpace(kv["conf"]); conf != "" {
		quals = append(quals, core.AssertionQualifier{Key: "conf", Value: conf})
	}

	ca := core.CanonicalAssertion{
		Subject:    subj,
		Predicate:  pred,
		Object:     obj,
		ObjectType: objType,
		Polarity:   pol,
		Deontic:    strings.ToLower(strings.TrimSpace(kv["deontic"])),
		Qualifiers: quals,
	}
	unit.Assertions = append(unit.Assertions, ca)

	if intVal, iErr := strconv.ParseInt(obj, 10, 64); iErr == nil {
		epoch := int64(1)
		hasEpoch := false
		if epStr := strings.TrimSpace(kv["epoch"]); epStr != "" {
			ep, epErr := strconv.ParseInt(epStr, 10, 64)
			if epErr != nil || ep < 1 {
				return fmt.Errorf("ilangcore: line %d: invalid epoch %q in ::FACT", lineNum, epStr)
			}
			epoch = ep
			hasEpoch = true
		}
		revKey := keyField
		if revKey == "" && hasEpoch {
			revKey = pred + ":" + subj
		}
		if revKey != "" {
			unit.GroundAtomsTiered = append(unit.GroundAtomsTiered,
				fmt.Sprintf("asserted_fact(%s, %d, %d)", strconv.Quote(revKey), intVal, epoch))
		}
	}
	return nil
}

func compileStateBlock(lineNum int, blk *core.CanonicalProvenanceBlock, kv map[string]string, unit *CompiledUnit) error {
	subj := cleanEntityName(blk.Entity)
	if subj == "" {
		subj = cleanEntityName(kv["entity"])
	}
	if subj == "" {
		return fmt.Errorf("ilangcore: line %d: ::STATE requires leading @ENTITY (%s)", lineNum, blk.Raw)
	}
	emitted := 0
	for _, k := range blk.KeyOrder {
		kl := strings.ToLower(strings.TrimSpace(k))
		if reservedMetaKeys[kl] || kl == "entity" {
			continue
		}
		val := strings.TrimSpace(kv[k])
		if val == "" {
			continue
		}
		pred := sanitizeMangleIdent(kl, "state_attr")
		unit.Assertions = append(unit.Assertions, core.CanonicalAssertion{
			Subject:    subj,
			Predicate:  pred,
			Object:     val,
			ObjectType: "state",
			Polarity:   "affirmative",
		})
		unit.GroundAtomsTiered = append(unit.GroundAtomsTiered,
			fmt.Sprintf("entity_state(%s, %s, %s)", strconv.Quote(subj), strconv.Quote(pred), strconv.Quote(val)))
		emitted++
	}
	if emitted == 0 {
		return fmt.Errorf("ilangcore: line %d: ::STATE{@%s} contains no state attributes", lineNum, subj)
	}
	return nil
}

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
	unit.Assertions = append(unit.Assertions, core.CanonicalAssertion{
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
	unit.Assertions = append(unit.Assertions, core.CanonicalAssertion{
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
			baseConds = append(baseConds, fmt.Sprintf(`context_attr("door_name", %s)`, strconv.Quote(normDoor)))
			unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
				fmt.Sprintf(`forbid_door(Actor, %s) :- door_request(Actor, %s, _).`, strconv.Quote(normDoor), strconv.Quote(normDoor)))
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
		conds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("ilang_verb", %s)`, strconv.Quote(canonVerb)))
		conds = append(conds, targetConds...)
		unit.PolicyDAGRules = append(unit.PolicyDAGRules,
			fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(conds, ", ")))

		lbPremises := []string{fmt.Sprintf("verb_request(Actor, %s, Target)", strconv.Quote(canonVerb))}
		lbPremises = append(lbPremises, lawBookTargetConds...)
		unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
			fmt.Sprintf("forbid_verb(Actor, %s, Target) :- %s.", strconv.Quote(canonVerb), strings.Join(lbPremises, ", ")))

		if opts.EmitLegacyToolAliases && toolRaw == "" {
			if legacyTC := VerbToLegacyGateToolClass(canonVerb); legacyTC != "" {
				lConds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("gate_tool_class", %s)`, strconv.Quote(legacyTC)))
				lConds = append(lConds, targetConds...)
				unit.PolicyDAGRules = append(unit.PolicyDAGRules,
					fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(lConds, ", ")))
				tPremises := []string{fmt.Sprintf("tool_request(Actor, %s, Target)", strconv.Quote(legacyTC))}
				tPremises = append(tPremises, lawBookTargetConds...)
				unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
					fmt.Sprintf("forbid_tool(Actor, %s, Target) :- %s.", strconv.Quote(legacyTC), strings.Join(tPremises, ", ")))
			}
		}
		return nil
	}

	if toolRaw != "" {
		tc := sanitizeMangleIdent(toolRaw, "")
		if !reStrictPredIdent.MatchString(tc) {
			return fmt.Errorf("ilangcore: line %d: invalid tool class %q in ::BOUNDARY", lineNum, toolRaw)
		}
		conds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("gate_tool_class", %s)`, strconv.Quote(tc)))
		conds = append(conds, targetConds...)
		unit.PolicyDAGRules = append(unit.PolicyDAGRules,
			fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(conds, ", ")))

		tPremises := []string{fmt.Sprintf("tool_request(Actor, %s, Target)", strconv.Quote(tc))}
		tPremises = append(tPremises, lawBookTargetConds...)
		unit.LawBookRulesL0 = append(unit.LawBookRulesL0,
			fmt.Sprintf("forbid_tool(Actor, %s, Target) :- %s.", strconv.Quote(tc), strings.Join(tPremises, ", ")))

		canonVerb := MapToolActionToVerb(tc, kv["target_contains"])
		vConds := append(append([]string(nil), baseConds...), fmt.Sprintf(`context_attr("ilang_verb", %s)`, strconv.Quote(canonVerb)))
		vConds = append(vConds, targetConds...)
		unit.PolicyDAGRules = append(unit.PolicyDAGRules,
			fmt.Sprintf("forbid(P, %s, R) :- %s.", actionExpr, strings.Join(vConds, ", ")))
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
			unit.Assertions = append(unit.Assertions, core.CanonicalAssertion{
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
