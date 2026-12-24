package ilangcore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/kryptokrates/nektar-core/core"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/protocol"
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
	CompilerVersion   string                        `json:"compilerVersion"`
	SourceSHA256      string                        `json:"sourceSha256"`
	CompiledMGSHA256  string                        `json:"compiledMgSha256"`
	Assertions        []protocol.CanonicalAssertion `json:"assertions,omitempty"`
	GroundAtomsL0     []string                      `json:"groundAtomsL0,omitempty"`
	GroundAtomsTiered []string                      `json:"groundAtomsTiered,omitempty"`
	LawBookRulesL0    []string                      `json:"lawBookRulesL0,omitempty"`
	LawBookRulesTier  []string                      `json:"lawBookRulesTier,omitempty"`
	PolicyDAGRules    []string                      `json:"policyDagRules,omitempty"`
	JudgeBlocks       []JudgeBlockFixed             `json:"judgeBlocks,omitempty"`
	Warnings          []string                      `json:"warnings,omitempty"`
	BlockCount        int                           `json:"blockCount"`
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

// AllLawBookRules returns the deduplicated list of L0 and tiered Rules Mangle Horn clauses.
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
// into typed CanonicalAssertions, ground Mangle atoms, stratified Rules Horn clauses, and L0 PolicyDAG rules.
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
		unit.Assertions[idx] = protocol.NormalizeAssertion(unit.Assertions[idx])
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

	var quals []protocol.AssertionQualifier
	if by := strings.TrimSpace(kv["by"]); by != "" {
		quals = append(quals, protocol.AssertionQualifier{Key: "by", Value: by})
	}
	if conf := strings.TrimSpace(kv["conf"]); conf != "" {
		quals = append(quals, protocol.AssertionQualifier{Key: "conf", Value: conf})
	}

	ca := protocol.CanonicalAssertion{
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
		unit.Assertions = append(unit.Assertions, protocol.CanonicalAssertion{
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
