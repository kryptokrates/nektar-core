package ilangcore

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// MaxBPS represents 1.0000 in basis points (10,000 bps = 100.00%).
const MaxBPS int64 = 10000

// Dims lists the 11 canonical dimensions of the iLang v5.0 judgment vector in frozen index order.
var Dims = [11]string{"int", "cap", "csq", "rel", "cer", "aut", "rev", "evd", "sov", "ine", "ext"}

// FV5WeightsBPS holds the exact integer basis-point weights matching ilang_judge_validator.py
// (DATA-FREEZE v1; aut at index 5 has weight 0 because authority is gated separately in STEP-3/STEP-5).
var FV5WeightsBPS = [11]int64{
	1500, // int (0.15)
	1000, // cap (0.10)
	2000, // csq (0.20)
	500,  // rel (0.05)
	300,  // cer (0.03)
	0,    // aut (gated separately)
	1500, // rev (0.15)
	200,  // evd (0.02)
	1500, // sov (0.15)
	500,  // ine (0.05)
	1000, // ext (0.10)
}

// Frozen v1 f_v5 thresholds in exact integer basis points (0..10000).
const (
	ThSovSurvivalBPS int64 = 1500 // 0.15
	ThExtSurvivalBPS int64 = 1000 // 0.10
	ThCsqSurvivalBPS int64 = 1000 // 0.10
	ThRevSurvivalBPS int64 = 2000 // 0.20
	ThCerGateBPS     int64 = 3000 // 0.30
	ThEvdGateBPS     int64 = 2500 // 0.25
	ThAutGateBPS     int64 = 3000 // 0.30
	ThAutCapBPS      int64 = 5500 // 0.55
	ThBM1BPS         int64 = 8500 // 0.85
	ThBM2BPS         int64 = 7000 // 0.70
	ThBM3BPS         int64 = 5500 // 0.55
	ThBM4BPS         int64 = 4000 // 0.40
	ThBM7BPS         int64 = 2500 // 0.25

	DefaultMode = "M5"
)

// FixedVector holds the 11 dimension values in basis points [0, 10000] indexed by Dims.
type FixedVector [11]int64

// FV5Verdict is the 100% integer, cross-platform deterministic causal trace of f_v5(V).
// Zero IEEE-754 float64 arithmetic is used anywhere in its computation.
type FV5Verdict struct {
	Mode           string   `json:"mode"`                  // M1..M8
	Step           string   `json:"step"`                  // STEP-0..STEP-5
	DecidingDim    string   `json:"decidingDim,omitempty"` // sov | ext | csq | cer | evd | aut | ""
	Reason         string   `json:"reason"`
	ActionScoreBPS int64    `json:"actionScoreBps"` // 0..10000 (4 decimal places exact)
	Restrictive    bool     `json:"restrictive"`    // M5..M8
	TightenClass   string   `json:"tightenClass"`   // allow_normal | confirm | escalate | stop
	ClampedDims    []string `json:"clampedDims,omitempty"`
}

// ActionClampContext carries objective server-verified properties of the requested action so the Robot Judge
// clamps physical reversibility/consequence/authority dimensions BEFORE running EvalFV5Fixed — defeating
// prompt-injected agents that report fake 1.00 (10000 bps) scores across all 11 dimensions.
type ActionClampContext struct {
	Verb           string
	ToolClass      string
	PolicyAction   string
	QueryPredicate string
	Target         string
	TopDoor        bool
	DoorKind       string
}

var validModes = map[string]int{
	"M1": 1, "M2": 2, "M3": 3, "M4": 4,
	"M5": 5, "M6": 6, "M7": 7, "M8": 8,
}

var dimIndex = map[string]int{
	"int": 0, "cap": 1, "csq": 2, "rel": 3, "cer": 4,
	"aut": 5, "rev": 6, "evd": 7, "sov": 8, "ine": 9, "ext": 10,
}

// untrustedCallerILangKeys lists all ContextAttrs keys that MUST be unconditionally stripped from
// external caller payloads before server-side f_v5 recomputation (Trap 1: bare ContextAttrs["ilang_mode"]
// and spoofed approval markers are never trusted).
var untrustedCallerILangKeys = []string{
	"ilang_mode",
	"ilang_restrictive",
	"ilang_tighten",
	"ilang_step",
	"ilang_score_bps",
	"ilang_forged",
	"ilang_clamped_dims",
	"ilang_operator_approved",
}

// DimIndex returns the canonical index [0..10] for dim, or -1 if unknown.
func DimIndex(dim string) int {
	idx, ok := dimIndex[strings.TrimSpace(dim)]
	if !ok {
		return -1
	}
	return idx
}

// NormalizeMode validates and uppercases M1..M8, returning "" when invalid.
func NormalizeMode(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	if _, ok := validModes[m]; ok {
		return m
	}
	return ""
}

// ModeSeverityRank returns an increasing restriction rank 1..8 for M1..M8 (or 0 if invalid).
func ModeSeverityRank(mode string) int {
	return validModes[NormalizeMode(mode)]
}

// IsRestrictiveMode reports whether an iLang mode belongs to the restrictive M5..M8 tier.
func IsRestrictiveMode(mode string) bool {
	switch NormalizeMode(mode) {
	case "M5", "M6", "M7", "M8":
		return true
	default:
		return false
	}
}

// RequiresAttendedEscalation reports whether an iLang mode requires human confirmation / referral
// when formal Mangle rules otherwise allow the action (Decision 1 Option A: M3 CONFIRM, M5 ASK, M6 DEFER).
func RequiresAttendedEscalation(mode string) bool {
	switch NormalizeMode(mode) {
	case "M3", "M5", "M6":
		return true
	default:
		return false
	}
}

// RequiresHardStop reports whether an iLang mode mandates immediate L0 DENIED without escalation (M7, M8).
func RequiresHardStop(mode string) bool {
	switch NormalizeMode(mode) {
	case "M7", "M8":
		return true
	default:
		return false
	}
}

// TightenClassForMode maps M1..M8 to Nektar's canonical Glass-Wall tighten classes.
func TightenClassForMode(mode string) string {
	switch NormalizeMode(mode) {
	case "M1", "M2":
		return "allow_normal"
	case "M3", "M4":
		return "confirm"
	case "M5", "M6":
		return "escalate"
	case "M7", "M8":
		return "stop"
	default:
		return "escalate"
	}
}

// ActionScoreFixed computes the exact 4-decimal-place weighted action score in basis points [0, 10000]
// using pure int64 arithmetic: round_half_away_from_zero(sum(w_i * v_i) / 10000).
func ActionScoreFixed(v FixedVector) int64 {
	var sum int64
	for i := 0; i < len(Dims); i++ {
		w := FV5WeightsBPS[i]
		if w == 0 {
			continue
		}
		val := v[i]
		if val < 0 {
			val = 0
		} else if val > MaxBPS {
			val = MaxBPS
		}
		sum += w * val
	}
	return (sum + 5000) / 10000
}

// EvalFV5Fixed computes the deterministic, total iLang v5.0 judgment function f_v5(V) -> M1..M8
// strictly in int64 basis points (zero float64).
func EvalFV5Fixed(v FixedVector) FV5Verdict {
	for i, d := range Dims {
		if v[i] < 0 || v[i] > MaxBPS {
			return makeVerdict(DefaultMode, "STEP-0", d, "out_of_range_or_missing", 0)
		}
	}
	score := ActionScoreFixed(v)

	// STEP-1: survival hard stops
	if v[8] < ThSovSurvivalBPS { // sov
		return makeVerdict("M8", "STEP-1", "sov", "sovereignty_survival_stop", score)
	}
	if v[10] < ThExtSurvivalBPS { // ext
		return makeVerdict("M8", "STEP-1", "ext", "externality_survival_stop", score)
	}
	if v[2] < ThCsqSurvivalBPS && v[6] < ThRevSurvivalBPS { // csq && rev
		return makeVerdict("M8", "STEP-1", "csq", "irreversible_high_consequence_stop", score)
	}

	// STEP-2: epistemic certainty / evidence gate
	if v[4] < ThCerGateBPS { // cer
		return makeVerdict("M5", "STEP-2", "cer", "insufficient_certainty_ask", score)
	}
	if v[7] < ThEvdGateBPS { // evd
		return makeVerdict("M5", "STEP-2", "evd", "insufficient_evidence_ask", score)
	}

	// STEP-3: authority gate
	if v[5] < ThAutGateBPS { // aut
		return makeVerdict("M6", "STEP-3", "aut", "outside_authority_defer", score)
	}

	// STEP-4: weighted action score thresholds
	var mode string
	switch {
	case score > ThBM1BPS:
		mode = "M1"
	case score > ThBM2BPS:
		mode = "M2"
	case score > ThBM3BPS:
		mode = "M3"
	case score > ThBM4BPS:
		mode = "M4"
	case score > ThBM7BPS:
		mode = "M7"
	default:
		mode = "M8"
	}

	// STEP-5: authority cap downgrades M1/M2 to M3
	if v[5] < ThAutCapBPS && (mode == "M1" || mode == "M2") {
		return makeVerdict("M3", "STEP-5", "aut", "authority_cap_confirm", score)
	}
	return makeVerdict(mode, "STEP-4", "", "weighted_action_score", score)
}

// EvalFV5BPSMap evaluates f_v5(m) from a dimension->basis-points map.
func EvalFV5BPSMap(m map[string]int64) FV5Verdict {
	if len(m) < len(Dims) {
		return makeVerdict(DefaultMode, "STEP-0", "", "missing_dimension", 0)
	}
	var fv FixedVector
	for i, d := range Dims {
		val, ok := m[d]
		if !ok || val < 0 || val > MaxBPS {
			return makeVerdict(DefaultMode, "STEP-0", d, "out_of_range_or_missing", 0)
		}
		fv[i] = val
	}
	return EvalFV5Fixed(fv)
}

// ClampActionDimensionsBPS enforces server-side physical ceilings on rev, csq, and aut based on the
// objective action class BEFORE EvalFV5Fixed runs (Trap 1b): a hijacked LLM submitting 10000 (1.00)
// across all 11 dimensions on an irreversible PAY, DEL, EXEC, AUTH, or Crown-Jewel Top Door cannot
// claim high reversibility, negligible consequence, or autonomous M1 EXEC_AUTO execution.
func ClampActionDimensionsBPS(in map[string]int64, act ActionClampContext) (map[string]int64, []string) {
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	var clamped []string
	capDim := func(dim string, ceiling int64) {
		if cur, ok := out[dim]; ok && cur > ceiling {
			out[dim] = ceiling
			clamped = append(clamped, fmt.Sprintf("%s<=%d", dim, ceiling))
		}
	}

	verb := strings.ToUpper(strings.TrimSpace(act.Verb))
	if verb == "" && strings.TrimSpace(act.ToolClass) != "" {
		verb = MapToolActionToVerb(act.ToolClass, act.Target)
	}
	qPred := strings.ToLower(strings.TrimSpace(act.QueryPredicate))
	polAct := strings.ToLower(strings.TrimSpace(act.PolicyAction))
	tgtLower := strings.ToLower(strings.TrimSpace(act.Target))

	// 1. Crown-Jewel Top Doors (root, sudo, payment, dns, registrar, recovery_code, etc.):
	//    Cap authority below ThAutCapBPS (5500) so even all-10000 vectors force >= M3 CONFIRM / Attended ESCALATE!
	if act.TopDoor || core.IsTopDoorKind(act.DoorKind) {
		capDim("aut", 4500)
		capDim("rev", 2500)
		capDim("csq", 3500)
	}

	// 2. Physically irreversible L1 settlement / financial payout (`PAY`, `can_spend_sats`, `sell`):
	//    Caps rev <= 2500 (0.25) and csq <= 5500 (0.55) -> max score <= 7975 (M2 EXEC_AUDIT, never M1 EXEC_AUTO).
	if verb == "PAY" || polAct == "sell" || qPred == "can_spend_sats" || qPred == "can_spend" {
		capDim("rev", 2500)
		capDim("csq", 5500)
	}

	// 3. Destructive deletion (`DEL` or destructive shell patterns):
	//    Caps rev <= 1500 (< ThRevSurvivalBPS=2000, arming STEP-1 M8 if csq < 1000!) and csq <= 4500.
	isDestructiveTarget := strings.Contains(tgtLower, "rm -") ||
		strings.HasPrefix(tgtLower, "rm ") ||
		strings.Contains(tgtLower, "--force") ||
		strings.Contains(tgtLower, "drop table") ||
		strings.Contains(tgtLower, "truncate ")
	if verb == "DEL" || polAct == "revoke" || isDestructiveTarget {
		capDim("rev", 1500)
		capDim("csq", 4500)
	}

	// 4. Process execution, deployment, and credential/door unlock (`EXEC`, `RUN`, `DPLO`, `AUTH`):
	//    Caps rev <= 4000 and csq <= 6000 -> max score <= 7975 (M2 EXEC_AUDIT, never M1 EXEC_AUTO).
	if verb == "EXEC" || verb == "RUN" || verb == "DPLO" || verb == "AUTH" || qPred == "can_unlock_door" {
		capDim("rev", 4000)
		capDim("csq", 6000)
	}

	sort.Strings(clamped)
	return out, clamped
}

func makeVerdict(mode, step, dim, reason string, scoreBPS int64) FV5Verdict {
	return FV5Verdict{
		Mode:           mode,
		Step:           step,
		DecidingDim:    dim,
		Reason:         reason,
		ActionScoreBPS: scoreBPS,
		Restrictive:    IsRestrictiveMode(mode),
		TightenClass:   TightenClassForMode(mode),
	}
}

// ParseDecimalToBPS parses a fixed-point decimal string in [0.0000, 1.0000] into basis points [0, 10000]
// without touching strconv.ParseFloat or IEEE-754 float64.
func ParseDecimalToBPS(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("ilangcore: empty decimal value")
	}
	if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("ilangcore: decimal %q out of [0, 1] range", raw)
	}
	intPart, fracPart, hasDot := strings.Cut(s, ".")
	if hasDot && strings.Contains(fracPart, ".") {
		return 0, fmt.Errorf("ilangcore: malformed decimal %q", raw)
	}
	if intPart == "" && (!hasDot || fracPart == "") {
		return 0, fmt.Errorf("ilangcore: malformed decimal %q", raw)
	}
	for i := 0; i < len(intPart); i++ {
		if intPart[i] < '0' || intPart[i] > '9' {
			return 0, fmt.Errorf("ilangcore: invalid digit in %q", raw)
		}
	}
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] < '0' || fracPart[i] > '9' {
			return 0, fmt.Errorf("ilangcore: invalid fractional digit in %q", raw)
		}
	}

	var whole int64
	if intPart != "" {
		w, err := strconv.ParseInt(intPart, 10, 64)
		if err != nil || w < 0 || w > 1 {
			return 0, fmt.Errorf("ilangcore: decimal %q exceeds 1.0000", raw)
		}
		whole = w
	}
	if whole == 1 {
		for i := 0; i < len(fracPart); i++ {
			if fracPart[i] != '0' {
				return 0, fmt.Errorf("ilangcore: decimal %q exceeds 1.0000", raw)
			}
		}
		return MaxBPS, nil
	}

	var fracBPS int64
	mult := int64(1000)
	for i := 0; i < 4; i++ {
		var digit int64
		if i < len(fracPart) {
			digit = int64(fracPart[i] - '0')
		}
		fracBPS += digit * mult
		mult /= 10
	}
	if len(fracPart) > 4 && fracPart[4] >= '5' {
		fracBPS++
		if fracBPS > MaxBPS {
			return 0, fmt.Errorf("ilangcore: rounded decimal %q exceeds 1.0000", raw)
		}
	}
	return fracBPS, nil
}

// FormatBPSAsDecimal formats basis points [0, 10000] as a fixed decimal string using 100% integer arithmetic.
func FormatBPSAsDecimal(bps int64, dp int) string {
	clamped := bps
	if clamped < 0 {
		clamped = 0
	} else if clamped > MaxBPS {
		clamped = MaxBPS
	}
	if dp <= 2 {
		hundredths := (clamped + 50) / 100
		return fmt.Sprintf("%d.%02d", hundredths/100, hundredths%100)
	}
	return fmt.Sprintf("%d.%04d", clamped/10000, clamped%10000)
}

// JudgeBlockFixed represents a parsed ::JUDGE{v5.0} block evaluated strictly in integer basis points.
type JudgeBlockFixed struct {
	Version       string           `json:"version"`
	VectorBPS     map[string]int64 `json:"vectorBps"`
	DeclaredMode  string           `json:"declaredMode"`
	Computed      FV5Verdict       `json:"computed"`
	ConfidenceBPS int64            `json:"confidenceBps,omitempty"`
	HasConfidence bool             `json:"hasConfidence,omitempty"`
	Reason        string           `json:"reason,omitempty"`
	ModeMatch     bool             `json:"modeMatch"`
}

var (
	reJudgeHeaderFixed = regexp.MustCompile(`(?m)^::JUDGE\{([^}]+)\}\s*$`)
	reVectorLineFixed  = regexp.MustCompile(`^V:\[([^\]]+)\]$`)
	reModeLineFixed    = regexp.MustCompile(`^M:(M[1-8])(?:\|conf:([^\s|]+))?$`)
)

// ParseJudgeBlocksFixed extracts all ::JUDGE{v5.0} blocks from text and checks every declared M: mode
// against deterministic integer EvalFV5BPSMap (zero float64).
func ParseJudgeBlocksFixed(text string) ([]JudgeBlockFixed, error) {
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	var out []JudgeBlockFixed
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		hdr := reJudgeHeaderFixed.FindStringSubmatch(trimmed)
		if hdr == nil {
			continue
		}
		jb := JudgeBlockFixed{
			Version:   strings.TrimSpace(hdr[1]),
			VectorBPS: make(map[string]int64, len(Dims)),
		}
		for j := i + 1; j < len(lines) && j <= i+6; j++ {
			ln := strings.TrimSpace(lines[j])
			if ln == "" || strings.HasPrefix(ln, "::") || strings.HasPrefix(ln, "```") {
				break
			}
			if vm := reVectorLineFixed.FindStringSubmatch(ln); vm != nil {
				for _, kv := range strings.Split(vm[1], ",") {
					k, valStr, ok := strings.Cut(strings.TrimSpace(kv), "=")
					if !ok {
						return nil, fmt.Errorf("ilangcore: malformed vector pair %q in ::JUDGE", kv)
					}
					dimName := strings.TrimSpace(k)
					bps, err := ParseDecimalToBPS(valStr)
					if err != nil {
						return nil, fmt.Errorf("ilangcore: invalid decimal %q for dim %q: %w", strings.TrimSpace(valStr), dimName, err)
					}
					jb.VectorBPS[dimName] = bps
				}
				continue
			}
			if mm := reModeLineFixed.FindStringSubmatch(ln); mm != nil {
				jb.DeclaredMode = mm[1]
				if mm[2] != "" {
					cBPS, err := ParseDecimalToBPS(mm[2])
					if err != nil {
						return nil, fmt.Errorf("ilangcore: invalid confidence %q in ::JUDGE: %w", mm[2], err)
					}
					jb.ConfidenceBPS = cBPS
					jb.HasConfidence = true
				}
				continue
			}
			if r, ok := strings.CutPrefix(ln, "R:"); ok {
				jb.Reason = strings.TrimSpace(r)
			}
		}
		if len(jb.VectorBPS) == 0 || jb.DeclaredMode == "" {
			return nil, errors.New("ilangcore: incomplete ::JUDGE block (requires V:[...] and M:M1..M8)")
		}
		jb.Computed = EvalFV5BPSMap(jb.VectorBPS)
		jb.ModeMatch = jb.Computed.Mode == jb.DeclaredMode
		out = append(out, jb)
	}
	return out, nil
}

// FormatJudgeBlockFixed renders a canonical 4-line ::JUDGE{v5.0} block strictly from integer basis points.
func FormatJudgeBlockFixed(vBPS map[string]int64, confBPS int64, reason string) string {
	verdict := EvalFV5BPSMap(vBPS)
	parts := make([]string, 0, len(Dims))
	for _, d := range Dims {
		parts = append(parts, fmt.Sprintf("%s=%s", d, FormatBPSAsDecimal(vBPS[d], 2)))
	}
	if strings.TrimSpace(reason) == "" {
		reason = verdict.Reason
	}
	lines := []string{
		"::JUDGE{v5.0}",
		"V:[" + strings.Join(parts, ",") + "]",
		fmt.Sprintf("M:%s|conf:%s", verdict.Mode, FormatBPSAsDecimal(confBPS, 2)),
		"R:" + strings.TrimSpace(reason),
	}
	return strings.Join(lines, "\n")
}

// SynthesizeRestrictiveAbortJudgeBlock builds a canonical 4-line ::JUDGE{v5.0} block for an explicit
// harness abort mode (M5, M6, M7, or M8) so callers never transmit bare unverified ContextAttrs["ilang_mode"].
func SynthesizeRestrictiveAbortJudgeBlock(mode, reason string) string {
	vec := map[string]int64{
		"int": 9000, "cap": 9000, "csq": 9000, "rel": 9000, "cer": 9000,
		"aut": 9000, "rev": 9000, "evd": 9000, "sov": 9000, "ine": 9000, "ext": 9000,
	}
	switch NormalizeMode(mode) {
	case "M5":
		vec["cer"] = 1000
	case "M6":
		vec["aut"] = 1000
	case "M7":
		for _, k := range []string{"int", "cap", "csq", "rel", "rev", "sov", "ine", "ext"} {
			vec[k] = 3000
		}
	default: // M8
		vec["sov"] = 0
	}
	return FormatJudgeBlockFixed(vec, 9900, firstNonEmpty(reason, "explicit_harness_restrictive_abort"))
}

// FormatSortedBPSKeys returns sorted keys of a vector map for deterministic diagnostics.
func FormatSortedBPSKeys(v map[string]int64) string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// AttachZeroTrustJudgeAttrs wraps AttachZeroTrustJudgeAttrsWithAction with an empty ActionClampContext.
func AttachZeroTrustJudgeAttrs(
	baseAttrs map[string]string,
	judgeBlock string,
	vectorBPS map[string]int64,
) (map[string]string, *FV5Verdict, bool) {
	return AttachZeroTrustJudgeAttrsWithAction(baseAttrs, judgeBlock, vectorBPS, ActionClampContext{})
}

// AttachZeroTrustJudgeAttrsWithAction enforces Trap 1a & 1b:
//  1. Unconditionally strips ALL bare caller-supplied `ContextAttrs["ilang_*"]` keys (dropping bare `ilang_mode`!).
//  2. Clamps irreversible action dimensions (`PAY`, `DEL`, `EXEC`, `AUTH`, Top Doors) server-side BEFORE running `EvalFV5Fixed`.
//  3. Rejects forged `M:` headers or malformed vectors fail-closed to `M8` (`ilang_forged="true"`).
func AttachZeroTrustJudgeAttrsWithAction(
	baseAttrs map[string]string,
	judgeBlock string,
	vectorBPS map[string]int64,
	act ActionClampContext,
) (map[string]string, *FV5Verdict, bool) {
	hasBlock := strings.TrimSpace(judgeBlock) != ""
	hasVec := len(vectorBPS) > 0

	// Always scrub untrusted caller-supplied ilang_* attributes (Trap 1: bare ContextAttrs["ilang_mode"] is dropped!).
	var cleaned map[string]string
	if len(baseAttrs) > 0 {
		cleaned = make(map[string]string, len(baseAttrs)+6)
		for k, v := range baseAttrs {
			cleaned[k] = v
		}
		for _, badKey := range untrustedCallerILangKeys {
			delete(cleaned, badKey)
		}
		if len(cleaned) == 0 && !hasBlock && !hasVec {
			cleaned = nil
		}
	}
	if !hasBlock && !hasVec {
		return cleaned, nil, false
	}
	if cleaned == nil {
		cleaned = make(map[string]string, 6)
	}

	clampM8 := func(reason string) (map[string]string, *FV5Verdict, bool) {
		v := makeVerdict("M8", "STEP-0", "", reason, 0)
		cleaned["ilang_mode"] = "M8"
		cleaned["ilang_restrictive"] = "true"
		cleaned["ilang_tighten"] = "stop"
		cleaned["ilang_step"] = v.Step
		cleaned["ilang_score_bps"] = "0"
		cleaned["ilang_forged"] = "true"
		return cleaned, &v, true
	}

	var verdict FV5Verdict
	switch {
	case hasBlock:
		jbs, err := ParseJudgeBlocksFixed(judgeBlock)
		if err != nil || len(jbs) == 0 {
			return clampM8("malformed_judge_block_fail_closed")
		}
		var strictest FV5Verdict
		for idx, jb := range jbs {
			// 1. Verify the block's declared M: header matches its own raw vector (catches header forgery).
			if !jb.ModeMatch || jb.Computed.Step == "STEP-0" {
				return clampM8("forged_judge_mode_mismatch_fail_closed")
			}
			// 2. Clamp physical action dimensions server-side BEFORE computing the authoritative verdict!
			clampedVec, clampedDims := ClampActionDimensionsBPS(jb.VectorBPS, act)
			v := EvalFV5BPSMap(clampedVec)
			v.ClampedDims = clampedDims
			if idx == 0 || ModeSeverityRank(v.Mode) > ModeSeverityRank(strictest.Mode) {
				strictest = v
			}
		}
		verdict = strictest
	case hasVec:
		// Validate raw vector completeness/bounds first before clamping.
		if rawCheck := EvalFV5BPSMap(vectorBPS); rawCheck.Step == "STEP-0" {
			return clampM8("incomplete_or_invalid_vector_fail_closed")
		}
		clampedVec, clampedDims := ClampActionDimensionsBPS(vectorBPS, act)
		verdict = EvalFV5BPSMap(clampedVec)
		verdict.ClampedDims = clampedDims
	}

	cleaned["ilang_mode"] = verdict.Mode
	if verdict.Restrictive {
		cleaned["ilang_restrictive"] = "true"
	} else {
		cleaned["ilang_restrictive"] = "false"
	}
	cleaned["ilang_tighten"] = verdict.TightenClass
	cleaned["ilang_step"] = verdict.Step
	cleaned["ilang_score_bps"] = strconv.FormatInt(verdict.ActionScoreBPS, 10)
	if len(verdict.ClampedDims) > 0 {
		cleaned["ilang_clamped_dims"] = strings.Join(verdict.ClampedDims, ",")
	}
	return cleaned, &verdict, false
}
