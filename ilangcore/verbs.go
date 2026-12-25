package ilangcore

import "maps"

import "strings"

// VerbSpec describes one of the 88 canonical MIT iLang v5.0 verbs from dict.csv.
type VerbSpec struct {
	Symbol   string `json:"symbol"`          // 2-5 uppercase ASCII verb code (e.g. "WRIT", "READ", "RUN")
	Alias    string `json:"alias,omitempty"` // optional single-glyph math alias (e.g. "∂", "Σ", "Ω")
	Word     string `json:"word"`            // full English word (e.g. "WRITE", "DELETE")
	Category string `json:"category"`        // Data I/O | Transform | Analysis | Generation | Execute | Output | Structure | Meta | Batch
}

// CanonVerbs88 contains the exact 88 MIT iLang v5.0 verb definitions from ilang-dict v5.0 (dict.csv).
var CanonVerbs88 = [88]VerbSpec{
	{Symbol: "READ", Word: "READ", Category: "Data I/O"},
	{Symbol: "WRIT", Word: "WRITE", Category: "Data I/O"},
	{Symbol: "GET", Word: "GET", Category: "Data I/O"},
	{Symbol: "DEL", Word: "DELETE", Category: "Data I/O"},
	{Symbol: "LIST", Word: "LIST", Category: "Data I/O"},
	{Symbol: "COPY", Word: "COPY", Category: "Data I/O"},
	{Symbol: "MOVE", Word: "MOVE", Category: "Data I/O"},
	{Symbol: "STRM", Word: "STREAM", Category: "Data I/O"},
	{Symbol: "CACH", Word: "CACHE", Category: "Data I/O"},
	{Symbol: "SYNC", Word: "SYNC", Category: "Data I/O"},
	{Symbol: "SEND", Word: "SEND", Category: "Data I/O"},
	{Symbol: "RUN", Word: "RUN", Category: "Data I/O"},
	{Symbol: "FMT", Word: "FORMAT", Category: "Transform"},
	{Symbol: "CONV", Word: "CONVERT", Category: "Transform"},
	{Symbol: "SPLIT", Alias: "∂", Word: "SPLIT", Category: "Transform"},
	{Symbol: "MERGE", Alias: "Σ", Word: "MERGE", Category: "Transform"},
	{Symbol: "MAP", Alias: "λ", Word: "MAP", Category: "Transform"},
	{Symbol: "FILT", Alias: "φ", Word: "FILTER", Category: "Transform"},
	{Symbol: "SORT", Alias: "∇", Word: "SORT", Category: "Transform"},
	{Symbol: "DEDU", Word: "DEDUPE", Category: "Transform"},
	{Symbol: "FLAT", Word: "FLATTEN", Category: "Transform"},
	{Symbol: "NEST", Word: "NEST", Category: "Transform"},
	{Symbol: "CHNK", Word: "CHUNK", Category: "Transform"},
	{Symbol: "REDU", Word: "REDUCE", Category: "Transform"},
	{Symbol: "PIVT", Word: "PIVOT", Category: "Transform"},
	{Symbol: "TRNS", Word: "TRANSPOSE", Category: "Transform"},
	{Symbol: "ENCD", Word: "ENCODE", Category: "Transform"},
	{Symbol: "DECD", Word: "DECODE", Category: "Transform"},
	{Symbol: "HASH", Alias: "ξ", Word: "HASH", Category: "Transform"},
	{Symbol: "CMPR", Alias: "ζ", Word: "COMPRESS", Category: "Transform"},
	{Symbol: "EXPN", Word: "DECOMPRESS", Category: "Transform"},
	{Symbol: "XLAT", Alias: "θ", Word: "TRANSLATE", Category: "Transform"},
	{Symbol: "REWR", Word: "REWRITE", Category: "Transform"},
	{Symbol: "DIFF", Alias: "Δ", Word: "DIFF", Category: "Transform"},
	{Symbol: "SCAN", Word: "SCAN", Category: "Analysis"},
	{Symbol: "MTCH", Word: "MATCH", Category: "Analysis"},
	{Symbol: "CNT", Word: "COUNT", Category: "Analysis"},
	{Symbol: "STAT", Alias: "μ", Word: "STATS", Category: "Analysis"},
	{Symbol: "EVAL", Word: "EVALUATE", Category: "Analysis"},
	{Symbol: "SCOR", Word: "SCORE", Category: "Analysis"},
	{Symbol: "RANK", Word: "RANK", Category: "Analysis"},
	{Symbol: "TRND", Word: "TREND", Category: "Analysis"},
	{Symbol: "CORR", Word: "CORRELATE", Category: "Analysis"},
	{Symbol: "FRCS", Word: "FORECAST", Category: "Analysis"},
	{Symbol: "ANOM", Word: "ANOMALY", Category: "Analysis"},
	{Symbol: "SENT", Alias: "ψ", Word: "SENTIMENT", Category: "Analysis"},
	{Symbol: "CLST", Word: "CLUSTER", Category: "Analysis"},
	{Symbol: "BNCH", Word: "BENCHMARK", Category: "Analysis"},
	{Symbol: "AUDT", Word: "AUDIT", Category: "Analysis"},
	{Symbol: "VALD", Word: "VALIDATE", Category: "Analysis"},
	{Symbol: "CLSF", Word: "CLASSIFY", Category: "Analysis"},
	{Symbol: "CREA", Word: "CREATE", Category: "Generation"},
	{Symbol: "DRFT", Word: "DRAFT", Category: "Generation"},
	{Symbol: "EXPD", Word: "EXPAND", Category: "Generation"},
	{Symbol: "SHRT", Word: "SHORTEN", Category: "Generation"},
	{Symbol: "PARA", Word: "PARAPHRASE", Category: "Generation"},
	{Symbol: "STYL", Word: "STYLE", Category: "Generation"},
	{Symbol: "TMPL", Word: "TEMPLATE", Category: "Generation"},
	{Symbol: "FILL", Word: "FILL", Category: "Generation"},
	{Symbol: "EXTC", Word: "EXTRACT", Category: "Generation"},
	{Symbol: "GEN", Word: "GENERATE", Category: "Generation"},
	{Symbol: "PLAN", Word: "PLAN", Category: "Execute"},
	{Symbol: "DECI", Word: "DECIDE", Category: "Execute"},
	{Symbol: "CHEK", Word: "CHECK", Category: "Execute"},
	{Symbol: "FIX", Word: "FIX", Category: "Execute"},
	{Symbol: "DPLO", Word: "DEPLOY", Category: "Execute"},
	{Symbol: "SAVE", Word: "SAVE", Category: "Execute"},
	{Symbol: "REVW", Word: "REVIEW", Category: "Execute"},
	{Symbol: "LERN", Word: "LEARN", Category: "Execute"},
	{Symbol: "TEST", Word: "TEST", Category: "Execute"},
	{Symbol: "PARS", Word: "PARSE", Category: "Execute"},
	{Symbol: "LOOP", Word: "LOOP", Category: "Execute"},
	{Symbol: "WAIT", Word: "WAIT", Category: "Execute"},
	{Symbol: "OUT", Alias: "Ω", Word: "OUTPUT", Category: "Output"},
	{Symbol: "DISP", Word: "DISPLAY", Category: "Output"},
	{Symbol: "EXPT", Word: "EXPORT", Category: "Output"},
	{Symbol: "PRNT", Word: "PRINT", Category: "Output"},
	{Symbol: "LOG", Word: "LOG", Category: "Output"},
	{Symbol: "LINK", Word: "LINK", Category: "Structure"},
	{Symbol: "SET", Word: "SET", Category: "Structure"},
	{Symbol: "TAG", Word: "TAG", Category: "Structure"},
	{Symbol: "GRP", Word: "GROUP", Category: "Structure"},
	{Symbol: "EMBD", Word: "EMBED", Category: "Structure"},
	{Symbol: "HELP", Word: "HELP", Category: "Meta"},
	{Symbol: "DESC", Word: "DESCRIBE", Category: "Meta"},
	{Symbol: "INTR", Word: "INTROSPECT", Category: "Meta"},
	{Symbol: "NOOP", Word: "NOOP", Category: "Meta"},
	{Symbol: "BATC", Alias: "Π", Word: "BATCH", Category: "Batch"},
}

var (
	dictVerbLookup       = make(map[string]string, 200)
	governanceVerbLookup = make(map[string]string, 220)
)

func init() {
	for _, v := range CanonVerbs88 {
		dictVerbLookup[v.Symbol] = v.Symbol
		dictVerbLookup[v.Word] = v.Symbol
		if v.Alias != "" {
			dictVerbLookup[v.Alias] = v.Symbol
		}
		governanceVerbLookup[v.Symbol] = v.Symbol
		governanceVerbLookup[v.Word] = v.Symbol
		if v.Alias != "" {
			governanceVerbLookup[v.Alias] = v.Symbol
		}
	}
	// Glass-Wall governance & settlement verb extensions:
	maps.Copy(governanceVerbLookup, map[string]string{
		"EXEC":    "EXEC",
		"EXECUTE": "EXEC",
		"SHELL":   "EXEC",
		"PAY":     "PAY",
		"SPEND":   "PAY",
		"AUTH":    "AUTH",
		"UNLOCK":  "AUTH",
		"SEAL":    "SEAL",
		"UNSEAL":  "AUTH",
	})
}

// IsDictVerb reports whether token is one of the 88 canonical MIT iLang v5.0 verbs (by symbol, word, or glyph alias).
func IsDictVerb(token string) bool {
	_, ok := ResolveDictVerb(token)
	return ok
}

// ResolveDictVerb maps an iLang verb symbol, English word, or glyph alias to its canonical 2-5 letter symbol.
func ResolveDictVerb(token string) (string, bool) {
	t := strings.TrimSpace(token)
	if t == "" {
		return "", false
	}
	if sym, ok := dictVerbLookup[t]; ok {
		return sym, true
	}
	sym, ok := dictVerbLookup[strings.ToUpper(t)]
	return sym, ok
}

// ResolveGovernanceVerb resolves any of the 88 canonical iLang verbs OR Nektar's 4 Glass-Wall
// security verbs (EXEC, PAY, AUTH, SEAL) to its canonical uppercase verb token.
func ResolveGovernanceVerb(token string) (string, bool) {
	t := strings.TrimSpace(token)
	if t == "" {
		return "", false
	}
	if sym, ok := governanceVerbLookup[t]; ok {
		return sym, true
	}
	sym, ok := governanceVerbLookup[strings.ToUpper(t)]
	return sym, ok
}

// MapToolActionToVerb projects an agent harness tool name, HTTP method, vault operation, or door operation
// deterministically onto a canonical iLang governance verb.
func MapToolActionToVerb(rawToolOrClass, targetHint string) string {
	t := strings.ToLower(strings.TrimSpace(rawToolOrClass))
	switch t {
	case "shell", "bash", "run_shell_command", "exec", "terminal", "execute_code", "run", "command":
		cmd := strings.ToLower(strings.TrimSpace(targetHint))
		if strings.HasPrefix(cmd, "rm ") || strings.Contains(cmd, " rm -") || strings.HasPrefix(cmd, "del ") || strings.HasPrefix(cmd, "remove-item") {
			return "DEL"
		}
		if strings.HasPrefix(cmd, "curl ") || strings.HasPrefix(cmd, "wget ") || strings.HasPrefix(cmd, "invoke-webrequest") {
			return "SEND"
		}
		return "EXEC"
	case "file_write", "write", "write_file", "write_to_file", "edit", "edit_file", "multiedit",
		"strreplace", "str_replace", "str_replace_editor", "replace", "replace_file_content",
		"multi_replace_file_content", "apply_patch", "patch", "notebookedit", "writ", "save":
		return "WRIT"
	case "del", "delete", "delete_file", "remove_file", "rm", "unlink":
		return "DEL"
	case "file_read", "read", "read_file", "view_file", "grep", "glob", "search_files", "recall":
		return "READ"
	case "list", "list_dir", "ls":
		return "LIST"
	case "get", "http_get", "webfetch", "web_fetch", "websearch", "web_search", "browser_navigate":
		return "GET"
	case "network", "http", "http_post", "http_put", "http_delete", "http_request", "fetch", "curl", "send", "post", "put":
		return "SEND"
	case "pay", "spend", "vault_cosign", "cosign", "create_action", "brc105_pay":
		return "PAY"
	case "auth", "doors_unlock", "door_unlock", "unlock_door", "unseal", "clearance", "keyring":
		return "AUTH"
	case "seal", "doors_set", "lock_door", "encrypt":
		return "SEAL"
	case "deploy", "dplo", "publish":
		return "DPLO"
	default:
		if t == "mcp" || strings.HasPrefix(t, "mcp__") || strings.HasPrefix(t, "mcp:") || strings.HasPrefix(t, "mcp.") {
			return "EXEC"
		}
		if sym, ok := ResolveGovernanceVerb(rawToolOrClass); ok {
			return sym
		}
		return "EXEC"
	}
}

// VerbToLegacyGateToolClass maps a canonical governance verb to Nektar's legacy gate_tool_class
// ("shell" | "file_write" | "file_read" | "network") when a 1-to-1 legacy tool class exists,
// enabling dual-clause backward compatibility for older gate callers.
func VerbToLegacyGateToolClass(verb string) string {
	switch strings.ToUpper(strings.TrimSpace(verb)) {
	case "EXEC", "RUN":
		return "shell"
	case "WRIT", "SAVE":
		return "file_write"
	case "READ", "LIST":
		return "file_read"
	case "GET", "SEND":
		return "network"
	default:
		return ""
	}
}
