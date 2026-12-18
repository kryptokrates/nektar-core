package ilangcore

import (
	"testing"
)

func FuzzCompileILangUnit(f *testing.F) {
	f.Add("::FACT[L25|finance] budget_cap(\"alpencloud\", 50000)")
	f.Add("::RULE[L0|finance] forbid_payment(V) :- sanctioned_vendor(V).")
	f.Add("::BOUNDARY[L0|safety] Never leak private keys")
	f.Add("# Plain markdown\nNo iLang here.")
	f.Add("::RULE[L25] bad(X) :- unknown_evil(X), 1 <= ;")
	f.Fuzz(func(t *testing.T, src string) {
		_ = LooksLikeILangSource(src)
		unit, err := CompileILangUnit(src, CompileOptions{})
		if err != nil || unit == nil {
			return
		}
		_ = unit.CanonicalMangleBytecode()
	})
}

func FuzzParseDecimalToBPS(f *testing.F) {
	f.Add("0.0000")
	f.Add("1.0000")
	f.Add("0.7525")
	f.Add("+0.5")
	f.Add("-0.1")
	f.Add("1.0001")
	f.Add("1.2.3")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		bps, err := ParseDecimalToBPS(raw)
		if err != nil {
			return
		}
		if bps < 0 || bps > 10000 {
			t.Fatalf("ParseDecimalToBPS(%q) returned out-of-range bps=%d", raw, bps)
		}
	})
}
