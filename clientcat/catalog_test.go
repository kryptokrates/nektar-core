package clientcat

import "testing"

func TestCatalogCanonicalSpecsAliasesAndACP(t *testing.T) {
	specs := All()
	if len(specs) != 20 {
		t.Fatalf("expected 20 canonical specs, got %d", len(specs))
	}
	seen := make(map[string]bool, len(specs))
	for _, sp := range specs {
		if sp.ID == "" || sp.Label == "" || sp.Layer == "" || sp.ConfigKind == "" {
			t.Fatalf("incomplete spec: %+v", sp)
		}
		if seen[sp.ID] {
			t.Fatalf("duplicate client ID %q", sp.ID)
		}
		seen[sp.ID] = true
	}

	if got := NormalizeID("AGY"); got != "antigravity" {
		t.Fatalf("NormalizeID(AGY)=%q, want antigravity", got)
	}
	if got := NormalizeID("claude-code"); got != "claude" {
		t.Fatalf("NormalizeID(claude-code)=%q, want claude", got)
	}

	bin, args, ok := ACPCommand("antigravity")
	if !ok || bin != "agy" || len(args) != 1 || args[0] != "acp" {
		t.Fatalf("unexpected antigravity ACPCommand: ok=%v bin=%q args=%v", ok, bin, args)
	}
	bin, args, ok = ACPCommand("devin")
	if !ok || bin != "devin" || len(args) != 1 || args[0] != "acp" {
		t.Fatalf("unexpected devin ACPCommand: ok=%v bin=%q args=%v", ok, bin, args)
	}
	bin, args, ok = ACPCommand("kiro-cli")
	if !ok || bin != "kiro-cli" || len(args) != 2 || args[0] != "acp" {
		t.Fatalf("unexpected kiro ACPCommand: ok=%v bin=%q args=%v", ok, bin, args)
	}
	if _, _, ok := ACPCommand("claude-desktop"); ok {
		t.Fatalf("expected claude-desktop not to report ACP command")
	}
}
