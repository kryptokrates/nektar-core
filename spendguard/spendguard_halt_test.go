package spendguard

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSpendGuardEmergencyHaltAndDayCapEnvPrecedence covers C-13 & H-24:
// - CheckEmergencyHalt fails closed when KILL file or NEKTAR_EMERGENCY_HALT=1 is present.
// - Check refuses spend under KILL.
// - NEKTAR_MAX_SPEND_SATS_DAY takes precedence without being overwritten by legacy aliases.
func TestSpendGuardEmergencyHaltAndDayCapEnvPrecedence(t *testing.T) {
	dir := t.TempDir()
	killPath := filepath.Join(dir, "KILL")
	t.Setenv("NEKTAR_MAX_SPEND_SATS_DAY", "777")
	t.Setenv("NEKTAR_MAX_DAILY_SATS", "999999")
	t.Setenv("NEKTAR_EMERGENCY_HALT", "")

	g := NewSpendGuard(SpendGuardOpts{
		StatePath: filepath.Join(dir, "spend-guard.json"),
		KillPath:  killPath,
	})
	if g.maxSpendDay != 777 {
		t.Fatalf("expected NEKTAR_MAX_SPEND_SATS_DAY=777 to win over legacy alias, got %d", g.maxSpendDay)
	}
	if err := g.CheckEmergencyHalt(); err != nil {
		t.Fatalf("unexpected halt before KILL file: %v", err)
	}

	if err := os.WriteFile(killPath, []byte("halt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.CheckEmergencyHalt(); err == nil {
		t.Fatal("C-13 REGRESSION: CheckEmergencyHalt returned nil despite KILL file present")
	}
	if err := g.Check(1, 0); err == nil {
		t.Fatal("C-13 REGRESSION: SpendGuard.Check permitted spend despite KILL file")
	}

	_ = os.Remove(killPath)
	t.Setenv("NEKTAR_EMERGENCY_HALT", "1")
	if err := g.CheckEmergencyHalt(); err == nil {
		t.Fatal("C-13 REGRESSION: CheckEmergencyHalt returned nil despite NEKTAR_EMERGENCY_HALT=1")
	}
}
