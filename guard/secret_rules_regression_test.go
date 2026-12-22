package guard

import "testing"

// TestScrubBlocksNektarDoorAndSyncTokens verifies H-10:
// nktd1.* Secret Door credentials and nektarsync1.* multi-device pairing tokens MUST be
// blocked fail-closed by guard.Scrub so they can never leak into public Brain-Packs or exports.
func TestScrubBlocksNektarDoorAndSyncTokens(t *testing.T) {
	doorTok := "nktd" + "1.eyJ2ZXJzaW9uIjoxLCJrZXkiOiJhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODkifQ"
	syncTok := "nektarsync" + "1.eyJncm91cCI6ImFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OSJ9"

	for name, sample := range map[string]string{
		"door-credential": "use door token " + doorTok + " for staging",
		"sync-pairing":    "pair device with " + syncTok,
	} {
		res := Scrub(sample)
		if res.Verdict != ScrubBlocked {
			t.Fatalf("H-10 REGRESSION: Scrub(%s) returned verdict=%q (want %q), blocked=%v", name, res.Verdict, ScrubBlocked, res.BlockedRules)
		}
	}
}
