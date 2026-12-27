package epistemic

import (
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

func TestResolveEpistemic_CanonicalArXiv250613246Mapping(t *testing.T) {
	// 1. Signed Provenance.Modality binds into HDP and survives round-trip serialization.
	provBytes := core.SerializeProvenance(core.Provenance{
		Source:   "mcp:claude",
		Modality: EpistemicModality(StratumAgent),
	})
	parsed, err := core.ParseProvenance(provBytes)
	if err != nil {
		t.Fatalf("ParseProvenance: %v", err)
	}
	if got, ok := ExtractEpistemicModality(parsed.Modality); !ok || got != StratumAgent {
		t.Fatalf("expected signed modality=%q, got ok=%v %q", StratumAgent, ok, got)
	}

	// Changing Modality MUST change HDP (proving cryptographic binding).
	data := []byte("Section 8: Liability capped at 1M EUR")
	hdpAgent := core.ComputeHDPV2(data, core.Provenance{
		Source:   "mcp:claude",
		Modality: EpistemicModality(StratumAgent),
	})
	hdpPrimary := core.ComputeHDPV2(data, core.Provenance{
		Source:   "mcp:claude",
		Modality: EpistemicModality(StratumPrimary),
	})
	if core.ToHex(hdpAgent) == core.ToHex(hdpPrimary) {
		t.Fatal("HDP collision across distinct epistemic modalities")
	}

	// 2. Foreign MemoryPacket (Tainted=true) can NEVER escalate to local Primary even if sender Source="owner".
	if st, basis := Resolve(Input{
		Modality: EpistemicModality(StratumPrimary),
		Author:   "owner",
		Tainted:  true,
	}); st != StratumVerified || basis != BasisGrounded {
		t.Fatalf("expected foreign tainted packet capped at verified/grounded, got %q/%q", st, basis)
	}

	// 3. AI work_proof / ruled_out resolves to Verified (never misclassified as Primary owner_asserted).
	if st, basis := Resolve(Input{
		Author:    "mcp:claude",
		NoteClass: "work_proof",
	}); st != StratumVerified || basis != BasisGrounded {
		t.Fatalf("expected AI work_proof -> verified/grounded, got %q/%q", st, basis)
	}

	// 4. Local atomic file ingest ("import:file" / "ingest") is Primary, whereas generic external "import" is untrusted.
	if !IsLocalPrimaryAuthor("import:file") || !IsLocalPrimaryAuthor("ingest") || !IsLocalPrimaryAuthor("file:SPEC.md") {
		t.Fatal("expected import:file, file:*, and ingest to be recognized as local Primary authors")
	}
	if IsLocalPrimaryAuthor("import") || IsLocalPrimaryAuthor("import:web") || IsLocalPrimaryAuthor("mcp:claude") {
		t.Fatal("untrusted import or AI client must NEVER be classified as local Primary author")
	}

	// 5. NormalizeStratum & StratumDisplayLabel unify Primary / Verified / Unverified across wire & UI.
	for _, alias := range []string{"unverified", "agent", "ai", "agent_notes"} {
		norm, nErr := NormalizeStratum(alias)
		if nErr != nil || norm != StratumAgent {
			t.Fatalf("NormalizeStratum(%q) = %q, %v; want %q", alias, norm, nErr, StratumAgent)
		}
		if lbl := StratumDisplayLabel(norm); lbl != "Unverified" {
			t.Fatalf("StratumDisplayLabel(%q) = %q; want Unverified", norm, lbl)
		}
	}
}
