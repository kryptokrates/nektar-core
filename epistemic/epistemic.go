package epistemic

import (
	"errors"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// Canonical epistemic modality & strata inside the Dual-Class Merkle Automaton (arXiv:2506.13246v1 §§3–9, 15–17).
//
// Every record in a Space belongs to one of two RecordClasses (core/record_class.go):
//  1. RecordClassTrace ("trace"): Merkle Automaton execution transitions (CanonicalTransition, 0x02 leaf).
//     Never treated as declarative truth, never returned by Recall, never exported in MemoryPackets.
//  2. RecordClassFragment ("fragment"): Append-Only Knowledge DAG vertices K_i = (d_i, p_i), carrying
//     one signed epistemic modality in Provenance.Modality (Kind="epistemic") bound into HDP = H(d_i || p_i):
//     - StratumPrimary ("primary", UI: "Primary"): Local owner / ingested ground truth, immutable to AI.
//     - StratumVerified ("verified", UI: "Verified"): Deterministically grounded facts, Ruled-Out cards,
//       trajectory-verified work proofs, Reconstructive Certificate derivations, or verified foreign MemoryPackets.
//     - StratumAgent ("agent", UI: "Unverified"): Uncorroborated AI hypotheses/marginalia (14-day TTL decay).
const (
	ModalityKindEpistemic = "epistemic"

	StratumAll      = "all"
	StratumPrimary  = "primary"
	StratumVerified = "verified"
	StratumAgent    = "agent"

	// StratumUnverified is the MECE semantic alias for StratumAgent ("agent" on wire for backward compatibility).
	StratumUnverified = StratumAgent

	BasisOwnerAsserted   = "owner_asserted"
	BasisGrounded        = "grounded"
	BasisAgentUnverified = "agent_unverified"
)

// ErrInvalidStratum indicates an unrecognized epistemic stratum filter value.
var ErrInvalidStratum = errors.New("epistemic: invalid epistemic stratum (want all|primary|verified|unverified)")

var untrustedExternalChannelPrefixes = []string{
	"web",
	"telegram",
	"discord",
	"slack",
	"whatsapp",
	"cron",
	"autopilot",
	"untrusted",
	"external",
	"adopt",
	"handoff",
	"hub",
	"capsule",
	"git-remote-nektar:clone",
	"git-remote-nektar:pull",
}

// NormalizeStratum validates and canonicalizes an epistemic stratum identifier across CLI, MCP, HTTP, and UI.
func NormalizeStratum(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all", "*":
		return StratumAll, nil
	case "primary", "truth_only", "truth", "source", "sources", "owner", "owner_asserted":
		return StratumPrimary, nil
	case "verified", "grounded":
		return StratumVerified, nil
	case "unverified", "agent", "agent_notes", "agent_thoughts", "agent_unverified", "interpretations", "ai":
		return StratumAgent, nil
	default:
		return "", ErrInvalidStratum
	}
}

// StratumDisplayLabel returns the single consistent plain-English UI label ("Primary" | "Verified" | "Unverified").
func StratumDisplayLabel(stratum string) string {
	switch strings.ToLower(strings.TrimSpace(stratum)) {
	case StratumPrimary:
		return "Primary"
	case StratumVerified:
		return "Verified"
	default:
		return "Unverified"
	}
}

// IsUntrustedExternalChannel reports whether raw identifies an untrusted external ingress channel
// (distinguishing untrusted external "import" / "import:web" from local atomic file ingest "import:file").
func IsUntrustedExternalChannel(raw string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" || low == "import:file" {
		return "", false
	}
	if low == "import" || strings.HasPrefix(low, "import:") || strings.HasPrefix(low, "import-") || strings.HasPrefix(low, "import/") {
		return "import", true
	}
	for _, pfx := range untrustedExternalChannelPrefixes {
		if low == pfx || strings.HasPrefix(low, pfx+":") || strings.HasPrefix(low, pfx+"-") || strings.HasPrefix(low, pfx+"/") {
			return pfx, true
		}
	}
	return "", false
}

// ClassifyUntrustedChannel checks both clientID and provenanceSource for untrusted external ingress.
func ClassifyUntrustedChannel(clientID, provenanceSource string) (string, bool) {
	if ch, ok := IsUntrustedExternalChannel(clientID); ok {
		return ch, true
	}
	return IsUntrustedExternalChannel(provenanceSource)
}

// IsLocalPrimaryAuthor reports whether author identifies a trusted local human owner or atomic local file ingest
// surface (strictly excluding AI clients, hooks, foreign packets, and untrusted external imports).
func IsLocalPrimaryAuthor(author string) bool {
	a := strings.ToLower(strings.TrimSpace(author))
	if a == "" {
		return false
	}
	if _, untrusted := IsUntrustedExternalChannel(a); untrusted {
		return false
	}
	return a == "owner" ||
		strings.HasPrefix(a, "owner:") ||
		a == "human" ||
		strings.HasPrefix(a, "human:") ||
		a == "cli" ||
		a == "obsidian" ||
		a == "desktop" ||
		a == "ingest" ||
		strings.HasPrefix(a, "ingest:") ||
		a == "import:file" ||
		strings.HasPrefix(a, "file:") ||
		a == "share"
}

// IsVerifiedFragmentClass reports whether noteClass denotes a deterministically verified derivation or dead-end card.
func IsVerifiedFragmentClass(noteClass string) bool {
	switch strings.ToLower(strings.TrimSpace(noteClass)) {
	case "ruled_out", "work_proof", "proof_card", "corroboration", "derived":
		return true
	default:
		return false
	}
}

// EpistemicModality constructs the canonical Provenance.Modality bound into HDP = H(d || p).
func EpistemicModality(stratum string) *core.Modality {
	norm, err := NormalizeStratum(stratum)
	if err != nil || norm == StratumAll {
		norm = StratumAgent
	}
	return &core.Modality{
		Kind:      ModalityKindEpistemic,
		Qualifier: norm,
	}
}

// ExtractEpistemicModality reads a valid canonical epistemic stratum from m, if present.
func ExtractEpistemicModality(m *core.Modality) (string, bool) {
	if m == nil || !strings.EqualFold(strings.TrimSpace(m.Kind), ModalityKindEpistemic) {
		return "", false
	}
	norm, err := NormalizeStratum(m.Qualifier)
	if err != nil || norm == StratumAll {
		return "", false
	}
	return norm, true
}

// Input carries all deterministic provenance signals for resolving a Fragment's stratum and basis.
type Input struct {
	Modality         *core.Modality
	StoredBasis      string
	Author           string
	NoteClass        string
	IsAuthority      bool
	Tainted          bool
	HasForeignOrigin bool
	HasGroundProof   bool
}

// BasisForStratum maps a canonical stratum to its default epistemic basis.
func BasisForStratum(stratum string) string {
	switch stratum {
	case StratumPrimary:
		return BasisOwnerAsserted
	case StratumVerified:
		return BasisGrounded
	default:
		return BasisAgentUnverified
	}
}

// Resolve is the single canonical classifier across all Nektar repositories.
// Zero LLM calls, zero embeddings, zero heuristics:
//  1. Foreign MemoryPacket ceiling: Tainted or HasForeignOrigin fragments can NEVER be StratumPrimary.
//  2. Local owner Pinned Rules (IsAuthority) or owner-corroborated StoredBasis == owner_asserted -> StratumPrimary.
//  3. Cryptographically signed Provenance.Modality (Kind="epistemic") -> exact signed stratum.
//  4. Stored index basis / deterministic fragment class / local primary author fallback for pre-modality records.
func Resolve(in Input) (stratum, basis string) {
	sb := strings.ToLower(strings.TrimSpace(in.StoredBasis))

	// 1. Cross-user / tainted foreign packets never escalate to local enterprise Primary truth
	// unless the local owner explicitly pinned them as Pinned Rules (IsAuthority).
	if in.Tainted || in.HasForeignOrigin {
		if in.IsAuthority {
			return StratumPrimary, BasisOwnerAsserted
		}
		if modStratum, ok := ExtractEpistemicModality(in.Modality); ok && modStratum == StratumAgent && !in.HasGroundProof && sb != BasisGrounded {
			return StratumAgent, BasisAgentUnverified
		}
		return StratumVerified, BasisGrounded
	}

	// 2. Local owner authority pin or explicit owner confirmation overrides unverified state.
	if in.IsAuthority || sb == BasisOwnerAsserted {
		return StratumPrimary, BasisOwnerAsserted
	}

	// 3. Verified ground proof (live workspace file SHA-256 / embedded nektarr1.* / work_proof / ruled_out)
	// promotes uncorroborated agent notes to Verified without falsely elevating them to Primary.
	if sb == BasisGrounded || in.HasGroundProof || IsVerifiedFragmentClass(in.NoteClass) {
		if modStratum, ok := ExtractEpistemicModality(in.Modality); ok && modStratum == StratumPrimary {
			return StratumPrimary, BasisOwnerAsserted
		}
		return StratumVerified, BasisGrounded
	}

	// 4. Cryptographically signed Provenance.Modality inside HDP.
	if modStratum, ok := ExtractEpistemicModality(in.Modality); ok {
		return modStratum, BasisForStratum(modStratum)
	}

	// 5. Legacy pre-modality fallback.
	if sb == BasisAgentUnverified {
		return StratumAgent, BasisAgentUnverified
	}
	if !strings.EqualFold(strings.TrimSpace(in.NoteClass), "agent_note") && IsLocalPrimaryAuthor(in.Author) {
		return StratumPrimary, BasisOwnerAsserted
	}
	return StratumAgent, BasisAgentUnverified
}
