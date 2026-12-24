package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

const (
	// MPEAssertionsCountKey records the number of MPE-committed typed assertions inside a fragment's MPE tree.
	MPEAssertionsCountKey = "asserts/count"
)

var (
	tagAssertionV1      = []byte("nektar:assertion:v1")
	tagMPEAssertBlindV1 = []byte("nektar:mpe-assert-commit:v1")
)

// AssertionQualifier represents one canonical key-value qualifier attached to a CanonicalAssertion
// (e.g. {Key: "unless", Value: "disputed"}, {Key: "policy", Value: "v2.3"}, {Key: "recipient", Value: "Bob"}).
type AssertionQualifier struct {
	Key   string `json:"k"`
	Value string `json:"v"`
}

// CanonicalAssertion commits a structured proposition (Subject, Predicate, Object, ObjectType,
// Polarity, Deontic, Quantifier, Temporal, Qualifiers) inside fragment K_i's MPE tree under "assert/<04d>".
type CanonicalAssertion struct {
	ID            string               `json:"id,omitempty"`
	Index         int                  `json:"index"`
	Subject       string               `json:"subject"`
	SubjectType   string               `json:"subjectType,omitempty"`
	Predicate     string               `json:"predicate"`
	Object        string               `json:"object"`
	ObjectType    string               `json:"objectType"`
	Polarity      string               `json:"polarity"`             // "affirmative" | "negative"
	Deontic       string               `json:"deontic,omitempty"`    // "" | "obligation" | "prohibition" | "recommendation" | "permission"
	Quantifier    string               `json:"quantifier,omitempty"` // "" | "universal" | "partial" | "exact"
	Temporal      string               `json:"temporal,omitempty"`
	ValidFromMS   int64                `json:"validFromMs,omitempty"`
	ValidToMS     int64                `json:"validToMs,omitempty"`
	Qualifiers    []AssertionQualifier `json:"qualifiers,omitempty"`
	EvidenceRef   string               `json:"evidenceRef,omitempty"`
	AssertionHash string               `json:"assertionHash"`
}

// MPEAssertionKey returns the canonical lexicographically ordered MPE field key ("assert/0000".."assert/0255").
func MPEAssertionKey(index int) string {
	return fmt.Sprintf("assert/%04d", index)
}

// CanonicalizeQualifiers returns a trimmed, deduplicated, lexicographically sorted copy of qs.
func CanonicalizeQualifiers(qs []AssertionQualifier) []AssertionQualifier {
	if len(qs) == 0 {
		return nil
	}
	cleaned := make([]AssertionQualifier, 0, len(qs))
	for _, q := range qs {
		k := strings.ToLower(normalizeClaimWhitespace(q.Key))
		v := normalizeClaimWhitespace(q.Value)
		if k == "" || v == "" {
			continue
		}
		cleaned = append(cleaned, AssertionQualifier{Key: k, Value: v})
	}
	if len(cleaned) == 0 {
		return nil
	}
	slices.SortFunc(cleaned, func(a, b AssertionQualifier) int {
		if c := strings.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		return strings.Compare(a.Value, b.Value)
	})
	out := cleaned[:0]
	for i, q := range cleaned {
		if i > 0 && cleaned[i-1].Key == q.Key && cleaned[i-1].Value == q.Value {
			continue
		}
		out = append(out, q)
	}
	return out
}

// NormalizeAssertion returns a canonically normalized copy of a with its AssertionHash populated.
func NormalizeAssertion(a CanonicalAssertion) CanonicalAssertion {
	a.ID = strings.TrimSpace(a.ID)
	a.Subject = normalizeClaimWhitespace(a.Subject)
	a.SubjectType = strings.ToLower(normalizeClaimWhitespace(a.SubjectType))
	a.Predicate = strings.ToLower(normalizeClaimWhitespace(a.Predicate))
	a.Object = normalizeClaimWhitespace(a.Object)
	a.ObjectType = strings.ToLower(normalizeClaimWhitespace(a.ObjectType))
	if a.ObjectType == "" {
		a.ObjectType = "entity"
	}
	pol := strings.ToLower(normalizeClaimWhitespace(a.Polarity))
	if pol != "negative" {
		pol = "affirmative"
	}
	a.Polarity = pol
	a.Deontic = strings.ToLower(normalizeClaimWhitespace(a.Deontic))
	a.Quantifier = strings.ToLower(normalizeClaimWhitespace(a.Quantifier))
	a.Temporal = normalizeClaimWhitespace(a.Temporal)
	a.Qualifiers = CanonicalizeQualifiers(a.Qualifiers)
	a.EvidenceRef = strings.TrimSpace(a.EvidenceRef)
	a.AssertionHash = ComputeAssertionHash(a)
	if a.ID == "" {
		a.ID = "A" + a.AssertionHash[:12]
	}
	return a
}

func qualCountU32(n int) uint32 {
	if n <= 0 {
		return 0
	}
	if n > 65535 {
		return 65535
	}
	return uint32(n) // #nosec G115 -- bounded to [0, 65535]
}

// ComputeAssertionHash computes the canonical 32-byte lowercase hex DSHA256 digest over all
// propositional fields of a (excluding mutable shard-local EvidenceRef so capsule export/import preserves hashes).
func ComputeAssertionHash(a CanonicalAssertion) string {
	quals := CanonicalizeQualifiers(a.Qualifiers)
	pol := strings.ToLower(normalizeClaimWhitespace(a.Polarity))
	if pol != "negative" {
		pol = "affirmative"
	}
	objType := strings.ToLower(normalizeClaimWhitespace(a.ObjectType))
	if objType == "" {
		objType = "entity"
	}
	parts := [][]byte{
		tagAssertionV1,
		core.U32LE(claimIdxU32(a.Index)),
		core.Field([]byte(strings.ToLower(normalizeClaimWhitespace(a.Subject)))),
		core.Field([]byte(strings.ToLower(normalizeClaimWhitespace(a.SubjectType)))),
		core.Field([]byte(strings.ToLower(normalizeClaimWhitespace(a.Predicate)))),
		core.Field([]byte(normalizeClaimWhitespace(a.Object))),
		core.Field([]byte(objType)),
		core.Field([]byte(pol)),
		core.Field([]byte(strings.ToLower(normalizeClaimWhitespace(a.Deontic)))),
		core.Field([]byte(strings.ToLower(normalizeClaimWhitespace(a.Quantifier)))),
		core.Field([]byte(strings.ToLower(normalizeClaimWhitespace(a.Temporal)))),
		core.U32LE(qualCountU32(len(quals))),
	}
	for _, q := range quals {
		parts = append(parts,
			core.Field([]byte(q.Key)),
			core.Field([]byte(strings.ToLower(q.Value))),
		)
	}
	if a.ValidFromMS > 0 || a.ValidToMS > 0 {
		vf := uint64(max(a.ValidFromMS, 0))
		vt := uint64(max(a.ValidToMS, 0))
		parts = append(parts, core.U64LE(vf), core.U64LE(vt))
	}
	return core.ToHex(core.DSHA256(core.Concat(parts...)))
}

// ToMangleAtoms materializes a CanonicalAssertion into deterministic ground Mangle Datalog atoms:
//   - assertion(ID, Subject, SubjectType, Predicate, Object, ObjectType, Polarity, ValidFromMS, ValidToMS)
//   - <predicate>(Subject, Object) when Predicate is a valid lowercase Mangle identifier, Polarity=="affirmative",
//     and ValidFromMS==0 && ValidToMS==0 (timed assertions derive <predicate>/2 via active_assertion/4 against consensus_time!)
//   - negated_assertion(Predicate, Subject, Object) when Polarity=="negative"
//   - assertion_deontic(ID, Deontic) when Deontic is set ("obligation" | "prohibition" | "permission")
//   - assertion_qualifier(ID, Key, Value) for each canonical qualifier
func (a CanonicalAssertion) ToMangleAtoms() []string {
	norm := NormalizeAssertion(a)
	if norm.Subject == "" || norm.Predicate == "" || norm.Object == "" {
		return nil
	}
	subjType := norm.SubjectType
	if subjType == "" {
		subjType = "entity"
	}
	atoms := []string{
		fmt.Sprintf("assertion(%q, %q, %q, %q, %q, %q, %q, %d, %d)",
			norm.ID, norm.Subject, subjType, norm.Predicate, norm.Object, norm.ObjectType, norm.Polarity, norm.ValidFromMS, norm.ValidToMS),
	}
	if norm.Polarity == "affirmative" && norm.ValidFromMS == 0 && norm.ValidToMS == 0 && isValidMangleIdent(norm.Predicate) {
		atoms = append(atoms, fmt.Sprintf("%s(%q, %q)", norm.Predicate, norm.Subject, norm.Object))
	}
	if norm.Polarity == "negative" {
		atoms = append(atoms, fmt.Sprintf("negated_assertion(%q, %q, %q)", norm.Predicate, norm.Subject, norm.Object))
	}
	if norm.Deontic != "" {
		atoms = append(atoms, fmt.Sprintf("assertion_deontic(%q, %q)", norm.ID, norm.Deontic))
	}
	for _, q := range norm.Qualifiers {
		atoms = append(atoms, fmt.Sprintf("assertion_qualifier(%q, %q, %q)", norm.ID, q.Key, q.Value))
	}
	return atoms
}

func isValidMangleIdent(s string) bool {
	if len(s) == 0 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func computePrivateAssertionCommitment(blindingToken [32]byte, index int, assertionHashHex string) string {
	mac := hmac.New(sha256.New, blindingToken[:])
	_, _ = mac.Write(tagMPEAssertBlindV1)
	_, _ = mac.Write(core.U32LE(claimIdxU32(index)))
	_, _ = mac.Write([]byte(strings.ToLower(strings.TrimSpace(assertionHashHex))))
	return hex.EncodeToString(mac.Sum(nil))
}

// mpeAssertionLeaf omits mutable EvidenceRef from the MPE leaf payload so canonical leaf bytes
// depend solely on the immutable proposition committed at index k.
func toMPEAssertionLeaf(a CanonicalAssertion) CanonicalAssertion {
	norm := NormalizeAssertion(a)
	norm.EvidenceRef = ""
	return norm
}

// EncodeMPEAssertionValue produces the canonical MPE leaf bytes for assertion a under MPEAssertionKey(a.Index).
// For encrypted (CLKA/Borg) fragments, commits a PRF-blinded HMAC using DeriveClaimBlindingToken(data, hdp, a.Index)
// so zero subject/predicate/object/type metadata leaks in public MPE trees.
func EncodeMPEAssertionValue(a CanonicalAssertion, encrypted bool, data, hdp []byte) ([]byte, error) {
	leaf := toMPEAssertionLeaf(a)
	if !encrypted {
		return core.CanonicalJSON(leaf)
	}
	tok := DeriveClaimBlindingToken(data, hdp, leaf.Index)
	return core.CanonicalJSON(map[string]any{
		"blinded":    true,
		"commitment": computePrivateAssertionCommitment(tok, leaf.Index, leaf.AssertionHash),
		"index":      leaf.Index,
	})
}

// VerifyDisclosedAssertionField verifies that a selectively disclosed MPE field ("assert/<04d>")
// cryptographically matches assertion (either public canonical JSON or private PRF-blinded opening).
func VerifyDisclosedAssertionField(field merkle.DisclosedField, assertion CanonicalAssertion, blindingTokenHex string) error {
	wantKey := MPEAssertionKey(assertion.Index)
	if field.Key != wantKey {
		return fmt.Errorf("assertions: disclosed field key %q mismatches %q", field.Key, wantKey)
	}
	wantHash := ComputeAssertionHash(assertion)
	if assertion.AssertionHash != "" && !strings.EqualFold(assertion.AssertionHash, wantHash) {
		return fmt.Errorf("assertions: assertion %d hash mismatch", assertion.Index)
	}
	leaf := toMPEAssertionLeaf(assertion)

	if strings.TrimSpace(blindingTokenHex) == "" {
		wantVal, err := core.CanonicalJSON(leaf)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(field.Value, wantVal) != 1 {
			return fmt.Errorf("assertions: public MPE leaf value mismatch for %s", wantKey)
		}
		return nil
	}
	tokBytes, err := hex.DecodeString(strings.TrimSpace(blindingTokenHex))
	if err != nil || len(tokBytes) != 32 {
		return errors.New("assertions: blindingTokenHex must be 32-byte hex")
	}
	var tok [32]byte
	copy(tok[:], tokBytes)
	var payload struct {
		Blinded    bool   `json:"blinded"`
		Commitment string `json:"commitment"`
		Index      int    `json:"index"`
	}
	if err := json.Unmarshal(field.Value, &payload); err != nil {
		return fmt.Errorf("assertions: decode blinded MPE leaf: %w", err)
	}
	if !payload.Blinded || payload.Index != leaf.Index {
		return errors.New("assertions: invalid blinded MPE leaf metadata")
	}
	wantCommit := computePrivateAssertionCommitment(tok, leaf.Index, wantHash)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(payload.Commitment)), []byte(wantCommit)) != 1 {
		return fmt.Errorf("assertions: blinded MPE commitment mismatch for %s", wantKey)
	}
	return nil
}
