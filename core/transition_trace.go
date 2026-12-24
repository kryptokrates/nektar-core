package core

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/lightwebinc/bcommon/cbor"
)

// Record classes inside a Dual-Class Space (arXiv:2506.13246 §§3–9).
const (
	RecordClassFragment = "fragment"
	RecordClassTrace    = "trace"

	MaxTraceSummaryBytes    = 512
	MaxTraceDerivedFromRefs = 64
)

// NormalizeRecordClass normalizes empty or unknown record classes to RecordClassFragment ("fragment")
// while preserving explicit RecordClassTrace ("trace").
func NormalizeRecordClass(rc string) string {
	if strings.EqualFold(strings.TrimSpace(rc), RecordClassTrace) {
		return RecordClassTrace
	}
	return RecordClassFragment
}

// TraceEventKind enumerates deterministic Merkle Automaton transition events captured from agent hooks/MCP.
type TraceEventKind string

const (
	TraceEventSessionStart   TraceEventKind = "session_start"
	TraceEventSessionEnd     TraceEventKind = "session_end"
	TraceEventPromptPrefetch TraceEventKind = "prompt_prefetch"
	TraceEventPostTool       TraceEventKind = "post_tool"
	TraceEventPreCompact     TraceEventKind = "pre_compact"
	TraceEventGroundedAnswer TraceEventKind = "grounded_answer"
	TraceEventWrapExec       TraceEventKind = "wrap_exec"
	TraceEventHumanApproval  TraceEventKind = "human_approval"
)

// ValidTraceEventKind reports whether k is a canonical TraceEventKind.
func ValidTraceEventKind(k TraceEventKind) bool {
	switch k {
	case TraceEventSessionStart, TraceEventSessionEnd, TraceEventPromptPrefetch, TraceEventPostTool,
		TraceEventPreCompact, TraceEventGroundedAnswer, TraceEventWrapExec, TraceEventHumanApproval:
		return true
	default:
		return false
	}
}

// NewTraceUUIDv7 generates a fresh RFC 9562 time-ordered UUIDv7 string using CSPRNG entropy.
func NewTraceUUIDv7() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("trace: generate UUIDv7: %w", err)
	}
	return u.String(), nil
}

// ValidateUUIDv7 strictly validates canonical lowercase RFC 9562 UUIDv7 string syntax and version/variant bits.
func ValidateUUIDv7(id string) error {
	clean := strings.TrimSpace(id)
	if clean != strings.ToLower(clean) {
		return errors.New("trace: UUIDv7 must be lowercase")
	}
	u, err := uuid.Parse(clean)
	if err != nil {
		return fmt.Errorf("trace: invalid UUID %q: %w", id, err)
	}
	if u.Version() != 7 || u.Variant() != uuid.RFC4122 {
		return fmt.Errorf("trace: ID %q is version %d (require RFC 9562 UUIDv7)", id, u.Version())
	}
	return nil
}

// CanonicalTransition is an immutable, deterministically CBOR-encoded execution transition
// (Input -> Transition -> Justified Output, arXiv:2506.13246 §§3–5) chained per (Space, SessionID)
// via PrevTraceHash and anchored under a 0x02-domain-separated leaf inside the Space's BSV Merkle root.
type CanonicalTransition struct {
	Version        uint64         `json:"v"`
	Class          string         `json:"class"`                    // always "trace"
	ID             string         `json:"id"`                       // RFC 9562 UUIDv7
	Space          string         `json:"space"`                    // target Space / shard
	SessionID      string         `json:"sessionId"`                // logical agent session identifier
	SessionSeq     uint64         `json:"sessionSeq"`               // strictly monotonic 1..N per (Space, SessionID)
	Client         string         `json:"client"`                   // e.g. "dock:claude-code"
	EventKind      TraceEventKind `json:"eventKind"`                // session_start | prompt_prefetch | post_tool | ...
	ToolName       string         `json:"toolName,omitempty"`       // e.g. "Edit", "Bash", "recall"
	PrevTraceHash  string         `json:"prevTraceHash"`            // 64-hex h_{i-1} (64 zeros at SessionSeq=1)
	InputDigest    string         `json:"inputDigest"`              // 64-hex SHA-256 of sanitized input
	OutputDigest   string         `json:"outputDigest"`             // 64-hex SHA-256 of sanitized output/diff
	PayloadDigest  string         `json:"payloadDigest,omitempty"`  // 64-hex SHA-256 of raw sanitized side-payload
	DerivedFromIDs []string       `json:"derivedFromIds,omitempty"` // upstream "<space>#<seq>" or Trace UUIDv7 IDs
	Summary        string         `json:"summary,omitempty"`        // short <=512B redacted label (zero secrets)
	TimestampMS    int64          `json:"timestampMs"`              // unix epoch milliseconds
	SignerPub      string         `json:"signerPub,omitempty"`      // 33-byte lowercase compressed secp256k1 pubkey hex
	SignatureHex   string         `json:"signatureHex,omitempty"`   // low-S DER ECDSA signature over UnsignedCanonicalTransitionDigest
}

func validateHex32Lower(label, val string) error {
	s := strings.TrimSpace(val)
	if len(s) != 64 || s != strings.ToLower(s) {
		return fmt.Errorf("trace: %s must be 64-char lowercase hex", label)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return fmt.Errorf("trace: %s invalid 32-byte hex", label)
	}
	return nil
}

// ValidateStructural checks all structural invariants on ct (excluding SignatureHex, checked by VerifyCanonicalTransition).
func (ct CanonicalTransition) ValidateStructural() error {
	if ct.Version != 1 {
		return fmt.Errorf("trace: unsupported CanonicalTransition version %d", ct.Version)
	}
	if ct.Class != RecordClassTrace {
		return fmt.Errorf("trace: class must be %q, got %q", RecordClassTrace, ct.Class)
	}
	if err := ValidateUUIDv7(ct.ID); err != nil {
		return err
	}
	if strings.TrimSpace(ct.Space) == "" || strings.TrimSpace(ct.SessionID) == "" {
		return errors.New("trace: space and sessionId are required")
	}
	if ct.SessionSeq == 0 {
		return errors.New("trace: sessionSeq must be >= 1")
	}
	if strings.TrimSpace(ct.Client) == "" {
		return errors.New("trace: client is required")
	}
	if !ValidTraceEventKind(ct.EventKind) {
		return fmt.Errorf("trace: unsupported eventKind %q", ct.EventKind)
	}
	if err := validateHex32Lower("prevTraceHash", ct.PrevTraceHash); err != nil {
		return err
	}
	if ct.SessionSeq == 1 && ct.PrevTraceHash != strings.Repeat("0", 64) {
		return errors.New("trace: sessionSeq=1 requires 64-zero prevTraceHash")
	}
	if ct.SessionSeq > 1 && ct.PrevTraceHash == strings.Repeat("0", 64) {
		return errors.New("trace: sessionSeq>1 cannot carry 64-zero prevTraceHash")
	}
	if err := validateHex32Lower("inputDigest", ct.InputDigest); err != nil {
		return err
	}
	if err := validateHex32Lower("outputDigest", ct.OutputDigest); err != nil {
		return err
	}
	if ct.PayloadDigest != "" {
		if err := validateHex32Lower("payloadDigest", ct.PayloadDigest); err != nil {
			return err
		}
	}
	if len(ct.DerivedFromIDs) > MaxTraceDerivedFromRefs {
		return fmt.Errorf("trace: derivedFromIds count %d exceeds cap %d", len(ct.DerivedFromIDs), MaxTraceDerivedFromRefs)
	}
	if len(ct.Summary) > MaxTraceSummaryBytes {
		return fmt.Errorf("trace: summary length %d exceeds %d bytes", len(ct.Summary), MaxTraceSummaryBytes)
	}
	if ct.TimestampMS <= 0 {
		return errors.New("trace: timestampMs must be > 0")
	}
	return nil
}

func buildCanonicalTransitionCBORMap(ct CanonicalTransition, includeSig bool) (cbor.Map, error) {
	if err := ct.ValidateStructural(); err != nil {
		return nil, err
	}
	m := cbor.Map{
		{Key: uint64(0), Val: ct.Version},
		{Key: uint64(1), Val: ct.Class},
		{Key: uint64(2), Val: ct.ID},
		{Key: uint64(3), Val: strings.TrimSpace(ct.Space)},
		{Key: uint64(4), Val: strings.TrimSpace(ct.SessionID)},
		{Key: uint64(5), Val: ct.SessionSeq},
		{Key: uint64(6), Val: strings.TrimSpace(ct.Client)},
		{Key: uint64(7), Val: string(ct.EventKind)},
		{Key: uint64(8), Val: ct.PrevTraceHash},
		{Key: uint64(9), Val: ct.InputDigest},
		{Key: uint64(10), Val: ct.OutputDigest},
		{Key: uint64(11), Val: uint64(ct.TimestampMS)}, //nolint:gosec // ct.TimestampMS > 0 checked above
	}
	if tn := strings.TrimSpace(ct.ToolName); tn != "" {
		m = append(m, cbor.Pair{Key: uint64(12), Val: tn})
	}
	if ct.PayloadDigest != "" {
		m = append(m, cbor.Pair{Key: uint64(13), Val: ct.PayloadDigest})
	}
	if len(ct.DerivedFromIDs) > 0 {
		vals := make([]cbor.Value, len(ct.DerivedFromIDs))
		for i, id := range ct.DerivedFromIDs {
			vals[i] = strings.TrimSpace(id)
		}
		m = append(m, cbor.Pair{Key: uint64(14), Val: vals})
	}
	if s := strings.TrimSpace(ct.Summary); s != "" {
		m = append(m, cbor.Pair{Key: uint64(15), Val: s})
	}
	if sp := strings.TrimSpace(ct.SignerPub); sp != "" {
		m = append(m, cbor.Pair{Key: uint64(16), Val: sp})
	}
	if includeSig {
		if sg := strings.TrimSpace(ct.SignatureHex); sg != "" {
			m = append(m, cbor.Pair{Key: uint64(17), Val: sg})
		}
	}
	return m, nil
}

// EncodeCanonicalTransitionUnsignedCBOR encodes ct without SignatureHex in canonical RFC 8949 CBOR.
func EncodeCanonicalTransitionUnsignedCBOR(ct CanonicalTransition) ([]byte, error) {
	m, err := buildCanonicalTransitionCBORMap(ct, false)
	if err != nil {
		return nil, err
	}
	return EncodeCBOR(m)
}

// UnsignedCanonicalTransitionDigest computes DSHA256(TagTraceSigV1 || UnsignedCBOR(ct)) for ECDSA signing.
func UnsignedCanonicalTransitionDigest(ct CanonicalTransition) ([]byte, error) {
	raw, err := EncodeCanonicalTransitionUnsignedCBOR(ct)
	if err != nil {
		return nil, err
	}
	return DSHA256(Concat(TagTraceSigV1, raw)), nil
}

// EncodeCanonicalTransitionCBOR encodes ct (including SignerPub + SignatureHex) in canonical RFC 8949 CBOR.
func EncodeCanonicalTransitionCBOR(ct CanonicalTransition) ([]byte, error) {
	m, err := buildCanonicalTransitionCBORMap(ct, true)
	if err != nil {
		return nil, err
	}
	return EncodeCBOR(m)
}

var canonicalTransitionKnownKeys = KnownKeyRange(0, 17)

func decodeOptionalCanonicalTransitionFields(m map[uint64]cbor.Value, ct *CanonicalTransition) error {
	var err error
	if _, ok := m[12]; ok {
		if ct.ToolName, err = CBORText(m, 12); err != nil {
			return err
		}
	}
	if _, ok := m[13]; ok {
		if ct.PayloadDigest, err = CBORText(m, 13); err != nil {
			return err
		}
	}
	if rawArr, ok := m[14]; ok {
		arr, okA := rawArr.([]cbor.Value)
		if !okA {
			return errors.New("trace: derivedFromIds must be CBOR array")
		}
		ct.DerivedFromIDs = make([]string, len(arr))
		for i, item := range arr {
			s, okS := item.(string)
			if !okS || strings.TrimSpace(s) == "" {
				return errors.New("trace: derivedFromIds entries must be non-empty strings")
			}
			ct.DerivedFromIDs[i] = s
		}
	}
	if _, ok := m[15]; ok {
		if ct.Summary, err = CBORText(m, 15); err != nil {
			return err
		}
	}
	if _, ok := m[16]; ok {
		if ct.SignerPub, err = CBORText(m, 16); err != nil {
			return err
		}
	}
	if _, ok := m[17]; ok {
		if ct.SignatureHex, err = CBORText(m, 17); err != nil {
			return err
		}
	}
	return nil
}

// DecodeCanonicalTransitionCBOR strictly decodes and structurally validates a canonical CBOR CanonicalTransition.
func DecodeCanonicalTransitionCBOR(raw []byte) (CanonicalTransition, error) {
	v, err := DecodeCBOR(raw)
	if err != nil {
		return CanonicalTransition{}, fmt.Errorf("trace: decode CBOR: %w", err)
	}
	m, extra, err := SplitCBORMap(v, canonicalTransitionKnownKeys)
	if err != nil {
		return CanonicalTransition{}, fmt.Errorf("trace: split CBOR map: %w", err)
	}
	if len(extra) > 0 {
		return CanonicalTransition{}, errors.New("trace: unexpected unknown keys in CanonicalTransition CBOR")
	}
	var ct CanonicalTransition
	if ct.Version, err = CBORUint(m, 0); err != nil {
		return CanonicalTransition{}, err
	}
	if ct.Class, err = CBORText(m, 1); err != nil {
		return CanonicalTransition{}, err
	}
	if ct.ID, err = CBORText(m, 2); err != nil {
		return CanonicalTransition{}, err
	}
	if ct.Space, err = CBORText(m, 3); err != nil {
		return CanonicalTransition{}, err
	}
	if ct.SessionID, err = CBORText(m, 4); err != nil {
		return CanonicalTransition{}, err
	}
	if ct.SessionSeq, err = CBORUint(m, 5); err != nil {
		return CanonicalTransition{}, err
	}
	if ct.Client, err = CBORText(m, 6); err != nil {
		return CanonicalTransition{}, err
	}
	ek, err := CBORText(m, 7)
	if err != nil {
		return CanonicalTransition{}, err
	}
	ct.EventKind = TraceEventKind(ek)
	if ct.PrevTraceHash, err = CBORText(m, 8); err != nil {
		return CanonicalTransition{}, err
	}
	if ct.InputDigest, err = CBORText(m, 9); err != nil {
		return CanonicalTransition{}, err
	}
	if ct.OutputDigest, err = CBORText(m, 10); err != nil {
		return CanonicalTransition{}, err
	}
	tsU, err := CBORUint(m, 11)
	if err != nil {
		return CanonicalTransition{}, err
	}
	ct.TimestampMS = int64(tsU) //nolint:gosec // bounded unix ms timestamp
	if err := decodeOptionalCanonicalTransitionFields(m, &ct); err != nil {
		return CanonicalTransition{}, err
	}
	if err := ct.ValidateStructural(); err != nil {
		return CanonicalTransition{}, err
	}
	return ct, nil
}

// ComputeCanonicalTransitionHash returns the 32-byte digest h_i = DSHA256(TagTraceTransitionV1 || CanonCBOR(ct))
// chained into the successor step's PrevTraceHash and stored in FragmentRecord.TransitionHash.
func ComputeCanonicalTransitionHash(ct CanonicalTransition) ([]byte, []byte, error) {
	canonCBOR, err := EncodeCanonicalTransitionCBOR(ct)
	if err != nil {
		return nil, nil, err
	}
	return canonCBOR, DSHA256(Concat(TagTraceTransitionV1, canonCBOR)), nil
}

// VerifyCanonicalTransition validates all structural invariants and verifies ct.SignatureHex against ct.SignerPub.
func VerifyCanonicalTransition(ct CanonicalTransition) error {
	if err := ct.ValidateStructural(); err != nil {
		return err
	}
	if strings.TrimSpace(ct.SignerPub) == "" || strings.TrimSpace(ct.SignatureHex) == "" {
		return errors.New("trace: missing signerPub or signatureHex on CanonicalTransition")
	}
	digest, err := UnsignedCanonicalTransitionDigest(ct)
	if err != nil {
		return err
	}
	if err := FastVerifyStrictHex(ct.SignerPub, ct.SignatureHex, digest); err != nil {
		return fmt.Errorf("trace: invalid CanonicalTransition signature: %w", err)
	}
	return nil
}

// VerifyCanonicalTransitionChain verifies an ordered slice of transitions for one (Space, SessionID),
// checking signature validity, contiguous SessionSeq, and unbroken PrevTraceHash == h_{i-1} linkage.
// If allowPartialPrefix is true (e.g. a lineage slice starting at SessionSeq > 1), item 0 may have
// SessionSeq > 1 while all subsequent items must link contiguously without gaps or forks.
func VerifyCanonicalTransitionChain(steps []CanonicalTransition, allowPartialPrefix bool) ([]string, error) {
	if len(steps) == 0 {
		return nil, nil
	}
	hashes := make([]string, len(steps))
	var wantSpace, wantSession string
	var prevHash string
	var expectedSeq uint64
	for i, st := range steps {
		if err := VerifyCanonicalTransition(st); err != nil {
			return nil, fmt.Errorf("trace[%d]: %w", i, err)
		}
		_, hBytes, err := ComputeCanonicalTransitionHash(st)
		if err != nil {
			return nil, fmt.Errorf("trace[%d]: %w", i, err)
		}
		hHex := ToHex(hBytes)
		hashes[i] = hHex
		if i == 0 {
			wantSpace = st.Space
			wantSession = st.SessionID
			if !allowPartialPrefix && st.SessionSeq != 1 {
				return nil, fmt.Errorf("trace[0]: expected sessionSeq=1, got %d", st.SessionSeq)
			}
			expectedSeq = st.SessionSeq + 1
			prevHash = hHex
			continue
		}
		if st.Space != wantSpace || st.SessionID != wantSession {
			return nil, fmt.Errorf("trace[%d]: mixed (space, sessionId) (%s,%s) != (%s,%s)", i, st.Space, st.SessionID, wantSpace, wantSession)
		}
		if st.SessionSeq != expectedSeq {
			return nil, fmt.Errorf("trace[%d]: sessionSeq gap or fork (got %d want %d)", i, st.SessionSeq, expectedSeq)
		}
		if st.PrevTraceHash != prevHash {
			return nil, fmt.Errorf("trace[%d] seq=%d: prevTraceHash fork/mismatch (got %s want %s)", i, st.SessionSeq, st.PrevTraceHash, prevHash)
		}
		prevHash = hHex
		expectedSeq++
	}
	return hashes, nil
}

// ComputeTraceLeafEnvelope computes the 0x02-domain-separated Space Merkle leaf for a ClassTrace row:
// Leaf = DSHA256(TagLeafTraceV2 || pad32(hdp) || pad32(eh) || pad32(transitionHash)) (117-byte fixed preimage).
// Disjoint in both prefix tag and byte length from ClassNote leaves (194B), Hub Notarization leaves (93B),
// and interior Merkle nodes (64B).
func ComputeTraceLeafEnvelope(hdp, eh, transitionHash []byte) []byte {
	if len(eh) != 32 {
		eh = ComputeEH(nil)
	}
	return DSHA256(Concat(
		TagLeafTraceV2,
		pad32(hdp),
		eh,
		pad32(transitionHash),
	))
}

// ComputeHubNotarizeLeaf computes the 0x03-domain-separated Hub batch leaf for Zero-Wallet Sponsored Notarization:
// HubLeaf = DSHA256(TagHubNotarizeLeafV1 || spaceRoot32 || submitterPub33) (93-byte fixed preimage).
func ComputeHubNotarizeLeaf(spaceRootHex, submitterPubHex string) ([]byte, error) {
	if err := validateHex32Lower("spaceMerkleRoot", spaceRootHex); err != nil {
		return nil, err
	}
	_, pub33, err := ParseFastStrictPubKey(strings.TrimSpace(submitterPubHex))
	if err != nil {
		return nil, fmt.Errorf("notarize: submitterPub: %w", err)
	}
	rootB, _ := hex.DecodeString(strings.TrimSpace(spaceRootHex))
	return DSHA256(Concat(TagHubNotarizeLeafV1, rootB, pub33[:])), nil
}

// SponsoredSpaceBatchDigest computes the fixed-length 71-byte-preimage digest signed by the Space owner
// over (spaceMerkleRoot, spaceBatchSize) to pin the inner batch leaf count against CVE-2012-2459 odd-leaf duplication.
func SponsoredSpaceBatchDigest(spaceRootHex string, spaceBatchSize uint64) ([]byte, error) {
	if spaceBatchSize == 0 {
		return nil, errors.New("notarize: spaceBatchSize must be >= 1")
	}
	if err := validateHex32Lower("spaceMerkleRoot", spaceRootHex); err != nil {
		return nil, err
	}
	rootB, _ := hex.DecodeString(strings.TrimSpace(spaceRootHex))
	return DSHA256(Concat(TagSponsoredSpaceBatchV1, rootB, U64LE(spaceBatchSize))), nil
}
