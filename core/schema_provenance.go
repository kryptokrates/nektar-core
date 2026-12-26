package core

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/lightwebinc/bcommon/cbor"
)

type Fragment struct {
	Data           []byte     `json:"d"`
	Provenance     Provenance `json:"p"`
	HDP            []byte     `json:"hdp,omitempty"`
	Ciphertext     []byte     `json:"E,omitempty"`
	Path           string     `json:"path,omitempty"`
	MediaType      string     `json:"mediaType,omitempty"`
	ChirpURL       string     `json:"chirpUrl,omitempty"`
	ContentSHA256  []byte     `json:"contentSha256,omitempty"`
	MPERoot        []byte     `json:"mpeRoot,omitempty"`
	CommitHash     []byte     `json:"commitHash,omitempty"`     // 32B Git CommitObject hash bound into LeafV3
	TransitionHash []byte     `json:"transitionHash,omitempty"` // 32B Automaton TransitionRecord hash bound into LeafV3
	RecordClass    string     `json:"recordClass,omitempty"`    // fragment | trace (bound in Leaf v3)
	Level          int        `json:"level,omitempty"`          // Access Level 0..100 in Access Lattice (bound in Leaf v3)
	Public         bool       `json:"public,omitempty"`         // explicit public flag (bound in Leaf v3)
	Tainted        bool       `json:"tainted,omitempty"`        // taint flag (bound in Leaf v3)
	Distilled      bool       `json:"distilled,omitempty"`      // distilled flag (bound in Leaf v3)
	DeltaPatchHash []byte     `json:"deltaPatchHash,omitempty"` // 32B delta patch digest (bound in Leaf v3)
	OriginHash     []byte     `json:"originHash,omitempty"`     // optional 32B SHA-256(canonical origin_json); hashed only when non-empty
}

// Field prefixes b with its uint32 little-endian length.
func Field(b []byte) []byte {
	return Concat(U32LE(uint32(len(b))), b) // #nosec G115 -- caller-bounded field length (< 4 GiB)
}

func takeField(b []byte, off int) ([]byte, int, error) {
	if off < 0 || uint64(off)+4 > uint64(len(b)) {
		return nil, 0, errors.New("parse: truncated field header")
	}
	u := binary.LittleEndian.Uint32(b[off : off+4])
	if uint64(off)+4+uint64(u) > uint64(len(b)) {
		return nil, 0, errors.New("parse: truncated field body")
	}
	n := int(u)
	v := make([]byte, n)
	copy(v, b[off+4:off+4+n])
	return v, off + 4 + n, nil
}

var refinementEdgeKnownKeys = map[uint64]struct{}{
	0: {}, 1: {}, 2: {}, 3: {}, 4: {}, 5: {},
	7: {}, 9: {}, 11: {}, // RFC-003 non-critical odd CBOR extension keys for claim-granular AORG edges
}

func encodeRefinesCBOR(edges []RefinementEdge) ([]byte, error) {
	arr := make([]cbor.Value, len(edges))
	for i, e := range edges {
		m := cbor.Map{
			{Key: uint64(0), Val: e.TargetShard},
			{Key: uint64(1), Val: e.TargetSeq},
			{Key: uint64(2), Val: strings.ToLower(strings.TrimSpace(e.TargetHDP))},
			{Key: uint64(3), Val: strings.ToLower(strings.TrimSpace(e.TargetLeaf))},
			{Key: uint64(4), Val: string(e.Kind)},
			{Key: uint64(5), Val: e.Reason},
		}
		if e.TargetClaim != nil {
			m = append(m, cbor.Pair{Key: uint64(7), Val: int64(*e.TargetClaim)})
		}
		if ch := strings.ToLower(strings.TrimSpace(e.TargetClaimHash)); ch != "" {
			m = append(m, cbor.Pair{Key: uint64(9), Val: ch})
		}
		if e.SourceClaim != nil {
			m = append(m, cbor.Pair{Key: uint64(11), Val: int64(*e.SourceClaim)})
		}
		var err error
		m, err = AppendExtraPairs(m, refinementEdgeKnownKeys, e.Extra)
		if err != nil {
			return nil, err
		}
		arr[i] = m
	}
	return EncodeCBOR(arr)
}

//nolint:gocognit // unchanged code moved from core/schema.go during file split
func decodeRefinesCBOR(raw []byte) ([]RefinementEdge, error) {
	v, err := DecodeCBOR(raw)
	if err != nil {
		return nil, err
	}
	arr, ok := v.([]cbor.Value)
	if !ok {
		return nil, errors.New("parse: refines expected CBOR array")
	}
	out := make([]RefinementEdge, len(arr))
	for i, item := range arr {
		m, extra, err := SplitCBORMap(item, refinementEdgeKnownKeys)
		if err != nil {
			return nil, err
		}
		var e RefinementEdge
		e.Extra = extra
		if e.TargetShard, err = CBORText(m, 0); err != nil {
			return nil, err
		}
		if e.TargetSeq, err = CBORInt(m, 1); err != nil {
			return nil, err
		}
		if e.TargetHDP, err = CBORText(m, 2); err != nil {
			return nil, err
		}
		if e.TargetLeaf, err = CBORText(m, 3); err != nil {
			return nil, err
		}
		kindStr, err := CBORText(m, 4)
		if err != nil {
			return nil, err
		}
		e.Kind = RefinementKind(kindStr)
		if e.Reason, err = CBORText(m, 5); err != nil {
			return nil, err
		}
		if _, has := m[7]; has {
			tc, tcErr := CBORInt(m, 7)
			if tcErr != nil {
				return nil, tcErr
			}
			tcInt := int(tc)
			e.TargetClaim = &tcInt
		}
		if _, has := m[9]; has {
			if e.TargetClaimHash, err = CBORText(m, 9); err != nil {
				return nil, err
			}
		}
		if _, has := m[11]; has {
			sc, scErr := CBORInt(m, 11)
			if scErr != nil {
				return nil, scErr
			}
			scInt := int(sc)
			e.SourceClaim = &scInt
		}
		out[i] = e
	}
	return out, nil
}

var codePinKnownKeys = KnownKeyRange(0, 5)

func encodeCodePinsCBOR(pins []CodePinRef) ([]byte, error) {
	arr := make([]cbor.Value, len(pins))
	for i, c := range pins {
		m := cbor.Map{
			{Key: uint64(0), Val: c.RepoID},
			{Key: uint64(1), Val: strings.ToLower(strings.TrimSpace(c.CommitSHA))},
			{Key: uint64(2), Val: c.RelPath},
			{Key: uint64(3), Val: c.SymbolID},
			{Key: uint64(4), Val: strings.ToLower(strings.TrimSpace(c.ASTHash))},
			{Key: uint64(5), Val: c.Language},
		}
		var err error
		m, err = AppendExtraPairs(m, codePinKnownKeys, c.Extra)
		if err != nil {
			return nil, err
		}
		arr[i] = m
	}
	return EncodeCBOR(arr)
}

func decodeCodePinsCBOR(raw []byte) ([]CodePinRef, error) {
	v, err := DecodeCBOR(raw)
	if err != nil {
		return nil, err
	}
	arr, ok := v.([]cbor.Value)
	if !ok {
		return nil, errors.New("parse: codePins expected CBOR array")
	}
	out := make([]CodePinRef, len(arr))
	for i, item := range arr {
		m, extra, err := SplitCBORMap(item, codePinKnownKeys)
		if err != nil {
			return nil, err
		}
		var c CodePinRef
		c.Extra = extra
		if c.RepoID, err = cborText(m, 0); err != nil {
			return nil, err
		}
		if c.CommitSHA, err = cborText(m, 1); err != nil {
			return nil, err
		}
		if c.RelPath, err = cborText(m, 2); err != nil {
			return nil, err
		}
		if c.SymbolID, err = cborText(m, 3); err != nil {
			return nil, err
		}
		if c.ASTHash, err = cborText(m, 4); err != nil {
			return nil, err
		}
		if c.Language, err = cborText(m, 5); err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

// SerializeProvenance produces the exact canonical binary encoding of p.
// Prefer SerializeProvenanceChecked on write paths so encoding failures fail closed.
func SerializeProvenance(p Provenance) []byte {
	b, _ := SerializeProvenanceChecked(p)
	return b
}

// SerializeProvenanceChecked produces the exact canonical binary encoding of p, failing closed on any
// CanonicalJSON or CBOR encoding error. When Refines, CodePins, SignerPub, and SignerEpoch are empty,
// output is byte-identical to v0.1.
func SerializeProvenanceChecked(p Provenance) ([]byte, error) {
	parts := [][]byte{Field([]byte(p.Source)), U64LE(uint64(p.Time)), Field(p.Signature), Field([]byte(p.ModelID))} // #nosec G115 -- canonical wire serialization of signed unix timestamp
	hasExt := hasProvenanceExt(p)
	hasBounds := hasProvenanceNotBefore(p) || hasExt
	hasTail := len(p.CodePins) > 0 || p.SignerPub != "" || p.SignerEpoch > 0 || hasBounds
	hasRef := len(p.Refines) > 0 || hasTail
	if p.Modality != nil || hasRef {
		var mb []byte
		if p.Modality != nil {
			var err error
			if mb, err = CanonicalJSON(p.Modality); err != nil {
				return nil, fmt.Errorf("provenance: encode modality: %w", err)
			}
		}
		parts = append(parts, Field(mb))
	}
	if hasRef {
		var rb []byte
		if len(p.Refines) > 0 {
			var err error
			if rb, err = encodeRefinesCBOR(p.Refines); err != nil {
				return nil, fmt.Errorf("provenance: encode refines: %w", err)
			}
		}
		parts = append(parts, Field(rb))
	}
	if hasTail {
		var cb []byte
		if len(p.CodePins) > 0 {
			var err error
			if cb, err = encodeCodePinsCBOR(p.CodePins); err != nil {
				return nil, fmt.Errorf("provenance: encode codePins: %w", err)
			}
		}
		parts = append(parts, Field(cb))
	}
	if p.SignerPub != "" || p.SignerEpoch > 0 || hasBounds {
		parts = append(parts, Field([]byte(p.SignerPub)))
	}
	if p.SignerEpoch > 0 {
		parts = append(parts, Field(U64LE(p.SignerEpoch)))
	} else if hasBounds {
		parts = append(parts, Field(nil))
	}
	if hasBounds {
		parts = append(parts, Field(encodeProvenanceNotBefore(p)))
	}
	if hasExt {
		extBytes, err := encodeProvenanceExtCBOR(p)
		if err != nil {
			return nil, err
		}
		parts = append(parts, Field(extBytes))
	}
	return Concat(parts...), nil
}

// ParseProvenance decodes SerializeProvenance bytes.
//nolint:gocognit // unchanged code moved from core/schema.go during file split
func ParseProvenance(b []byte) (Provenance, error) {
	src, next, err := takeField(b, 0)
	if err != nil {
		return Provenance{}, err
	}
	if next+8 > len(b) {
		return Provenance{}, errors.New("parse: truncated time")
	}
	t := int64(binary.LittleEndian.Uint64(b[next : next+8])) // #nosec G115 -- signed Unix timestamp wire format
	sig, next, err := takeField(b, next+8)
	if err != nil {
		return Provenance{}, err
	}
	mid, next, err := takeField(b, next)
	if err != nil {
		return Provenance{}, err
	}
	p := Provenance{
		Source:    string(src),
		Time:      t,
		Signature: sig,
		ModelID:   string(mid),
	}
	if next < len(b) {
		mb, afterMod, err := takeField(b, next)
		if err != nil {
			return Provenance{}, err
		}
		if len(mb) > 0 {
			var m Modality
			if err := json.Unmarshal(mb, &m); err != nil {
				return Provenance{}, fmt.Errorf("parse: modality: %w", err)
			}
			p.Modality = &m
		}
		next = afterMod
	}
	if next < len(b) {
		rb, afterRef, err := takeField(b, next)
		if err != nil {
			return Provenance{}, err
		}
		if len(rb) > 0 {
			edges, err := decodeRefinesCBOR(rb)
			if err != nil {
				return Provenance{}, fmt.Errorf("parse: refines: %w", err)
			}
			p.Refines = edges
		}
		next = afterRef
	}
	if next < len(b) {
		cb, afterPins, err := takeField(b, next)
		if err != nil {
			return Provenance{}, err
		}
		if len(cb) > 0 {
			pins, err := decodeCodePinsCBOR(cb)
			if err != nil {
				return Provenance{}, fmt.Errorf("parse: codePins: %w", err)
			}
			p.CodePins = pins
		}
		next = afterPins
	}
	if next < len(b) {
		sp, afterPub, err := takeField(b, next)
		if err != nil {
			return Provenance{}, err
		}
		p.SignerPub = string(sp)
		next = afterPub
	}
	if next < len(b) {
		if err := parseProvenanceEpochAndBounds(b, next, &p); err != nil {
			return Provenance{}, err
		}
	}
	return p, nil
}

func resolveProvenanceDataField(data []byte, p Provenance) ([]byte, bool) {
	if strings.TrimSpace(p.SegmentRoot) == "" {
		return data, true
	}
	srBytes, ok := decodeNotBeforeHash32(p.SegmentRoot)
	if !ok {
		return nil, false
	}
	if len(data) == 32 && EqualBytes(data, srBytes) {
		return srBytes, true
	}
	segP, err := DecodeSegmentedPayload(data)
	if err != nil {
		return nil, false
	}
	rebuilt, err := VerifySegmentedPayload(segP)
	if err != nil || !EqualBytes(rebuilt[:], srBytes) {
		return nil, false
	}
	return srBytes, true
}

// ProvenanceDigest is the COM-003 message signed by the originator:
// DSHA256(TagProvSig || Field(d) || SerializeProvenance(p without sig)).
// When p.SegmentRoot is set (WO2024194057A1), d binds to the verified 32-byte R_seg root.
func ProvenanceDigest(data []byte, p Provenance) []byte {
	dField := data
	if strings.TrimSpace(p.SegmentRoot) != "" {
		if srBytes, ok := decodeNotBeforeHash32(p.SegmentRoot); ok {
			dField = srBytes
		}
	}
	unsigned := p
	unsigned.Signature = nil
	return DSHA256(Concat(TagProvSig, Field(dField), SerializeProvenance(unsigned)))
}

var verifiedHDPCache [64]struct {
	mu sync.RWMutex
	m  map[[32]byte]struct{}
}

func init() {
	for i := range verifiedHDPCache {
		verifiedHDPCache[i].m = make(map[[32]byte]struct{}, 64)
	}
}

// VerifyProvenanceSignature verifies originator ECDSA signature on p fail-closed (§5):
// requires a valid SignerPub (or fallbackPubHex) and a strict low-S DER signature over ProvenanceDigest.
func VerifyProvenanceSignature(data, provBytes []byte, fallbackPubHex string) bool {
	p, err := ParseProvenance(provBytes)
	if err != nil || len(p.Signature) == 0 {
		return false
	}
	pubHex := strings.ToLower(strings.TrimSpace(p.SignerPub))
	if pubHex == "" {
		pubHex = strings.ToLower(strings.TrimSpace(fallbackPubHex))
	}
	if pubHex == "" {
		return false
	}
	return FastVerifyStrictBytes(pubHex, p.Signature, ProvenanceDigest(data, p)) == nil
}

// ComputeHDPV2 computes framed v2 H(d|p) = SHA256(TagProvV2 || Field(d) || SerializeProvenance(p))
// eliminating boundary ambiguity between variable-length plaintext data and serialized provenance (F-10).
func ComputeHDPV2(data []byte, p Provenance) []byte {
	dField := data
	if strings.TrimSpace(p.SegmentRoot) != "" {
		if srBytes, ok := decodeNotBeforeHash32(p.SegmentRoot); ok {
			dField = srBytes
		}
	}
	return SHA256(Concat(TagProvV2, Field(dField), SerializeProvenance(p)))
}

// VerifyHDP checks whether hdp matches canonical length-framed v2 H(d|p) over raw provBytes
// (reconstructing R_seg when Provenance commits a WO2024194057A1 SegmentRoot) AND verifies
// p.Signature against p.SignerPub whenever SignerPub is committed.
func VerifyHDP(data, provBytes, hdp []byte) bool {
	if len(hdp) != 32 {
		return false
	}
	p, pErr := ParseProvenance(provBytes)
	if pErr != nil {
		return false
	}
	dField, okD := resolveProvenanceDataField(data, p)
	if !okD {
		return false
	}
	if !EqualBytes(SHA256(Concat(TagProvV2, Field(dField), provBytes)), hdp) {
		return false
	}
	var key [32]byte
	copy(key[:], hdp)
	sh := &verifiedHDPCache[key[0]&63]
	sh.mu.RLock()
	_, ok := sh.m[key]
	sh.mu.RUnlock()
	if ok {
		return true
	}
	if !VerifyProvenanceSignature(data, provBytes, "") {
		return false
	}
	sh.mu.Lock()
	if len(sh.m) >= 256 {
		clear(sh.m)
	}
	sh.m[key] = struct{}{}
	sh.mu.Unlock()
	return true
}

// ComputeEH computes SHA256(E) (SHA256("") if empty).
func ComputeEH(ciphertext []byte) []byte {
	return SHA256(ciphertext)
}

func boolByte(b bool) []byte {
	if b {
		return []byte{1}
	}
	return []byte{0}
}

// ComputeLeaf computes the sole canonical L1-bound Merkle Automaton leaf committing to:
// H(d|p), H(E), MPERoot, ContentSHA256, Git CommitHash, TransitionHash, and governance/epistemic
// flags (RecordClass, Level, Public, Tainted, Distilled, DeltaPatchHash).
func ComputeLeaf(f Fragment) []byte {
	return ComputeLeafWithEH(f, ComputeEH(f.Ciphertext))
}

// ComputeLeafWithEH computes the canonical leaf from a precomputed 32-byte H(E) digest
// (used by offline verifiers that carry CiphertextSHA256 without raw ciphertext).
func ComputeLeafWithEH(f Fragment, eh []byte) []byte {
	hdp := f.HDP
	if len(hdp) == 0 {
		hdp = ComputeHDPV2(f.Data, f.Provenance)
	}
	parts := [][]byte{
		TagLeaf,
		pad32(hdp),
		pad32(eh),
		pad32(f.MPERoot),
		pad32(f.ContentSHA256),
		pad32(f.CommitHash),
		pad32(f.TransitionHash),
		Field([]byte(NormalizeRecordClass(f.RecordClass))),
		U32LE(uint32(max(f.Level, 0))), // #nosec G115 -- clearance level clamped 0..100
		boolByte(f.Public),
		boolByte(f.Tainted),
		boolByte(f.Distilled),
		pad32(f.DeltaPatchHash),
	}
	if len(f.OriginHash) > 0 {
		parts = append(parts, pad32(f.OriginHash))
	}
	return SHA256(Concat(parts...))
}

// ComputeLogicalLeaf computes a ciphertext-independent content commitment over HDP, MPERoot,
// ContentSHA256, CommitHash, and TransitionHash so CLKA/Borg epoch re-encryption preserves
// a stable logical leaf digest across rotation boundaries (§5 / §7).
func ComputeLogicalLeaf(f Fragment) []byte {
	hdp := f.HDP
	if len(hdp) == 0 {
		hdp = ComputeHDPV2(f.Data, f.Provenance)
	}
	return SHA256(Concat(
		TagLogicalLeaf,
		pad32(hdp),
		pad32(f.MPERoot),
		pad32(f.ContentSHA256),
		pad32(f.CommitHash),
		pad32(f.TransitionHash),
	))
}
