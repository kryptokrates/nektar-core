package core

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// SegmentedPayloadFormat identifies canonical WO2024194057A1 intra-fragment redactable Merkle payloads.
	SegmentedPayloadFormat = "nektar-segmented-v1"

	// Canonical Access Lattice wire levels (arXiv:2506.13246v1 §§6-7).
	AccessLevelPublic  uint8 = 0
	AccessLevelContext uint8 = 25
	AccessLevelVault   uint8 = 80

	// Legacy exported aliases retained for Go source compatibility.
	AccessZonePublic        uint8 = AccessLevelPublic
	AccessZoneWorkingMemory uint8 = AccessLevelContext
	AccessZoneLockedVault   uint8 = AccessLevelVault
)

var (
	tagSegmentSaltV1 = []byte("nektar:seg-salt:v1")
	tagSegmentLeafV1 = []byte("nektar:seg-leaf:v1")
	tagSegmentNodeV1 = []byte("nektar:seg-node:v1")
)

// RawMarkdownSegment is one lossless deterministic span produced by SplitMarkdownSegments.
type RawMarkdownSegment struct {
	Zone uint8
	Text []byte
}

// RedactableSegment encodes either a disclosed segment (Zone, SaltHex, Text) or a redacted 32B StubDigest.
type RedactableSegment struct {
	Index      uint32 `json:"i"`
	Zone       uint8  `json:"z"`
	Redacted   bool   `json:"redacted,omitempty"`
	SaltHex    string `json:"salt,omitempty"`
	Text       []byte `json:"text,omitempty"`
	StubDigest string `json:"stub,omitempty"`
}

// SegmentedFragmentPayload is the wire representation of a paragraph/[!LOCK]-segmented fragment.
type SegmentedFragmentPayload struct {
	Format       string              `json:"format"`
	Version      uint8               `json:"v"`
	SegmentRoot  string              `json:"segmentRoot"`
	OriginalSize int64               `json:"originalSize"`
	Segments     []RedactableSegment `json:"segments"`
}

// IsValidAccessLevel reports whether lvl is one of the 3 canonical Access Levels {0, 25, 80} in the Access Lattice.
func IsValidAccessLevel(lvl uint8) bool {
	return lvl == AccessLevelPublic || lvl == AccessLevelContext || lvl == AccessLevelVault
}

// IsValidAccessZone is a backward-compatible alias for IsValidAccessLevel.
func IsValidAccessZone(z uint8) bool {
	return IsValidAccessLevel(z)
}

// SplitMarkdownSegments deterministically partitions Markdown bytes on `[!LOCK]...[/!LOCK]` spans,
// `> [!LOCK]` callout blocks, and `\n\n` paragraph boundaries such that concatenating all segment
// Text slices reproduces raw byte-for-byte.
func SplitMarkdownSegments(raw []byte, defaultZone uint8) ([]RawMarkdownSegment, error) {
	if !IsValidAccessZone(defaultZone) || defaultZone == AccessZoneLockedVault {
		return nil, fmt.Errorf("core: defaultZone %d must be Public(0) or WorkingMemory(25)", defaultZone)
	}
	if len(raw) == 0 {
		return []RawMarkdownSegment{{Zone: defaultZone, Text: nil}}, nil
	}
	chunks := splitExplicitLockBlocks(raw, defaultZone)
	var out []RawMarkdownSegment
	for _, ch := range chunks {
		if ch.Zone == AccessZoneLockedVault {
			out = append(out, ch)
			continue
		}
		out = append(out, splitPlainParagraphsAndCallouts(ch.Text, defaultZone)...)
	}
	return out, nil
}

func splitExplicitLockBlocks(raw []byte, defaultZone uint8) []RawMarkdownSegment {
	openTag := []byte("[!LOCK]")
	closeTag := []byte("[/!LOCK]")
	var res []RawMarkdownSegment
	rem := raw
	for len(rem) > 0 {
		idx := bytes.Index(rem, openTag)
		if idx < 0 {
			res = append(res, RawMarkdownSegment{Zone: defaultZone, Text: rem})
			break
		}
		// Check if `[!LOCK]` is a blockquote callout (`> [!LOCK]`) without a closing `[/!LOCK]`.
		afterOpen := rem[idx+len(openTag):]
		closeIdx := bytes.Index(afterOpen, closeTag)
		if closeIdx < 0 {
			res = append(res, RawMarkdownSegment{Zone: defaultZone, Text: rem})
			break
		}
		if idx > 0 {
			res = append(res, RawMarkdownSegment{Zone: defaultZone, Text: rem[:idx]})
		}
		endLock := idx + len(openTag) + closeIdx + len(closeTag)
		if endLock < len(rem) && rem[endLock] == '\n' {
			endLock++
		}
		res = append(res, RawMarkdownSegment{Zone: AccessZoneLockedVault, Text: rem[idx:endLock]})
		rem = rem[endLock:]
	}
	return res
}

func splitPlainParagraphsAndCallouts(raw []byte, defaultZone uint8) []RawMarkdownSegment {
	var out []RawMarkdownSegment
	pos := 0
	for pos < len(raw) {
		// Detect `> [!LOCK]` blockquote callout starting at line start `pos`.
		if isLockCalloutLine(raw[pos:]) {
			end := consumeBlockquoteSpan(raw, pos)
			out = append(out, RawMarkdownSegment{Zone: AccessZoneLockedVault, Text: raw[pos:end]})
			pos = end
			continue
		}
		end := findNextParagraphOrCalloutBoundary(raw, pos)
		out = append(out, RawMarkdownSegment{Zone: defaultZone, Text: raw[pos:end]})
		pos = end
	}
	return out
}

func isLockCalloutLine(b []byte) bool {
	trimmed := bytes.TrimLeft(b, " \t")
	if !bytes.HasPrefix(trimmed, []byte(">")) {
		return false
	}
	after := bytes.TrimLeft(trimmed[1:], " \t")
	return bytes.HasPrefix(after, []byte("[!LOCK]"))
}

func consumeBlockquoteSpan(raw []byte, start int) int {
	pos := start
	for pos < len(raw) {
		nl := bytes.IndexByte(raw[pos:], '\n')
		var lineEnd int
		if nl < 0 {
			lineEnd = len(raw)
		} else {
			lineEnd = pos + nl + 1
		}
		line := bytes.TrimLeft(raw[pos:lineEnd], " \t")
		if pos > start && !bytes.HasPrefix(line, []byte(">")) {
			break
		}
		pos = lineEnd
	}
	for pos < len(raw) && raw[pos] == '\n' {
		pos++
	}
	return pos
}

func findNextParagraphOrCalloutBoundary(raw []byte, start int) int {
	pos := start
	for pos < len(raw) {
		nl := bytes.IndexByte(raw[pos:], '\n')
		if nl < 0 {
			return len(raw)
		}
		nextLine := pos + nl + 1
		if nextLine >= len(raw) {
			return len(raw)
		}
		if raw[nextLine] == '\n' {
			end := nextLine + 1
			for end < len(raw) && raw[end] == '\n' {
				end++
			}
			return end
		}
		if raw[nextLine] == '\r' && nextLine+1 < len(raw) && raw[nextLine+1] == '\n' {
			return nextLine + 2
		}
		if isLockCalloutLine(raw[nextLine:]) {
			return nextLine
		}
		pos = nextLine
	}
	return len(raw)
}

// ComputeSegmentSalt derives the 32-byte blinding salt nu_j via HMAC-SHA256.
func ComputeSegmentSalt(nonceSeed [32]byte, index uint32, segBytes []byte) [32]byte {
	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], index)
	contentHash := sha256.Sum256(segBytes)
	mac := hmac.New(sha256.New, nonceSeed[:])
	_, _ = mac.Write(tagSegmentSaltV1)
	_, _ = mac.Write(idxBuf[:])
	_, _ = mac.Write(contentHash[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// ComputeSegmentLeaf computes L_j = DSHA256("nektar:seg-leaf:v1" || U32BE(j) || byte(z_j) || nu_j || s_j).
func ComputeSegmentLeaf(index uint32, zone uint8, salt [32]byte, segBytes []byte) [32]byte {
	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], index)
	buf := make([]byte, 0, len(tagSegmentLeafV1)+4+1+32+len(segBytes))
	buf = append(buf, tagSegmentLeafV1...)
	buf = append(buf, idxBuf[:]...)
	buf = append(buf, zone)
	buf = append(buf, salt[:]...)
	buf = append(buf, segBytes...)
	sum := DSHA256(buf)
	var out [32]byte
	copy(out[:], sum)
	return out
}

// ComputeSegmentMerkleRoot computes the canonical binary Merkle root R_seg over ordered segment leaves L_0..L_{m-1}.
func ComputeSegmentMerkleRoot(leaves [][32]byte) ([32]byte, error) {
	var zero [32]byte
	if len(leaves) == 0 {
		return zero, errors.New("core: empty segment leaves")
	}
	level := make([][32]byte, len(leaves))
	copy(level, leaves)
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			h := DSHA256(Concat(tagSegmentNodeV1, left[:], right[:]))
			var parent [32]byte
			copy(parent[:], h)
			next = append(next, parent)
		}
		level = next
	}
	return level[0], nil
}

// BuildSegmentedPayload splits raw Markdown and builds a verifiable SegmentedFragmentPayload with root R_seg.
func BuildSegmentedPayload(raw []byte, defaultZone uint8, nonceSeed [32]byte) (SegmentedFragmentPayload, [32]byte, error) {
	var zero [32]byte
	spans, err := SplitMarkdownSegments(raw, defaultZone)
	if err != nil {
		return SegmentedFragmentPayload{}, zero, err
	}
	segs := make([]RedactableSegment, len(spans))
	leaves := make([][32]byte, len(spans))
	for i, sp := range spans {
		idx := uint32(i) // #nosec G115 -- bounded by slice length
		salt := ComputeSegmentSalt(nonceSeed, idx, sp.Text)
		leaf := ComputeSegmentLeaf(idx, sp.Zone, salt, sp.Text)
		leaves[i] = leaf
		cp := append([]byte(nil), sp.Text...)
		segs[i] = RedactableSegment{
			Index:   idx,
			Zone:    sp.Zone,
			SaltHex: hex.EncodeToString(salt[:]),
			Text:    cp,
		}
	}
	root, err := ComputeSegmentMerkleRoot(leaves)
	if err != nil {
		return SegmentedFragmentPayload{}, zero, err
	}
	p := SegmentedFragmentPayload{
		Format:       SegmentedPayloadFormat,
		Version:      1,
		SegmentRoot:  hex.EncodeToString(root[:]),
		OriginalSize: int64(len(raw)),
		Segments:     segs,
	}
	return p, root, nil
}

// EncodeSegmentedPayload serializes p as canonical JSON bytes.
func EncodeSegmentedPayload(p SegmentedFragmentPayload) ([]byte, error) {
	return CanonicalJSON(p)
}

// IsSegmentedPayloadBytes reports whether b is a JSON SegmentedFragmentPayload envelope.
func IsSegmentedPayloadBytes(b []byte) bool {
	trimmed := bytes.TrimSpace(b)
	return len(trimmed) > 20 && trimmed[0] == '{' && bytes.Contains(trimmed, []byte(`"`+SegmentedPayloadFormat+`"`))
}

// DecodeSegmentedPayload parses a JSON SegmentedFragmentPayload fail-closed.
func DecodeSegmentedPayload(raw []byte) (SegmentedFragmentPayload, error) {
	var p SegmentedFragmentPayload
	if err := json.Unmarshal(bytes.TrimSpace(raw), &p); err != nil {
		return SegmentedFragmentPayload{}, fmt.Errorf("core: decode segmented payload: %w", err)
	}
	if p.Format != SegmentedPayloadFormat || p.Version != 1 {
		return SegmentedFragmentPayload{}, errors.New("core: invalid segmented payload format/version")
	}
	return p, nil
}

// RedactSegmentedPayloadAboveZone strips (Text, SaltHex) for every segment with Zone > maxZone,
// leaving only its 32-byte StubDigest L_k while preserving SegmentRoot R_seg intact.
func RedactSegmentedPayloadAboveZone(p SegmentedFragmentPayload, maxZone uint8) (SegmentedFragmentPayload, error) {
	if _, err := VerifySegmentedPayload(p); err != nil {
		return SegmentedFragmentPayload{}, err
	}
	out := p
	out.Segments = make([]RedactableSegment, len(p.Segments))
	for i, seg := range p.Segments {
		if seg.Redacted || seg.Zone <= maxZone {
			cp := seg
			if len(seg.Text) > 0 {
				cp.Text = append([]byte(nil), seg.Text...)
			}
			out.Segments[i] = cp
			continue
		}
		saltBytes, _ := hex.DecodeString(seg.SaltHex)
		var salt [32]byte
		copy(salt[:], saltBytes)
		leaf := ComputeSegmentLeaf(seg.Index, seg.Zone, salt, seg.Text)
		out.Segments[i] = RedactableSegment{
			Index:      seg.Index,
			Zone:       seg.Zone,
			Redacted:   true,
			StubDigest: hex.EncodeToString(leaf[:]),
		}
	}
	return out, nil
}

// VerifySegmentedPayload reconstructs R_seg from disclosed segments + redacted StubDigests and fails closed on any tamper.
func VerifySegmentedPayload(p SegmentedFragmentPayload) ([32]byte, error) {
	var zero [32]byte
	if p.Format != SegmentedPayloadFormat || p.Version != 1 || len(p.Segments) == 0 {
		return zero, errors.New("core: malformed segmented payload header")
	}
	wantRoot, ok := decodeNotBeforeHash32(p.SegmentRoot)
	if !ok {
		return zero, errors.New("core: segmented payload requires non-zero 32-byte segmentRoot")
	}
	leaves := make([][32]byte, len(p.Segments))
	for i, seg := range p.Segments {
		if seg.Index != uint32(i) || !IsValidAccessZone(seg.Zone) { // #nosec G115 -- bounded index
			return zero, fmt.Errorf("core: segment[%d] invalid index or access zone %d", i, seg.Zone)
		}
		if seg.Redacted {
			if len(seg.Text) > 0 || seg.SaltHex != "" {
				return zero, fmt.Errorf("core: redacted segment[%d] retains plaintext or salt", i)
			}
			stubBytes, okS := decodeNotBeforeHash32(seg.StubDigest)
			if !okS {
				return zero, fmt.Errorf("core: redacted segment[%d] invalid 32-byte stub digest", i)
			}
			copy(leaves[i][:], stubBytes)
			continue
		}
		if seg.StubDigest != "" {
			return zero, fmt.Errorf("core: disclosed segment[%d] must not carry stub digest", i)
		}
		saltBytes, okSalt := decodeNotBeforeHash32(seg.SaltHex)
		if !okSalt {
			return zero, fmt.Errorf("core: disclosed segment[%d] invalid 32-byte salt", i)
		}
		var salt [32]byte
		copy(salt[:], saltBytes)
		leaves[i] = ComputeSegmentLeaf(seg.Index, seg.Zone, salt, seg.Text)
	}
	rebuilt, err := ComputeSegmentMerkleRoot(leaves)
	if err != nil {
		return zero, err
	}
	if !EqualBytes(rebuilt[:], wantRoot) {
		return zero, errors.New("core: segmented payload Merkle root mismatch (tampered)")
	}
	return rebuilt, nil
}

// VerifySegmentedBlobInline verifies an inline SegmentedFragmentPayload blob against its intra-fragment SegmentRoot.
func VerifySegmentedBlobInline(raw []byte, wantRootHex string) bool {
	if !IsSegmentedPayloadBytes(raw) {
		return false
	}
	sp, err := DecodeSegmentedPayload(raw)
	if err != nil {
		return false
	}
	got, err := VerifySegmentedPayload(sp)
	if err != nil {
		return false
	}
	wantBytes, ok := decodeNotBeforeHash32(wantRootHex)
	return ok && EqualBytes(got[:], wantBytes)
}

// RedactFragmentDataAboveZone redacts a segmented fragment's Data above maxZone when provBytes commits a SegmentRoot.
func RedactFragmentDataAboveZone(data, provBytes []byte, maxZone uint8) ([]byte, string, bool, error) {
	if len(data) == 0 || len(provBytes) == 0 {
		return nil, "", false, nil
	}
	prov, err := ParseProvenance(provBytes)
	if err != nil {
		return nil, "", false, err
	}
	if prov.SegmentRoot == "" {
		return nil, "", false, nil
	}
	sp, err := DecodeSegmentedPayload(data)
	if err != nil {
		return nil, "", false, err
	}
	red, err := RedactSegmentedPayloadAboveZone(sp, maxZone)
	if err != nil {
		return nil, "", false, err
	}
	enc, err := EncodeSegmentedPayload(red)
	if err != nil {
		return nil, "", false, err
	}
	return enc, prov.SegmentRoot, true, nil
}
