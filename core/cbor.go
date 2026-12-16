package core

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"unicode/utf8"

	"github.com/lightwebinc/bcommon/cbor"
)

const (
	// MaxCBORSeqDepth matches bcommon/cbor's MaxDepth (16) for nested containers.
	MaxCBORSeqDepth = 16
	// MaxProofCBORDepth bounds canonical CBOR encoding for recursive Datalog DerivationStep
	// proof trees and Receipts. Each proof hop nests 3 containers (premises[] -> premise{} -> step{}),
	// so 256 safely covers 64+ recursive hops while remaining strictly bounded against DoS.
	MaxProofCBORDepth = 256
	// MaxCBORMapKeys matches bcommon/record.MaxKeys (64) to bound uint-keyed CBOR maps before indexing.
	MaxCBORMapKeys = 64
	// DefaultMaxCBORSeqItemBytes caps any single RFC 8742 CBOR sequence record (16 MiB).
	DefaultMaxCBORSeqItemBytes = 16 << 20
	// GreaseKey is the canonical RFC 9170 non-critical odd CBOR extension key reserved for protocol greasing (65501..65535 odd).
	GreaseKey uint64 = 65535
)

var (
	// ErrUnknownCriticalKey is returned when a CBOR map carries an unknown even integer key.
	// Following BRC-167 CHIRP's TLV convention: unknown even keys are critical (fail-closed);
	// unknown odd keys are non-critical extensions (preserved verbatim).
	ErrUnknownCriticalKey = errors.New("cbor: unknown critical (even) key")

	// ErrCBORTooManyKeys is returned when a uint-keyed CBOR map exceeds MaxCBORMapKeys entries.
	ErrCBORTooManyKeys = errors.New("cbor: map exceeds max keys")

	// ErrCBORSeqItemTooLarge is returned when a streaming RFC 8742 item exceeds its configured cap.
	ErrCBORSeqItemTooLarge = errors.New("cbor-seq: item exceeds max size")
)

// EncodeCBOR encodes v into RFC 8949 §4.2.1 core deterministic canonical CBOR via bcommon/cbor.
// Every map key is strictly ordered and non-canonical types (floats, tags, indefinite lengths) are rejected.
func EncodeCBOR(v cbor.Value) ([]byte, error) {
	return cbor.Encode(v)
}

// EncodeCBORWithMaxDepth encodes v into RFC 8949 §4.2.1 core deterministic canonical CBOR
// with an explicit bounded container nesting ceiling (e.g. MaxProofCBORDepth for deep
// recursive Datalog DerivationStep proof trees). Output bytes are 100% byte-for-byte
// identical to bcommon/cbor.Encode for every value within bcommon/cbor.MaxDepth.
func EncodeCBORWithMaxDepth(v cbor.Value, maxDepth int) ([]byte, error) {
	if maxDepth <= 0 {
		maxDepth = MaxCBORSeqDepth
	}
	if maxDepth <= MaxCBORSeqDepth {
		return cbor.Encode(v)
	}
	var b bytes.Buffer
	if err := encodeCBORBounded(&b, v, 0, maxDepth); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func encodeCBORBounded(b *bytes.Buffer, v cbor.Value, depth, maxDepth int) error {
	if depth > maxDepth {
		return cbor.ErrDepth
	}
	switch x := v.(type) {
	case nil:
		b.WriteByte(0xf6)
	case bool:
		if x {
			b.WriteByte(0xf5)
		} else {
			b.WriteByte(0xf4)
		}
	case uint64:
		writeCBORHead(b, 0, x)
	case uint:
		writeCBORHead(b, 0, uint64(x))
	case uint8:
		writeCBORHead(b, 0, uint64(x))
	case int:
		encodeCBORSigned(b, int64(x))
	case int64:
		encodeCBORSigned(b, x)
	case []byte:
		writeCBORHead(b, 2, uint64(len(x)))
		b.Write(x)
	case string:
		if !utf8.ValidString(x) {
			return cbor.ErrUTF8
		}
		writeCBORHead(b, 3, uint64(len(x)))
		b.WriteString(x)
	case []cbor.Value:
		writeCBORHead(b, 4, uint64(len(x)))
		for _, e := range x {
			if err := encodeCBORBounded(b, e, depth+1, maxDepth); err != nil {
				return err
			}
		}
	case cbor.Map:
		type entry struct{ k, v []byte }
		entries := make([]entry, len(x))
		for i, p := range x {
			var kb, vb bytes.Buffer
			if err := encodeCBORBounded(&kb, p.Key, depth+1, maxDepth); err != nil {
				return err
			}
			if err := encodeCBORBounded(&vb, p.Val, depth+1, maxDepth); err != nil {
				return err
			}
			entries[i] = entry{kb.Bytes(), vb.Bytes()}
		}
		sort.SliceStable(entries, func(i, j int) bool {
			return bytes.Compare(entries[i].k, entries[j].k) < 0
		})
		for i := 1; i < len(entries); i++ {
			if bytes.Equal(entries[i-1].k, entries[i].k) {
				return cbor.ErrDuplicateKey
			}
		}
		writeCBORHead(b, 5, uint64(len(entries)))
		for _, e := range entries {
			b.Write(e.k)
			b.Write(e.v)
		}
	default:
		return fmt.Errorf("%w: %T", cbor.ErrUnsupported, v)
	}
	return nil
}

func encodeCBORSigned(b *bytes.Buffer, x int64) {
	if x < 0 {
		writeCBORHead(b, 1, uint64(-1-x))
		return
	}
	writeCBORHead(b, 0, uint64(x))
}

func writeCBORHead(b *bytes.Buffer, mt byte, n uint64) {
	mt <<= 5
	switch {
	case n < 24:
		b.WriteByte(mt | byte(n))
	case n <= math.MaxUint8:
		b.WriteByte(mt | 24)
		b.WriteByte(byte(n))
	case n <= math.MaxUint16:
		b.WriteByte(mt | 25)
		b.Write([]byte{byte(n >> 8), byte(n)})
	case n <= math.MaxUint32:
		b.WriteByte(mt | 26)
		b.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	default:
		b.WriteByte(mt | 27)
		b.Write([]byte{
			byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32),
			byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n),
		})
	}
}

// DecodeCBOR strictly decodes RFC 8949 canonical CBOR, refusing any non-canonical encoding.
func DecodeCBOR(b []byte) (cbor.Value, error) {
	return cbor.DecodeValue(b)
}

// HashCBOR computes domain-separated DSHA256(tag || CanonicalCBOR(v)).
func HashCBOR(tag []byte, v cbor.Value) ([]byte, error) {
	enc, err := EncodeCBOR(v)
	if err != nil {
		return nil, err
	}
	return DSHA256(Concat(tag, enc)), nil
}

// CBORMapToUintMap indexes a decoded cbor.Map by uint64 keys, rejecting oversized maps, non-uint, or duplicate keys.
func CBORMapToUintMap(v cbor.Value) (map[uint64]cbor.Value, error) {
	m, ok := v.(cbor.Map)
	if !ok {
		return nil, errors.New("cbor: expected map")
	}
	if len(m) > MaxCBORMapKeys {
		return nil, fmt.Errorf("%w: %d > %d", ErrCBORTooManyKeys, len(m), MaxCBORMapKeys)
	}
	out := make(map[uint64]cbor.Value, len(m))
	for _, p := range m {
		k, ok := p.Key.(uint64)
		if !ok {
			return nil, fmt.Errorf("cbor: expected uint64 map key, got %T", p.Key)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("cbor: duplicate key %d", k)
		}
		out[k] = p.Val
	}
	return out, nil
}

// SplitCBORMap indexes a decoded uint-keyed CBOR map against knownKeys and enforces Nektar's
// forward-compatible schema evolution policy (RFC 9413 / RFC-003):
//   - Maps exceeding MaxCBORMapKeys fail closed (ErrCBORTooManyKeys).
//   - Unknown EVEN keys are critical and rejected fail-closed (ErrUnknownCriticalKey).
//   - Unknown ODD keys are non-critical extensions and returned verbatim in extra.
func SplitCBORMap(v cbor.Value, knownKeys map[uint64]struct{}) (map[uint64]cbor.Value, []cbor.Pair, error) {
	m, ok := v.(cbor.Map)
	if !ok {
		return nil, nil, errors.New("cbor: expected map")
	}
	if len(m) > MaxCBORMapKeys {
		return nil, nil, fmt.Errorf("%w: %d > %d", ErrCBORTooManyKeys, len(m), MaxCBORMapKeys)
	}
	vals := make(map[uint64]cbor.Value, len(m))
	var extra []cbor.Pair
	seenExtra := make(map[uint64]struct{})
	for _, p := range m {
		k, ok := p.Key.(uint64)
		if !ok {
			return nil, nil, fmt.Errorf("cbor: expected uint64 map key, got %T", p.Key)
		}
		if _, dup := vals[k]; dup {
			return nil, nil, fmt.Errorf("cbor: duplicate key %d", k)
		}
		if _, dup := seenExtra[k]; dup {
			return nil, nil, fmt.Errorf("cbor: duplicate key %d", k)
		}
		if knownKeys != nil {
			if _, known := knownKeys[k]; !known {
				if k%2 == 0 {
					return nil, nil, fmt.Errorf("%w: %d", ErrUnknownCriticalKey, k)
				}
				seenExtra[k] = struct{}{}
				extra = append(extra, p)
				continue
			}
		}
		vals[k] = p.Val
	}
	return vals, extra, nil
}

// AppendExtraPairs validates and appends preserved non-critical odd extension pairs to m
// so decode->re-encode round-trips never lose unknown fields written by newer peers (DDIA Ch. 4 Fig. 4-7).
func AppendExtraPairs(m cbor.Map, knownKeys map[uint64]struct{}, extra []cbor.Pair) (cbor.Map, error) {
	if len(extra) == 0 {
		return m, nil
	}
	present := make(map[uint64]struct{}, len(m)+len(extra))
	for _, p := range m {
		if k, ok := p.Key.(uint64); ok {
			present[k] = struct{}{}
		}
	}
	for _, p := range extra {
		k, ok := p.Key.(uint64)
		if !ok {
			return nil, fmt.Errorf("cbor: extra key must be uint64, got %T", p.Key)
		}
		if knownKeys != nil {
			if _, known := knownKeys[k]; known {
				return nil, fmt.Errorf("cbor: extra key %d collides with known field", k)
			}
		}
		if k%2 == 0 {
			return nil, fmt.Errorf("%w: %d", ErrUnknownCriticalKey, k)
		}
		if _, dup := present[k]; dup {
			return nil, fmt.Errorf("cbor: duplicate extra key %d", k)
		}
		present[k] = struct{}{}
		m = append(m, p)
	}
	if len(m) > MaxCBORMapKeys {
		return nil, fmt.Errorf("%w: %d > %d", ErrCBORTooManyKeys, len(m), MaxCBORMapKeys)
	}
	return m, nil
}

// WireGreaseEnabled reports whether opt-in RFC 9170 wire greasing (NEKTAR_WIRE_GREASE=1) is enabled.
func WireGreaseEnabled() bool {
	return os.Getenv("NEKTAR_WIRE_GREASE") == "1"
}

// MaybeAppendGrease attaches the canonical non-critical odd RFC 9170 grease key (65535) to m
// when enabled and not already present.
func MaybeAppendGrease(m cbor.Map, enabled bool) cbor.Map {
	if !enabled || len(m) >= MaxCBORMapKeys {
		return m
	}
	for _, p := range m {
		if k, ok := p.Key.(uint64); ok && k == GreaseKey {
			return m
		}
	}
	return append(m, cbor.Pair{Key: GreaseKey, Val: []byte("gr")})
}

// KnownKeySet builds a uint64 key lookup set for SplitCBORMap.

// KnownKeyRange builds a contiguous uint64 key lookup set [minKey..maxKey] inclusive.
func KnownKeyRange(minKey, maxKey uint64) map[uint64]struct{} {
	if maxKey < minKey {
		return map[uint64]struct{}{}
	}
	s := make(map[uint64]struct{}, maxKey-minKey+1)
	for k := minKey; k <= maxKey; k++ {
		s[k] = struct{}{}
	}
	return s
}

// CBORText reads an optional text string from a uint-keyed CBOR map.
func CBORText(m map[uint64]cbor.Value, k uint64) (string, error) {
	v, ok := m[k]
	if !ok {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("cbor: key %d expected text, got %T", k, v)
	}
	return s, nil
}

// CBORBytes reads an optional byte string from a uint-keyed CBOR map (copied defensively).
func CBORBytes(m map[uint64]cbor.Value, k uint64) ([]byte, error) {
	v, ok := m[k]
	if !ok {
		return nil, nil
	}
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("cbor: key %d expected bytes, got %T", k, v)
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, nil
}

// CBORUint reads an optional unsigned integer from a uint-keyed CBOR map.
func CBORUint(m map[uint64]cbor.Value, k uint64) (uint64, error) {
	v, ok := m[k]
	if !ok {
		return 0, nil
	}
	u, ok := v.(uint64)
	if !ok {
		return 0, fmt.Errorf("cbor: key %d expected uint64, got %T", k, v)
	}
	return u, nil
}

// CBORInt reads an optional signed integer from a uint-keyed CBOR map.
func CBORInt(m map[uint64]cbor.Value, k uint64) (int64, error) {
	v, ok := m[k]
	if !ok {
		return 0, nil
	}
	switch n := v.(type) {
	case uint64:
		if n > uint64(math.MaxInt64) {
			return 0, fmt.Errorf("cbor: key %d uint64 overflows int64", k)
		}
		return int64(n), nil
	case int64:
		return n, nil
	default:
		return 0, fmt.Errorf("cbor: key %d expected int, got %T", k, v)
	}
}

// CBORBool reads an optional boolean from a uint-keyed CBOR map.
func CBORBool(m map[uint64]cbor.Value, k uint64) (bool, error) {
	v, ok := m[k]
	if !ok {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("cbor: key %d expected bool, got %T", k, v)
	}
	return b, nil
}

// CBORStrings reads an optional array of UTF-8 strings from a uint-keyed CBOR map.
func CBORStrings(m map[uint64]cbor.Value, k uint64) ([]string, error) {
	v, ok := m[k]
	if !ok {
		return nil, nil
	}
	arr, ok := v.([]cbor.Value)
	if !ok {
		return nil, fmt.Errorf("cbor: key %d expected array, got %T", k, v)
	}
	out := make([]string, len(arr))
	for i, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("cbor: key %d[%d] expected text, got %T", k, i, item)
		}
		out[i] = s
	}
	return out, nil
}

// CBORStringMap reads an optional string->string map from a uint-keyed CBOR map.
func CBORStringMap(m map[uint64]cbor.Value, k uint64) (map[string]string, error) {
	v, ok := m[k]
	if !ok {
		return nil, nil
	}
	cm, ok := v.(cbor.Map)
	if !ok {
		return nil, fmt.Errorf("cbor: key %d expected map, got %T", k, v)
	}
	out := make(map[string]string, len(cm))
	for _, p := range cm {
		ks, ok := p.Key.(string)
		if !ok {
			return nil, fmt.Errorf("cbor: key %d expected text map key, got %T", k, p.Key)
		}
		vs, ok := p.Val.(string)
		if !ok {
			return nil, fmt.Errorf("cbor: key %d[%q] expected text value, got %T", k, ks, p.Val)
		}
		out[ks] = vs
	}
	return out, nil
}

// CBORArray reads an optional array from a uint-keyed CBOR map.
func CBORArray(m map[uint64]cbor.Value, k uint64) ([]cbor.Value, error) {
	v, ok := m[k]
	if !ok {
		return nil, nil
	}
	arr, ok := v.([]cbor.Value)
	if !ok {
		return nil, fmt.Errorf("cbor: key %d expected array, got %T", k, v)
	}
	return arr, nil
}

// CBORStringsVal converts a Go []string into a []cbor.Value array.
func CBORStringsVal(ss []string) []cbor.Value {
	out := make([]cbor.Value, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// CBORStringMapVal converts a Go map[string]string into a cbor.Map (bcommon/cbor sorts keys canonically on encode).
func CBORStringMapVal(sm map[string]string) cbor.Map {
	out := make(cbor.Map, 0, len(sm))
	for k, v := range sm {
		out = append(out, cbor.Pair{Key: k, Val: v})
	}
	return out
}

// Unexported aliases for internal/core callers.
func cborText(m map[uint64]cbor.Value, k uint64) (string, error)  { return CBORText(m, k) }
func cborBytes(m map[uint64]cbor.Value, k uint64) ([]byte, error) { return CBORBytes(m, k) }
func cborUint(m map[uint64]cbor.Value, k uint64) (uint64, error)  { return CBORUint(m, k) }
func cborInt(m map[uint64]cbor.Value, k uint64) (int64, error)    { return CBORInt(m, k) }

// WriteCBORSequenceItem encodes v as a single canonical RFC 8949 CDE CBOR item and writes it
// directly to w as one self-delimiting element of an RFC 8742 CBOR Sequence.
// Returns the exact encoded bytes so callers can feed them into a running stream digest.
func WriteCBORSequenceItem(w io.Writer, v cbor.Value) ([]byte, error) {
	enc, err := EncodeCBOR(v)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(enc); err != nil {
		return nil, err
	}
	return enc, nil
}

// CBORSeqReader reads a streaming RFC 8742 CBOR Sequence item-by-item in O(1) memory,
// validating every single item against strict RFC 8949 §4.2.1 CDE via bcommon/cbor.
type CBORSeqReader struct {
	br           *bufio.Reader
	maxItemBytes int
}

// NewCBORSeqReader wraps r in a bounded RFC 8742 streaming CBOR sequence reader.
func NewCBORSeqReader(r io.Reader, maxItemBytes int) *CBORSeqReader {
	if maxItemBytes <= 0 {
		maxItemBytes = DefaultMaxCBORSeqItemBytes
	}
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 32<<10)
	}
	return &CBORSeqReader{br: br, maxItemBytes: maxItemBytes}
}

// Next reads the next complete self-delimiting CBOR item from the stream, returning both its
// exact canonical raw bytes and decoded cbor.Value. Returns io.EOF cleanly at sequence end.
func (sr *CBORSeqReader) Next() ([]byte, cbor.Value, error) {
	b0, err := sr.br.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil, io.EOF
		}
		return nil, nil, err
	}
	if err := sr.br.UnreadByte(); err != nil {
		return nil, nil, err
	}
	_ = b0
	buf := make([]byte, 0, 256)
	buf, err = sr.readItemBytes(buf, 0)
	if err != nil {
		return nil, nil, err
	}
	val, err := DecodeCBOR(buf)
	if err != nil {
		return nil, nil, fmt.Errorf("cbor-seq: non-canonical item: %w", err)
	}
	return buf, val, nil
}

func (sr *CBORSeqReader) readArg(buf []byte, ai byte) ([]byte, uint64, error) {
	switch {
	case ai < 24:
		return buf, uint64(ai), nil
	case ai == 24:
		return sr.readUintArg(buf, 1)
	case ai == 25:
		return sr.readUintArg(buf, 2)
	case ai == 26:
		return sr.readUintArg(buf, 4)
	case ai == 27:
		return sr.readUintArg(buf, 8)
	default:
		// ai == 28..30 reserved, ai == 31 indefinite length (disallowed by RFC 8949 CDE)
		return nil, 0, fmt.Errorf("cbor-seq: unsupported additional info %d", ai)
	}
}

func (sr *CBORSeqReader) readNestedItems(buf []byte, count uint64, depth int) ([]byte, error) {
	var err error
	for range count {
		buf, err = sr.readItemBytes(buf, depth)
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func (sr *CBORSeqReader) readItemBytes(buf []byte, depth int) ([]byte, error) {
	if depth > MaxCBORSeqDepth {
		return nil, errors.New("cbor-seq: nesting depth exceeds maximum")
	}
	if len(buf)+1 > sr.maxItemBytes {
		return nil, ErrCBORSeqItemTooLarge
	}
	b0, err := sr.br.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	buf = append(buf, b0)
	mt := b0 >> 5
	ai := b0 & 0x1f

	if mt == 6 {
		return nil, errors.New("cbor-seq: CBOR tags (major type 6) are unsupported")
	}

	buf, arg, err := sr.readArg(buf, ai)
	if err != nil {
		return nil, err
	}

	switch mt {
	case 0, 1:
		return buf, nil
	case 2, 3:
		rem := uint64(sr.maxItemBytes - len(buf))
		if arg > rem {
			return nil, ErrCBORSeqItemTooLarge
		}
		start := len(buf)
		buf = append(buf, make([]byte, int(arg))...)
		if _, err := io.ReadFull(sr.br, buf[start:]); err != nil {
			return nil, err
		}
		return buf, nil
	case 4:
		if arg > uint64(sr.maxItemBytes-len(buf)) {
			return nil, ErrCBORSeqItemTooLarge
		}
		return sr.readNestedItems(buf, arg, depth+1)
	case 5:
		if arg > uint64(sr.maxItemBytes-len(buf))/2 {
			return nil, ErrCBORSeqItemTooLarge
		}
		return sr.readNestedItems(buf, arg*2, depth+1)
	case 7:
		if ai != 20 && ai != 21 && ai != 22 {
			return nil, fmt.Errorf("cbor-seq: unsupported simple/float value ai=%d", ai)
		}
		return buf, nil
	default:
		return nil, fmt.Errorf("cbor-seq: unexpected major type %d", mt)
	}
}

func (sr *CBORSeqReader) readUintArg(buf []byte, width int) ([]byte, uint64, error) {
	if len(buf)+width > sr.maxItemBytes {
		return nil, 0, ErrCBORSeqItemTooLarge
	}
	var tmp [8]byte
	if _, err := io.ReadFull(sr.br, tmp[:width]); err != nil {
		return nil, 0, err
	}
	buf = append(buf, tmp[:width]...)
	switch width {
	case 1:
		return buf, uint64(tmp[0]), nil
	case 2:
		return buf, uint64(binary.BigEndian.Uint16(tmp[:2])), nil
	case 4:
		return buf, uint64(binary.BigEndian.Uint32(tmp[:4])), nil
	case 8:
		return buf, binary.BigEndian.Uint64(tmp[:8]), nil
	default:
		return nil, 0, errors.New("cbor-seq: invalid argument width")
	}
}
