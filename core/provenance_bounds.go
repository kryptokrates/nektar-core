package core

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"
)

const (
	provenanceNotBeforeLen = 36 // 4-byte LE height + 32-byte block hash
	provExtKeySegmentRoot  = uint64(1)
)

var provExtKnownKeys = KnownKeyRange(provExtKeySegmentRoot, provExtKeySegmentRoot)

func decodeNotBeforeHash32(h string) ([]byte, bool) {
	s := strings.ToLower(strings.TrimSpace(h))
	if len(s) != 64 {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 || EqualBytes(b, Zero32Bytes()) {
		return nil, false
	}
	return b, true
}

func hasProvenanceNotBefore(p Provenance) bool {
	if p.NotBeforeHeight == 0 {
		return false
	}
	_, ok := decodeNotBeforeHash32(p.NotBeforeBlockHash)
	return ok
}

func hasProvenanceExt(p Provenance) bool {
	return strings.TrimSpace(p.SegmentRoot) != "" || len(p.Extra) > 0
}

func encodeProvenanceExtCBOR(p Provenance) ([]byte, error) {
	var m cbor.Map
	if sr := strings.TrimSpace(p.SegmentRoot); sr != "" {
		b, ok := decodeNotBeforeHash32(sr)
		if !ok {
			return nil, errors.New("provenance: segmentRoot must be non-zero 32-byte hex")
		}
		m = append(m, cbor.Pair{Key: provExtKeySegmentRoot, Val: b})
	}
	var err error
	m, err = AppendExtraPairs(m, provExtKnownKeys, p.Extra)
	if err != nil {
		return nil, fmt.Errorf("provenance: ext cbor: %w", err)
	}
	if len(m) == 0 {
		return nil, nil
	}
	return EncodeCBOR(m)
}

func decodeProvenanceExtCBOR(raw []byte, p *Provenance) error {
	if len(raw) == 0 {
		return errors.New("parse: empty provenance ext cbor")
	}
	v, err := DecodeCBOR(raw)
	if err != nil {
		return fmt.Errorf("parse: provenance ext cbor: %w", err)
	}
	m, extra, err := SplitCBORMap(v, provExtKnownKeys)
	if err != nil {
		return fmt.Errorf("parse: provenance ext keys: %w", err)
	}
	if srBytes, err := CBORBytes(m, provExtKeySegmentRoot); err != nil {
		return err
	} else if len(srBytes) > 0 {
		if len(srBytes) != 32 || EqualBytes(srBytes, Zero32Bytes()) {
			return errors.New("parse: invalid 32-byte segmentRoot in provenance ext")
		}
		p.SegmentRoot = hex.EncodeToString(srBytes)
	}
	p.Extra = extra
	return nil
}

func encodeProvenanceNotBefore(p Provenance) []byte {
	hashBytes, ok := decodeNotBeforeHash32(p.NotBeforeBlockHash)
	if !ok || p.NotBeforeHeight == 0 {
		return nil
	}
	buf := make([]byte, provenanceNotBeforeLen)
	binary.LittleEndian.PutUint32(buf[:4], p.NotBeforeHeight)
	copy(buf[4:], hashBytes)
	return buf
}

// parseProvenanceEpochAndBounds parses optional Slot 9 (SignerEpoch), Slot 10
// (NotBeforeHeight + NotBeforeBlockHash), and Slot 11 (odd-key CBOR extension map).
func parseProvenanceEpochAndBounds(b []byte, next int, p *Provenance) error {
	ep, afterEp, err := takeField(b, next)
	if err != nil {
		return err
	}
	switch len(ep) {
	case 0:
		if afterEp == len(b) {
			return errors.New("parse: invalid signerEpoch length")
		}
	case 8:
		p.SignerEpoch = binary.LittleEndian.Uint64(ep)
		if p.SignerEpoch == 0 {
			return errors.New("parse: non-canonical zero signerEpoch")
		}
	default:
		return errors.New("parse: invalid signerEpoch length")
	}
	if afterEp == len(b) {
		return nil
	}
	nb, afterNB, err := takeField(b, afterEp)
	if err != nil {
		return err
	}
	if len(nb) == 0 {
		if afterNB == len(b) {
			return errors.New("parse: invalid notBefore time-bound length")
		}
	} else {
		if len(nb) != provenanceNotBeforeLen {
			return errors.New("parse: invalid notBefore time-bound length")
		}
		h := binary.LittleEndian.Uint32(nb[:4])
		if h == 0 || EqualBytes(nb[4:36], Zero32Bytes()) {
			return errors.New("parse: non-canonical zero notBefore time bound")
		}
		p.NotBeforeHeight = h
		p.NotBeforeBlockHash = hex.EncodeToString(nb[4:36])
	}
	if afterNB == len(b) {
		return nil
	}
	extBytes, end, err := takeField(b, afterNB)
	if err != nil {
		return err
	}
	if end != len(b) {
		return errors.New("parse: trailing bytes in provenance")
	}
	return decodeProvenanceExtCBOR(extBytes, p)
}
