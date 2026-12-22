package core

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
)

const provenanceNotBeforeLen = 36 // 4-byte LE height + 32-byte block hash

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

// parseProvenanceEpochAndBounds parses optional Slot 9 (SignerEpoch) and Slot 10
// (NotBeforeHeight + NotBeforeBlockHash lower time bound) while preserving exact
// canonical validation of pre-existing Provenance wire encodings.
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
	nb, end, err := takeField(b, afterEp)
	if err != nil {
		return err
	}
	if end != len(b) {
		return errors.New("parse: trailing bytes in provenance")
	}
	if len(nb) != provenanceNotBeforeLen {
		return errors.New("parse: invalid notBefore time-bound length")
	}
	h := binary.LittleEndian.Uint32(nb[:4])
	if h == 0 || EqualBytes(nb[4:36], Zero32Bytes()) {
		return errors.New("parse: non-canonical zero notBefore time bound")
	}
	p.NotBeforeHeight = h
	p.NotBeforeBlockHash = hex.EncodeToString(nb[4:36])
	return nil
}
