package core

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// DFATrapState marks a forbidden transition cell in CompiledDFA.Table (absorbing reject sink).
	DFATrapState uint8 = 0xFF
	// MaxDFATableBytes caps compiled transition matrices at <= 256 bytes (US12530205B2).
	MaxDFATableBytes = 256
)

// Canonical state indices in CanonicalAutomatonDFA (unifying Paper §3 AutomatonPhase with
// MemoryPacket lifecycle governance aliases without introducing a second state machine).
const (
	DFAStateGenesis            uint8 = 0 // "genesis"
	DFAStateQuarantine         uint8 = 1 // "ingested" (alias: "quarantine")
	DFAStatePublicPromoted     uint8 = 2 // "anchored" (alias: "public_promoted")
	DFAStateWorkingVerified    uint8 = 3 // "grounded" (alias: "working_verified")
	DFAStateSuperseded         uint8 = 4 // "revised"  (alias: "superseded")
	DFAStateHalted             uint8 = 5 // "halted"   (terminal accepting sink; all outgoing = 0xFF)
	DFAStateForgottenTombstone uint8 = 6 // "forgotten" (alias: "forgotten_tombstone"; absorbing sink = 0xFF)
)

// Canonical symbol indices in CanonicalAutomatonDFA.
const (
	DFASymRemember  uint8 = 0 // "remember"
	DFASymSnapshot  uint8 = 1 // "snapshot"
	DFASymAnchor    uint8 = 2 // "anchor"
	DFASymGround    uint8 = 3 // "ground"
	DFASymRevise    uint8 = 4 // "revise"
	DFASymForget    uint8 = 5 // "forget"    (shard-level note erasure -> revised)
	DFASymHalt      uint8 = 6 // "halt"      (anchored/grounded -> halted sink)
	DFASymTombstone uint8 = 7 // "tombstone" (active 1..4 -> forgotten absorbing sink)
)

// CompiledDFA encodes a deterministic finite automaton delta: Q x Sigma -> Q in a flat
// <= 256-byte matrix Table[q*NumSymbols + sigma] executable identically offline and in BSV Script.
type CompiledDFA struct {
	Version      uint8  `json:"v"`
	NumStates    uint8  `json:"numStates"`
	NumSymbols   uint8  `json:"numSymbols"`
	InitialState uint8  `json:"initialState"`
	AcceptMask   uint16 `json:"acceptMask"`
	Table        []byte `json:"table"`
}

var canonicalPhasesByIdx = [...]AutomatonPhase{
	DFAStateGenesis:            AutomatonPhaseGenesis,
	DFAStateQuarantine:         AutomatonPhaseIngested,
	DFAStatePublicPromoted:     AutomatonPhaseAnchored,
	DFAStateWorkingVerified:    AutomatonPhaseGrounded,
	DFAStateSuperseded:         AutomatonPhaseRevised,
	DFAStateHalted:             AutomatonPhaseHalted,
	DFAStateForgottenTombstone: AutomatonPhaseForgotten,
}

var canonicalDFA = buildCanonicalAutomatonDFA()

func buildCanonicalAutomatonDFA() CompiledDFA {
	const (
		numQ = 7
		numS = 8
	)
	tbl := make([]byte, numQ*numS)
	for i := range tbl {
		tbl[i] = DFATrapState
	}
	set := func(q, sym, next uint8) {
		tbl[int(q)*numS+int(sym)] = next
	}
	// State 0 (genesis): only accepts ingestion symbols (remember, snapshot) -> quarantine/ingested.
	set(DFAStateGenesis, DFASymRemember, DFAStateQuarantine)
	set(DFAStateGenesis, DFASymSnapshot, DFAStateQuarantine)

	// Active states 1..4 (ingested/quarantine, anchored/public_promoted, grounded/working_verified, revised/superseded).
	for _, q := range []uint8{DFAStateQuarantine, DFAStatePublicPromoted, DFAStateWorkingVerified, DFAStateSuperseded} {
		set(q, DFASymRemember, DFAStateQuarantine)
		set(q, DFASymSnapshot, DFAStateQuarantine)
		set(q, DFASymAnchor, DFAStatePublicPromoted)
		set(q, DFASymGround, DFAStateWorkingVerified)
		set(q, DFASymRevise, DFAStateSuperseded)
		set(q, DFASymForget, DFAStateSuperseded)
		set(q, DFASymTombstone, DFAStateForgottenTombstone)
	}
	// Halt is reachable strictly from accepting live states (anchored/public_promoted or grounded/working_verified).
	set(DFAStatePublicPromoted, DFASymHalt, DFAStateHalted)
	set(DFAStateWorkingVerified, DFASymHalt, DFAStateHalted)
	// States 5 (halted) and 6 (forgotten/tombstone) leave all 8 outgoing cells at 0xFF (absorbing sinks).

	acceptMask := uint16(1<<DFAStatePublicPromoted) |
		uint16(1<<DFAStateWorkingVerified) |
		uint16(1<<DFAStateHalted) |
		uint16(1<<DFAStateForgottenTombstone)

	return CompiledDFA{
		Version:      1,
		NumStates:    numQ,
		NumSymbols:   numS,
		InitialState: DFAStateGenesis,
		AcceptMask:   acceptMask,
		Table:        tbl,
	}
}

// CanonicalAutomatonDFA returns a copy of the single canonical 56-byte Nektar lifecycle DFA.
func CanonicalAutomatonDFA() CompiledDFA {
	cp := canonicalDFA
	cp.Table = append([]byte(nil), canonicalDFA.Table...)
	return cp
}

// Validate checks structural soundness and <= 256-byte size bounds of a CompiledDFA (fail-closed RC2).
func (d CompiledDFA) Validate() error {
	if d.NumStates == 0 || d.NumStates > 16 || d.NumSymbols == 0 || d.NumSymbols > 16 {
		return errors.New("core: CompiledDFA dimensions must be in 1..16")
	}
	wantLen := int(d.NumStates) * int(d.NumSymbols)
	if len(d.Table) == 0 || len(d.Table) > MaxDFATableBytes || len(d.Table) != wantLen {
		return fmt.Errorf("core: CompiledDFA table length %d invalid (want %d <= %d)", len(d.Table), wantLen, MaxDFATableBytes)
	}
	if d.InitialState >= d.NumStates {
		return errors.New("core: CompiledDFA initialState out of bounds")
	}
	for i, cell := range d.Table {
		if cell != DFATrapState && cell >= d.NumStates {
			return fmt.Errorf("core: CompiledDFA cell[%d]=%d exceeds numStates=%d", i, cell, d.NumStates)
		}
	}
	return nil
}

// TableHash returns the domain-separated DSHA-256 commitment of the compiled DFA matrix.
func (d CompiledDFA) TableHash() ([32]byte, error) {
	var out [32]byte
	if err := d.Validate(); err != nil {
		return out, err
	}
	loMask := uint8(d.AcceptMask & 0xff) // #nosec G115 -- masked to 8 bits
	hiMask := uint8(d.AcceptMask >> 8)   // #nosec G115 -- upper 8 bits of uint16
	hdr := []byte{d.Version, d.NumStates, d.NumSymbols, d.InitialState, loMask, hiMask}
	sum := DSHA256(Concat([]byte("nektar:dfa-matrix:v1"), hdr, d.Table))
	copy(out[:], sum)
	return out, nil
}

// Step evaluates one byte-matrix lookup delta(q, sigma) -> (nextQ, ok).
func (d CompiledDFA) Step(q, sigma uint8) (uint8, bool) {
	if d.NumStates == 0 || d.NumSymbols == 0 || q >= d.NumStates || sigma >= d.NumSymbols {
		return DFATrapState, false
	}
	idx := int(q)*int(d.NumSymbols) + int(sigma)
	if idx < 0 || idx >= len(d.Table) {
		return DFATrapState, false
	}
	next := d.Table[idx]
	if next == DFATrapState || next >= d.NumStates {
		return DFATrapState, false
	}
	return next, true
}

// IsAcceptingStateIndex reports whether state index q belongs to AcceptMask F.
func (d CompiledDFA) IsAcceptingStateIndex(q uint8) bool {
	if q >= d.NumStates || q >= 16 {
		return false
	}
	return (d.AcceptMask & (uint16(1) << q)) != 0
}

// AutomatonPhaseIndex maps an AutomatonPhase (including governance aliases) to its canonical row 0..6.
func AutomatonPhaseIndex(p AutomatonPhase) (uint8, bool) {
	switch strings.ToLower(strings.TrimSpace(string(p))) {
	case "", string(AutomatonPhaseGenesis):
		return DFAStateGenesis, true
	case string(AutomatonPhaseIngested), "quarantine":
		return DFAStateQuarantine, true
	case string(AutomatonPhaseAnchored), "public_promoted":
		return DFAStatePublicPromoted, true
	case string(AutomatonPhaseGrounded), "working_verified":
		return DFAStateWorkingVerified, true
	case string(AutomatonPhaseRevised), "superseded":
		return DFAStateSuperseded, true
	case string(AutomatonPhaseHalted):
		return DFAStateHalted, true
	case string(AutomatonPhaseForgotten), "forgotten_tombstone":
		return DFAStateForgottenTombstone, true
	default:
		return DFATrapState, false
	}
}

// AutomatonSymbolIndex maps an AutomatonSymbol (including governance aliases) to its canonical column 0..7.
func AutomatonSymbolIndex(sym AutomatonSymbol) (uint8, bool) {
	switch strings.ToLower(strings.TrimSpace(string(sym))) {
	case string(AutomatonSymRemember):
		return DFASymRemember, true
	case string(AutomatonSymSnapshot):
		return DFASymSnapshot, true
	case string(AutomatonSymAnchor), "promote_public":
		return DFASymAnchor, true
	case string(AutomatonSymGround), "verify_working":
		return DFASymGround, true
	case string(AutomatonSymRevise), "supersede":
		return DFASymRevise, true
	case string(AutomatonSymForget):
		return DFASymForget, true
	case string(AutomatonSymHalt):
		return DFASymHalt, true
	case string(AutomatonSymTombstone), "forget_tombstone":
		return DFASymTombstone, true
	default:
		return DFATrapState, false
	}
}

// EvalPhase evaluates delta(cur, sym) strictly through the compiled byte matrix d.Table.
func (d CompiledDFA) EvalPhase(cur AutomatonPhase, sym AutomatonSymbol) (AutomatonPhase, bool) {
	if strings.TrimSpace(string(sym)) == "" {
		return "", false
	}
	if cur != "" && strings.TrimSpace(string(cur)) == "" {
		return "", false
	}
	qIdx, okQ := AutomatonPhaseIndex(cur)
	sIdx, okS := AutomatonSymbolIndex(sym)
	if !okQ || !okS {
		return "", false
	}
	nextIdx, okStep := d.Step(qIdx, sIdx)
	if !okStep || int(nextIdx) >= len(canonicalPhasesByIdx) {
		return "", false
	}
	return canonicalPhasesByIdx[nextIdx], true
}
