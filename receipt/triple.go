package receipt

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

// Triple represents a canonical committed RDF-style assertion T_i = (s_i, p_i, o_i, l_i, H_i)
// optionally qualified by a clearance Level and a deontic, epistemic, or temporal Modality (Paper §§7-8).
type Triple struct {
	Subject   string         `json:"s"`
	Predicate string         `json:"p"`
	Object    string         `json:"o"`
	Level     int            `json:"level,omitempty"`
	Modality  *core.Modality `json:"modality,omitempty"`
	Hash      string         `json:"h,omitempty"` // 32-byte lowercase hex DSHA256(TagTripleV1 || CBOR(s,p,o,modality,level))
}

// Validate checks that Subject, Predicate, Object, and Level are valid canonical values.
func (t Triple) Validate() error {
	if strings.TrimSpace(t.Subject) == "" {
		return errors.New("reasoning: triple subject is required")
	}
	if strings.TrimSpace(t.Predicate) == "" {
		return errors.New("reasoning: triple predicate is required")
	}
	if strings.TrimSpace(t.Object) == "" {
		return errors.New("reasoning: triple object is required")
	}
	if t.Level < 0 || t.Level > 100 {
		return fmt.Errorf("reasoning: triple level %d out of [0, 100]", t.Level)
	}
	if t.Modality != nil {
		switch t.Modality.Kind {
		case "deontic", "epistemic", "temporal":
		default:
			return fmt.Errorf("reasoning: invalid modality kind %q", t.Modality.Kind)
		}
	}
	return nil
}

func (t Triple) cborBody() cbor.Map {
	m := cbor.Map{
		{Key: uint64(0), Val: strings.TrimSpace(t.Subject)},
		{Key: uint64(1), Val: strings.TrimSpace(t.Predicate)},
		{Key: uint64(2), Val: strings.TrimSpace(t.Object)},
	}
	if t.Modality != nil {
		m = append(m,
			cbor.Pair{Key: uint64(3), Val: t.Modality.Kind},
			cbor.Pair{Key: uint64(4), Val: t.Modality.Qualifier},
		)
	}
	if t.Level > 0 {
		m = append(m, cbor.Pair{Key: uint64(6), Val: uint64(t.Level)})
	}
	return m
}

// ComputeTripleHash computes the canonical RFC 8949 CBOR commitment hash H_i of triple t.
func ComputeTripleHash(t Triple) (string, error) {
	if err := t.Validate(); err != nil {
		return "", err
	}
	h, err := core.HashCBOR(core.TagTripleV1, t.cborBody())
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h), nil
}

// FinalizeTriple validates t and populates its canonical Hash field.
func FinalizeTriple(t Triple) (Triple, error) {
	h, err := ComputeTripleHash(t)
	if err != nil {
		return Triple{}, err
	}
	t.Subject = strings.TrimSpace(t.Subject)
	t.Predicate = strings.TrimSpace(t.Predicate)
	t.Object = strings.TrimSpace(t.Object)
	t.Hash = h
	return t, nil
}

// EncodeTripleCBOR encodes t (including its Hash) into canonical RFC 8949 CBOR.
func EncodeTripleCBOR(t Triple) ([]byte, error) {
	fin, err := FinalizeTriple(t)
	if err != nil {
		return nil, err
	}
	m := append(fin.cborBody(), cbor.Pair{Key: uint64(5), Val: fin.Hash})
	return core.EncodeCBOR(m)
}

var tripleKnownKeys = core.KnownKeyRange(0, 6)

func decodeOptionalTripleLevel(m map[uint64]cbor.Value) (int, error) {
	raw, ok := m[6]
	if !ok {
		return 0, nil
	}
	var rawAny any = raw
	switch v := rawAny.(type) {
	case uint64:
		if v > 100 {
			return 0, fmt.Errorf("triple: level %d out of [0, 100]", v)
		}
		return int(v), nil
	case int64:
		if v < 0 || v > 100 {
			return 0, fmt.Errorf("triple: level %d out of [0, 100]", v)
		}
		return int(v), nil
	case int:
		if v < 0 || v > 100 {
			return 0, fmt.Errorf("triple: level %d out of [0, 100]", v)
		}
		return v, nil
	default:
		return 0, fmt.Errorf("triple: field 6 expected integer, got %T", raw)
	}
}

// DecodeTripleCBOR decodes and cryptographically verifies a canonical CBOR Triple,
// rejecting unknown critical (even) keys while tolerating non-critical (odd) extensions.
func DecodeTripleCBOR(raw []byte) (Triple, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return Triple{}, fmt.Errorf("triple: decode cbor: %w", err)
	}
	m, _, err := core.SplitCBORMap(v, tripleKnownKeys)
	if err != nil {
		return Triple{}, fmt.Errorf("triple: %w", err)
	}
	getStr := func(k uint64) (string, bool, error) {
		val, ok := m[k]
		if !ok {
			return "", false, nil
		}
		s, ok := val.(string)
		if !ok {
			return "", false, fmt.Errorf("triple: field %d expected string, got %T", k, val)
		}
		return s, true, nil
	}
	s, _, err := getStr(0)
	if err != nil {
		return Triple{}, err
	}
	p, _, err := getStr(1)
	if err != nil {
		return Triple{}, err
	}
	o, _, err := getStr(2)
	if err != nil {
		return Triple{}, err
	}
	mk, hasMK, err := getStr(3)
	if err != nil {
		return Triple{}, err
	}
	mq, _, err := getStr(4)
	if err != nil {
		return Triple{}, err
	}
	h, _, err := getStr(5)
	if err != nil {
		return Triple{}, err
	}
	lvl, err := decodeOptionalTripleLevel(m)
	if err != nil {
		return Triple{}, err
	}
	tr := Triple{Subject: s, Predicate: p, Object: o, Level: lvl, Hash: h}
	if hasMK && mk != "" {
		tr.Modality = &core.Modality{Kind: mk, Qualifier: mq}
	}
	want, err := ComputeTripleHash(tr)
	if err != nil {
		return Triple{}, err
	}
	if !strings.EqualFold(want, tr.Hash) {
		return Triple{}, errors.New("triple: hash mismatch")
	}
	return tr, nil
}

// IsAssertoricModality reports whether m permits unconditional ground assertion of triple(S,P,O) / rdf_type(S,O).
// Non-assertoric modalities (e.g. deontic obligations/prohibitions or hypothetical/contested/alleged qualifiers)
// emit only modal_triple(Kind, Qualifier, S, P, O) + triple_modality(Hash, Kind, Qualifier) so hypothetical or
// deontic statements never masquerade as unconditional ABox facts (Paper §§7-8).
func IsAssertoricModality(m *core.Modality) bool {
	if m == nil {
		return true
	}
	kind := strings.ToLower(strings.TrimSpace(m.Kind))
	if kind == "deontic" || kind == "hypothetical" || kind == "counterfactual" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(m.Qualifier)) {
	case "hypothetical", "counterfactual", "contested", "alleged", "prohibited", "obligated", "pending", "retracted", "denied":
		return false
	default:
		return true
	}
}

// ToMangleAtoms translates a canonical Triple into sanitized, injection-proof ground Mangle atoms.
// Automatically emits rdf_type(s, o) when predicate is "rdf:type" / "type" / "isA" for assertoric triples
// so DL-Lite / OWL 2 RL rules operate over committed triples seamlessly, while non-assertoric modalities
// remain isolated inside modal_triple(Kind, Qualifier, S, P, O).
func (t Triple) ToMangleAtoms() ([]string, error) {
	fin, err := FinalizeTriple(t)
	if err != nil {
		return nil, err
	}
	var atoms []string
	if IsAssertoricModality(fin.Modality) {
		atoms = append(atoms, fmt.Sprintf("triple(%s, %s, %s)", strconv.Quote(fin.Subject), strconv.Quote(fin.Predicate), strconv.Quote(fin.Object)))
		lp := strings.ToLower(fin.Predicate)
		if lp == "rdf:type" || lp == "type" || lp == "isa" || lp == "http://www.w3.org/1999/02/22-rdf-syntax-ns#type" {
			atoms = append(atoms, fmt.Sprintf("rdf_type(%s, %s)", strconv.Quote(fin.Subject), strconv.Quote(fin.Object)))
		}
	}
	if fin.Modality != nil {
		atoms = append(atoms,
			fmt.Sprintf("modal_triple(%s, %s, %s, %s, %s)",
				strconv.Quote(fin.Modality.Kind),
				strconv.Quote(fin.Modality.Qualifier),
				strconv.Quote(fin.Subject),
				strconv.Quote(fin.Predicate),
				strconv.Quote(fin.Object)),
			fmt.Sprintf("triple_modality(%s, %s, %s)", strconv.Quote(fin.Hash), strconv.Quote(fin.Modality.Kind), strconv.Quote(fin.Modality.Qualifier)),
		)
	}
	// All predicates are fixed constants and all arguments are Go strconv.Quote string literals.
	valid := make([]string, 0, len(atoms))
	for _, a := range atoms {
		if strings.TrimSpace(a) == "" || strings.ContainsAny(a, "\r\n") {
			return nil, fmt.Errorf("reasoning: emitted triple atom failed ground check: %q", a)
		}
		valid = append(valid, a)
	}
	return valid, nil
}

// ParseNTripleLine parses a simple N-Triples line (`<s> <p> <o> .` or `<s> <p> "lit" .`) into a Triple.
func ParseNTripleLine(line string) (Triple, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return Triple{}, false
	}
	s = strings.TrimSpace(strings.TrimSuffix(s, "."))
	toks := make([]string, 0, 3)
	for len(s) > 0 && len(toks) < 3 {
		s = strings.TrimLeft(s, " \t")
		if len(s) == 0 {
			break
		}
		tok, rest, ok := parseNTripleToken(s)
		if !ok {
			return Triple{}, false
		}
		toks = append(toks, tok)
		s = rest
	}
	if len(toks) != 3 || strings.TrimSpace(s) != "" {
		return Triple{}, false
	}
	tr, err := FinalizeTriple(Triple{Subject: toks[0], Predicate: toks[1], Object: toks[2]})
	if err != nil {
		return Triple{}, false
	}
	return tr, true
}

func parseNTripleToken(s string) (string, string, bool) {
	switch s[0] {
	case '<':
		end := strings.IndexByte(s, '>')
		if end <= 1 {
			return "", "", false
		}
		return s[1:end], s[end+1:], true
	case '"':
		return parseNTripleQuotedLiteral(s)
	default:
		return "", "", false
	}
}

func parseNTripleQuotedLiteral(s string) (string, string, bool) {
	i := 1
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '"' {
			break
		}
		i++
	}
	if i >= len(s) {
		return "", "", false
	}
	unq, err := strconv.Unquote(s[:i+1])
	if err != nil {
		return "", "", false
	}
	return unq, s[i+1:], true
}
