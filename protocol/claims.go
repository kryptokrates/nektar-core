package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

const (
	// MPEClaimsCountKey records the total number of committed atomic claims inside a fragment's MPE tree.
	MPEClaimsCountKey = "claims/count"
)

var (
	tagClaimV1         = []byte("nektar:claim:v1")
	tagMPEClaimKeyV1   = []byte("nektar:mpe-claim-key:v1")
	tagMPEClaimIdxV1   = []byte("nektar:mpe-claim-idx:v1")
	tagMPEClaimBlindV1 = []byte("nektar:mpe-claim-commit:v1")
)

// AORGKind classifies a Knowledge Fragment vertex K_i in the Append-Only Reasoning Graph (arXiv:2506.13246, AORG.tla).
type AORGKind string

const (
	AORGEpisode    AORGKind = "episode"
	AORGDerived    AORGKind = "derived"
	AORGRefinement AORGKind = "refinement"
)

// ClassifyAORGKind deterministically classifies a vertex's AORG role from its committed DAG edges.
func ClassifyAORGKind(edges []core.RefinementEdge) AORGKind {
	if len(edges) == 0 {
		return AORGEpisode
	}
	for _, e := range edges {
		switch e.Kind {
		case core.RefinementSupersedes, core.RefinementContradicts, core.RefinementQualifies, core.RefinementRefines:
			return AORGRefinement
		}
	}
	return AORGDerived
}

// IntPtr allocates and returns a pointer to v (used for 0-based claim index pointers where 0 != nil).
//
//go:fix inline
func IntPtr(v int) *int {
	return new(v)
}

// AtomicClaim represents one atomic assertion \phi_{i,k} committed inside fragment K_i's internal MPE tree M_i.
type AtomicClaim struct {
	Index       int                 `json:"index"`
	Text        string              `json:"text"`
	StartOffset int                 `json:"startOffset"`
	EndOffset   int                 `json:"endOffset"`
	Literal     string              `json:"literal,omitempty"`
	ClaimHash   string              `json:"claimHash"`
	Assertion   *CanonicalAssertion `json:"assertion,omitempty"`
}

// ExplicitClaimInput allows callers (e.g. GroundedAnswer or structured Remember) to supply pre-segmented claims.
type ExplicitClaimInput struct {
	Text      string
	Literal   string
	Assertion *CanonicalAssertion
}

// MPEClaimKey returns the canonical lexicographically ordered MPE field key for claim index k ("claim/0000".."claim/0255").
func MPEClaimKey(index int) string {
	return fmt.Sprintf("claim/%04d", index)
}

func normalizeClaimWhitespace(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func claimIdxU32(index int) uint32 {
	if index <= 0 {
		return 0
	}
	if index > core.MaxClaimsPerFragment {
		return core.MaxClaimsPerFragment
	}
	return uint32(index)
}

// ComputeClaimHash returns the canonical 32-byte lowercase hex digest of an atomic claim at index.
func ComputeClaimHash(index int, text, literal string) string {
	normText := normalizeClaimWhitespace(text)
	normLit := strings.TrimSpace(literal)
	digest := core.DSHA256(core.Concat(
		tagClaimV1,
		core.U32LE(claimIdxU32(index)),
		core.Field([]byte(normText)),
		core.Field([]byte(normLit)),
	))
	return core.ToHex(digest)
}

var nonTerminatingAbbrevs = map[string]bool{
	"e.g.": true, "i.e.": true, "etc.": true, "vs.": true, "cf.": true,
	"dr.": true, "mr.": true, "mrs.": true, "ms.": true, "prof.": true,
	"inc.": true, "ltd.": true, "co.": true, "no.": true, "nr.": true,
	"fig.": true, "sec.": true, "approx.": true, "ca.": true,
	"z.b.": true, "d.h.": true, "u.a.": true, "bzw.": true, "inkl.": true, "ggf.": true,
}

func trimSpanBounds(text string, start, end int) (int, int) {
	for start < end {
		r, w := utf8.DecodeRuneInString(text[start:end])
		if !unicode.IsSpace(r) {
			break
		}
		start += w
	}
	for end > start {
		r, w := utf8.DecodeLastRuneInString(text[start:end])
		if !unicode.IsSpace(r) {
			break
		}
		end -= w
	}
	return start, end
}

func stripBulletPrefixBounds(text string, start, end int) int {
	sub := text[start:end]
	for _, pfx := range []string{"- ", "* ", "• "} {
		if strings.HasPrefix(sub, pfx) {
			ns, _ := trimSpanBounds(text, start+len(pfx), end)
			if ns < end {
				return ns
			}
		}
	}
	return start
}

func endsWithAbbrevOrNumberDot(text string, segStart, dotPos int) bool {
	// Numbered list prefix like "1." or "42." at segment start.
	prefix := strings.TrimSpace(text[segStart : dotPos+1])
	if len(prefix) > 1 {
		allDigits := true
		for i := 0; i < len(prefix)-1; i++ {
			if prefix[i] < '0' || prefix[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	// Last whitespace-delimited token ending at dotPos.
	tokStart := dotPos
	for tokStart > segStart {
		r, w := utf8.DecodeLastRuneInString(text[segStart:tokStart])
		if unicode.IsSpace(r) || r == '(' || r == '[' || r == '"' || r == '\'' {
			break
		}
		tokStart -= w
	}
	tok := strings.ToLower(text[tokStart : dotPos+1])
	return nonTerminatingAbbrevs[tok]
}

func isSentenceBoundary(text string, segStart, idx int) (bool, int) {
	ch := text[idx]
	if ch != '.' && ch != '!' && ch != '?' {
		return false, 0
	}
	// Consume consecutive terminal punctuation (e.g. "..." or "?!").
	endPunct := idx + 1
	for endPunct < len(text) && (text[endPunct] == '.' || text[endPunct] == '!' || text[endPunct] == '?') {
		endPunct++
	}
	// Decimal numbers, versions, or domains like "99.95%", "v2.3", "nektar.run": '.' followed directly by non-space alnum.
	if endPunct < len(text) {
		nextRune, _ := utf8.DecodeRuneInString(text[endPunct:])
		if unicode.IsLetter(nextRune) || unicode.IsDigit(nextRune) {
			return false, 0
		}
	}
	if ch == '.' && endPunct == idx+1 && endsWithAbbrevOrNumberDot(text, segStart, idx) {
		return false, 0
	}
	// Include trailing closing quote/paren immediately attached to sentence punctuation.
	for endPunct < len(text) && (text[endPunct] == '"' || text[endPunct] == '\'' || text[endPunct] == ')') {
		endPunct++
	}
	if endPunct >= len(text) {
		return true, endPunct
	}
	nextRune, w := utf8.DecodeRuneInString(text[endPunct:])
	if !unicode.IsSpace(nextRune) {
		return false, 0
	}
	// Look ahead past horizontal whitespace for sentence-starting rune.
	probe := endPunct + w
	for probe < len(text) {
		r, rw := utf8.DecodeRuneInString(text[probe:])
		if !unicode.IsSpace(r) {
			if unicode.IsUpper(r) || unicode.IsDigit(r) || r == '"' || r == '\'' || r == '(' || r == '[' || r == '#' {
				return true, endPunct
			}
			return false, 0
		}
		probe += rw
	}
	return true, endPunct
}

func splitLineIntoSentenceSpans(text string, lineStart, lineEnd int) [][2]int {
	var spans [][2]int
	segStart := lineStart
	for i := lineStart; i < lineEnd; i++ {
		ok, boundaryEnd := isSentenceBoundary(text, segStart, i)
		if !ok {
			continue
		}
		if boundaryEnd > lineEnd {
			boundaryEnd = lineEnd
		}
		s, e := trimSpanBounds(text, segStart, boundaryEnd)
		s = stripBulletPrefixBounds(text, s, e)
		if s < e {
			spans = append(spans, [2]int{s, e})
		}
		segStart = boundaryEnd
		i = boundaryEnd - 1
	}
	if segStart < lineEnd {
		s, e := trimSpanBounds(text, segStart, lineEnd)
		s = stripBulletPrefixBounds(text, s, e)
		if s < e {
			spans = append(spans, [2]int{s, e})
		}
	}
	return spans
}

// SegmentAtomicClaims deterministically decomposes text into 1..MaxClaimsPerFragment atomic claims
// with exact UTF-8 byte spans [StartOffset, EndOffset) such that text[c.StartOffset:c.EndOffset] == c.Text.
func SegmentAtomicClaims(text string) []AtomicClaim {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var rawSpans [][2]int
	lineStart := 0
	for i := 0; i <= len(text); i++ {
		if i == len(text) || text[i] == '\n' {
			s, e := trimSpanBounds(text, lineStart, i)
			if s < e {
				// Skip markdown heading-only dividers like "---" while preserving substantive headings/lines.
				trimmed := text[s:e]
				if strings.Trim(trimmed, "-=*_") != "" {
					rawSpans = append(rawSpans, splitLineIntoSentenceSpans(text, s, e)...)
				}
			}
			lineStart = i + 1
		}
	}
	if len(rawSpans) == 0 {
		s, e := trimSpanBounds(text, 0, len(text))
		if s >= e {
			return nil
		}
		rawSpans = [][2]int{{s, e}}
	}
	// Cap at MaxClaimsPerFragment by merging any excess tail into the final claim span so zero text is dropped.
	if len(rawSpans) > core.MaxClaimsPerFragment {
		lastStart := rawSpans[core.MaxClaimsPerFragment-1][0]
		lastEnd := rawSpans[len(rawSpans)-1][1]
		rawSpans = append(rawSpans[:core.MaxClaimsPerFragment-1], [2]int{lastStart, lastEnd})
	}
	out := make([]AtomicClaim, len(rawSpans))
	for idx, sp := range rawSpans {
		claimText := text[sp[0]:sp[1]]
		out[idx] = AtomicClaim{
			Index:       idx,
			Text:        claimText,
			StartOffset: sp[0],
			EndOffset:   sp[1],
			ClaimHash:   ComputeClaimHash(idx, claimText, ""),
		}
	}
	return out
}

// BuildExplicitAtomicClaims constructs canonical AtomicClaims from caller-supplied claim specs,
// anchoring exact UTF-8 byte spans inside fullText whenever verbatim matches exist.
func BuildExplicitAtomicClaims(fullText string, specs []ExplicitClaimInput) []AtomicClaim {
	if len(specs) == 0 {
		return SegmentAtomicClaims(fullText)
	}
	limit := min(len(specs), core.MaxClaimsPerFragment)
	out := make([]AtomicClaim, 0, limit)
	searchFrom := 0
	for i := range limit {
		t := strings.TrimSpace(specs[i].Text)
		lit := strings.TrimSpace(specs[i].Literal)
		if t == "" && lit == "" {
			continue
		}
		idx := len(out)
		start, end := 0, 0
		if t != "" && fullText != "" {
			if pos := strings.Index(fullText[searchFrom:], t); pos >= 0 {
				start = searchFrom + pos
				end = start + len(t)
				searchFrom = end
			} else if posAll := strings.Index(fullText, t); posAll >= 0 {
				start = posAll
				end = start + len(t)
			}
		}
		var normAssert *CanonicalAssertion
		if specs[i].Assertion != nil {
			cp := *specs[i].Assertion
			cp.Index = idx
			na := NormalizeAssertion(cp)
			normAssert = &na
		}
		out = append(out, AtomicClaim{
			Index:       idx,
			Text:        t,
			StartOffset: start,
			EndOffset:   end,
			Literal:     lit,
			ClaimHash:   ComputeClaimHash(idx, t, lit),
			Assertion:   normAssert,
		})
	}
	return out
}

// DeriveClaimBlindingToken derives an independent 256-bit PRF blinding token B_k for claim index k
// of an encrypted (CLKA/Borg) fragment from secret plaintext data and committed HDP.
// Knowing B_k for a selectively disclosed claim k reveals zero bits about any B_j (j != k).
func DeriveClaimBlindingToken(data, hdp []byte, index int) [32]byte {
	masterKey := core.SHA256(core.Concat(tagMPEClaimKeyV1, core.Field(data), core.Field(hdp)))
	mac := hmac.New(sha256.New, masterKey)
	_, _ = mac.Write(tagMPEClaimIdxV1)
	_, _ = mac.Write(core.U32LE(claimIdxU32(index)))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func computePrivateClaimCommitment(blindingToken [32]byte, index int, claimHashHex string) string {
	mac := hmac.New(sha256.New, blindingToken[:])
	_, _ = mac.Write(tagMPEClaimBlindV1)
	_, _ = mac.Write(core.U32LE(claimIdxU32(index)))
	_, _ = mac.Write([]byte(strings.ToLower(strings.TrimSpace(claimHashHex))))
	return hex.EncodeToString(mac.Sum(nil))
}

// EncodeMPEClaimValue produces the canonical MPE leaf value bytes for claim c under key MPEClaimKey(c.Index).
// For public fragments, commits canonical JSON of AtomicClaim; for encrypted (CLKA/Borg) fragments, commits
// a PRF-blinded 256-bit HMAC commitment so undisclosed sibling hashes in selective MPE proofs resist dictionary attacks.
func EncodeMPEClaimValue(c AtomicClaim, encrypted bool, data, hdp []byte) ([]byte, error) {
	if !encrypted {
		// Omit Assertion from "claim/<04d>" so legacy and v17 claim leaves remain byte-for-byte identical;
		// typed assertions are committed under their dedicated "assert/<04d>" MPE keys.
		plainClaim := c
		plainClaim.Assertion = nil
		return core.CanonicalJSON(plainClaim)
	}
	tok := DeriveClaimBlindingToken(data, hdp, c.Index)
	return core.CanonicalJSON(map[string]any{
		"blinded":    true,
		"commitment": computePrivateClaimCommitment(tok, c.Index, c.ClaimHash),
		"index":      c.Index,
	})
}

// AppendClaimsToMPEFields writes "claims/count", "claim/0000".."claim/<m-1>", and (when present)
// "asserts/count" + "assert/<04d>" into an MPE field map.
func AppendClaimsToMPEFields(fields map[string][]byte, claims []AtomicClaim, encrypted bool, data, hdp []byte) error {
	if len(claims) == 0 {
		return nil
	}
	if len(claims) > core.MaxClaimsPerFragment {
		return fmt.Errorf("claims: count %d exceeds max %d", len(claims), core.MaxClaimsPerFragment)
	}
	fields[MPEClaimsCountKey] = []byte(strconv.Itoa(len(claims)))
	assertCount := 0
	for _, c := range claims {
		val, err := EncodeMPEClaimValue(c, encrypted, data, hdp)
		if err != nil {
			return fmt.Errorf("claims: encode MPE claim %d: %w", c.Index, err)
		}
		fields[MPEClaimKey(c.Index)] = val
		if c.Assertion != nil {
			ca := *c.Assertion
			ca.Index = c.Index
			aval, aErr := EncodeMPEAssertionValue(ca, encrypted, data, hdp)
			if aErr != nil {
				return fmt.Errorf("claims: encode MPE assertion %d: %w", c.Index, aErr)
			}
			fields[MPEAssertionKey(c.Index)] = aval
			assertCount++
		}
	}
	if assertCount > 0 {
		fields[MPEAssertionsCountKey] = []byte(strconv.Itoa(assertCount))
	}
	return nil
}

// VerifyDisclosedClaimField verifies that a selectively disclosed MPE field ("claim/<04d>")
// cryptographically matches claim (either public plaintext JSON or private PRF-blinded opening).
func VerifyDisclosedClaimField(field merkle.DisclosedField, claim AtomicClaim, blindingTokenHex string) error {
	wantKey := MPEClaimKey(claim.Index)
	if field.Key != wantKey {
		return fmt.Errorf("claims: disclosed field key %q mismatches %q", field.Key, wantKey)
	}
	wantHash := ComputeClaimHash(claim.Index, claim.Text, claim.Literal)
	if claim.ClaimHash != "" && !strings.EqualFold(claim.ClaimHash, wantHash) {
		return fmt.Errorf("claims: claim %d hash mismatch", claim.Index)
	}
	plainClaim := claim
	plainClaim.ClaimHash = wantHash
	plainClaim.Assertion = nil

	if strings.TrimSpace(blindingTokenHex) == "" {
		wantVal, err := core.CanonicalJSON(plainClaim)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(field.Value, wantVal) != 1 {
			return fmt.Errorf("claims: public MPE leaf value mismatch for %s", wantKey)
		}
		return nil
	}
	tokBytes, err := hex.DecodeString(strings.TrimSpace(blindingTokenHex))
	if err != nil || len(tokBytes) != 32 {
		return errors.New("claims: blindingTokenHex must be 32-byte hex")
	}
	var tok [32]byte
	copy(tok[:], tokBytes)
	var payload struct {
		Blinded    bool   `json:"blinded"`
		Commitment string `json:"commitment"`
		Index      int    `json:"index"`
	}
	if err := json.Unmarshal(field.Value, &payload); err != nil {
		return fmt.Errorf("claims: decode blinded MPE leaf: %w", err)
	}
	if !payload.Blinded || payload.Index != claim.Index {
		return errors.New("claims: invalid blinded MPE leaf metadata")
	}
	wantCommit := computePrivateClaimCommitment(tok, claim.Index, wantHash)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(payload.Commitment)), []byte(wantCommit)) != 1 {
		return fmt.Errorf("claims: blinded MPE commitment mismatch for %s", wantKey)
	}
	return nil
}
