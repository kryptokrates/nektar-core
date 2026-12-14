package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// ProvenanceSigDomainV1 domain-separates all BRC-100 Owner signatures over Mem-Forever / iLang declaration blocks.
	ProvenanceSigDomainV1 = "nektar:provenance:v1"
)

var (
	// ErrProvenanceUnsigned indicates a block lacks an owner provenance tag or signature.
	ErrProvenanceUnsigned = errors.New("provenance: missing owner provenance or BRC-100 signature")
	// ErrProvenanceInvalidBlock indicates a malformed declaration block line.
	ErrProvenanceInvalidBlock = errors.New("provenance: malformed ::BLOCK{} declaration")
	// ErrHandoffSeqReplay indicates a ::PROGRESS block has a missing or stale handoff_seq below the active floor.
	ErrHandoffSeqReplay = errors.New("provenance: ::PROGRESS handoff_seq is below active anti-replay floor")
	// ErrHandoffExpired indicates a ::PROGRESS block's signed expires timestamp has passed.
	ErrHandoffExpired = errors.New("provenance: ::PROGRESS signature has expired")
)

// topDoorKindSet enumerates crown-jewel credential classes that NEVER auto-unlock from standing grants
// and must always trigger Attended ESCALATE (or single-use Owner OTP).
var topDoorKindSet = map[string]bool{
	"root":             true,
	"sudo":             true,
	"payment":          true,
	"account_security": true,
	"recovery_code":    true,
	"registrar":        true,
	"dns":              true,
	"age_identity":     true,
}

// IsTopDoorKind reports whether kind is a crown-jewel Top Door class.
func IsTopDoorKind(kind string) bool {
	k := strings.ToLower(strings.TrimSpace(kind))
	return topDoorKindSet[k]
}

// NormalizeDoorIdentifier canonicalizes a door name to Mem-Forever uppercase identifier form ([A-Z][A-Z0-9_]*).
func NormalizeDoorIdentifier(name string) string {
	s := strings.TrimSpace(name)
	s = strings.TrimPrefix(s, "@")
	s = strings.TrimPrefix(s, "{{")
	s = strings.TrimSuffix(s, "}}")
	var b strings.Builder
	lastUnderscore := false
	for _, r := range strings.ToUpper(s) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastUnderscore = false
		} else if !lastUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return ""
	}
	if out[0] >= '0' && out[0] <= '9' {
		return "K_" + out
	}
	return out
}

// IsOwnerProvenanceSource reports whether `by` claims owner-level authority (`owner_confirmed` or `owner_verbatim`).
func IsOwnerProvenanceSource(by string) bool {
	switch strings.ToLower(strings.TrimSpace(by)) {
	case "owner_confirmed", "owner_verbatim":
		return true
	default:
		return false
	}
}

// QuoteEvidenceKey computes Mem-Forever's 8-hex SHA-256 evidence quote key `q` over whitespace-normalized text.
func QuoteEvidenceKey(text string) string {
	norm := strings.Join(strings.Fields(strings.TrimSpace(text)), " ")
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:4])
}

var (
	reDeclBlockLine = regexp.MustCompile(`^::([A-Z][A-Z0-9_]*)\s*\{([^{}]*)\}\s*(?:\{([^{}]*)\})?\s*$`)
	reStateSplit    = regexp.MustCompile(`,\s*`)
	reItemSplit     = regexp.MustCompile(`\s*[;；]\s*`)
	reKeyPrefix     = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*:(.*)$`)
)

// CanonicalProvenanceBlock holds the parsed components of a single `::KIND{...}` declaration line.
type CanonicalProvenanceBlock struct {
	Kind       string            `json:"kind"`
	Entity     string            `json:"entity,omitempty"`
	Positional []string          `json:"positional,omitempty"`
	KV         map[string]string `json:"kv"`
	KeyOrder   []string          `json:"keyOrder,omitempty"`
	SigHex     string            `json:"sigHex,omitempty"`
	PubHintHex string            `json:"pubHintHex,omitempty"`
	Raw        string            `json:"raw"`
}

func splitFields(body, sep string) ([]string, map[string]string, []string) {
	var parts []string
	if sep == "," {
		// Split on commas that start a `key:` pair or follow the leading `@ENTITY`.
		rawParts := reStateSplit.Split(body, -1)
		for _, rp := range rawParts {
			rp = strings.TrimSpace(rp)
			if rp == "" {
				continue
			}
			if len(parts) > 0 && !reKeyPrefix.MatchString(rp) && !strings.HasPrefix(rp, "@") {
				parts[len(parts)-1] += ", " + rp
			} else {
				parts = append(parts, rp)
			}
		}
	} else {
		parts = strings.Split(body, "|")
	}
	var positional []string
	kv := make(map[string]string)
	var order []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if m := reKeyPrefix.FindStringSubmatch(p); m != nil {
			k := strings.TrimSpace(m[1])
			v := strings.TrimSpace(m[2])
			if _, exists := kv[k]; !exists {
				order = append(order, k)
			}
			kv[k] = v
		} else {
			positional = append(positional, p)
		}
	}
	return positional, kv, order
}

// ParseProvenanceBlock parses a single `::KIND{...}` line (including `::STATE{@X, k:v}`, `::DECIDE{@OWNER}{k:v}`,
// and positional or keyed `::PROGRESS{...}`).
func ParseProvenanceBlock(rawLine string) (*CanonicalProvenanceBlock, error) {
	trimmed := strings.TrimSpace(rawLine)
	m := reDeclBlockLine.FindStringSubmatch(trimmed)
	if m == nil {
		return nil, ErrProvenanceInvalidBlock
	}
	kind := m[1]
	head := strings.TrimSpace(m[2])
	extra := strings.TrimSpace(m[3])

	blk := &CanonicalProvenanceBlock{
		Kind: kind,
		KV:   make(map[string]string),
		Raw:  trimmed,
	}

	switch kind {
	case "STATE":
		pos, kv, ord := splitFields(head, ",")
		blk.Positional = pos
		if len(pos) > 0 {
			blk.Entity = pos[0]
		}
		blk.KV = kv
		blk.KeyOrder = ord
	case "DECIDE":
		blk.Entity = head
		pos, kv, ord := splitFields(extra, "|")
		blk.Positional = pos
		blk.KV = kv
		blk.KeyOrder = ord
	case "PROGRESS":
		pos, kv, ord := splitFields(head, "|")
		if len(kv) == 0 && len(pos) >= 2 {
			// Positional `::PROGRESS{date|done|next|unverified}` shorthand -> normalize to keyed map.
			keys := []string{"date", "done", "next", "unverified"}
			for i, val := range pos {
				if i < len(keys) {
					kv[keys[i]] = val
					ord = append(ord, keys[i])
				}
			}
			if _, ok := kv["unverified"]; !ok {
				kv["unverified"] = "none"
				ord = append(ord, "unverified")
			}
			pos = nil
		}
		blk.Positional = pos
		blk.KV = kv
		blk.KeyOrder = ord
	default:
		if extra != "" {
			blk.Entity = head
			pos, kv, ord := splitFields(extra, "|")
			blk.Positional = pos
			blk.KV = kv
			blk.KeyOrder = ord
		} else {
			pos, kv, ord := splitFields(head, "|")
			blk.Positional = pos
			if len(pos) > 0 {
				blk.Entity = pos[0]
			}
			blk.KV = kv
			blk.KeyOrder = ord
		}
	}

	blk.SigHex = strings.ToLower(strings.TrimSpace(blk.KV["sig"]))
	blk.PubHintHex = strings.ToLower(strings.TrimSpace(blk.KV["pub"]))
	return blk, nil
}

// BlockIdentityKey returns the canonical Mem-Forever block identity key `(kind, id...)` used for `--overlay`
// merging and mutation/deletion tracking across edits.
func (b *CanonicalProvenanceBlock) BlockIdentityKey() string {
	if b == nil {
		return ""
	}
	norm := func(s string) string {
		return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	}
	switch b.Kind {
	case "STATE", "GENE", "EXCLUDE":
		return b.Kind + "\x00" + norm(b.Entity)
	case "FACT":
		return "FACT\x00" + norm(b.KV["key"])
	case "LESSON":
		return "LESSON\x00" + norm(b.KV["id"])
	case "DECIDE":
		return "DECIDE\x00" + norm(b.Entity) + "\x00" + norm(b.KV["what"])
	case "BOUNDARY":
		return "BOUNDARY\x00" + strings.ToLower(norm(b.KV["never"]))
	case "PROGRESS":
		return "PROGRESS"
	case "EVIDENCE":
		return "EVIDENCE\x00" + norm(b.KV["q"])
	default:
		return b.Kind + "\x00" + norm(b.Raw)
	}
}

// ProvenanceBlockDigest computes the length-prefixed, collision-resistant 32-byte SHA-256 digest
// over `(ProvenanceSigDomainV1, normSpace, Kind, Entity, Positional, sorted KV excluding sig/pub)`.
func ProvenanceBlockDigest(space string, blk *CanonicalProvenanceBlock) [32]byte {
	normSpace := strings.ToLower(strings.TrimSpace(space))
	if normSpace == "" {
		normSpace = "default"
	}
	normWS := func(s string) string {
		return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	}

	var keys []string
	for k := range blk.KV {
		kl := strings.ToLower(strings.TrimSpace(k))
		if kl == "sig" || kl == "pub" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	chunks := make([][]byte, 0, 6+len(blk.Positional)+len(keys)*2)
	chunks = append(chunks,
		[]byte(ProvenanceSigDomainV1),
		Field([]byte(normSpace)),
		Field([]byte(blk.Kind)),
		Field([]byte(normWS(blk.Entity))),
		U64LE(uint64(len(blk.Positional))),
	)
	for _, p := range blk.Positional {
		chunks = append(chunks, Field([]byte(normWS(p))))
	}
	chunks = append(chunks, U64LE(uint64(len(keys))))
	for _, k := range keys {
		chunks = append(chunks, Field([]byte(strings.TrimSpace(k))), Field([]byte(normWS(blk.KV[k]))))
	}
	return sha256.Sum256(Concat(chunks...))
}

// FormatProvenanceBlock serializes a CanonicalProvenanceBlock back into a single canonical Mem-Forever line.
func FormatProvenanceBlock(blk *CanonicalProvenanceBlock) string {
	if blk == nil {
		return ""
	}
	seen := make(map[string]bool, len(blk.KV))
	var orderedKeys []string
	for _, k := range blk.KeyOrder {
		if _, ok := blk.KV[k]; ok && k != "sig" && k != "pub" && !seen[k] {
			seen[k] = true
			orderedKeys = append(orderedKeys, k)
		}
	}
	var extraKeys []string
	for k := range blk.KV {
		if k != "sig" && k != "pub" && !seen[k] {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)
	orderedKeys = append(orderedKeys, extraKeys...)
	if v := strings.TrimSpace(blk.KV["pub"]); v != "" {
		orderedKeys = append(orderedKeys, "pub")
	}
	if v := strings.TrimSpace(blk.SigHex); v != "" {
		blk.KV["sig"] = strings.ToLower(v)
		orderedKeys = append(orderedKeys, "sig")
	}

	switch blk.Kind {
	case "STATE":
		parts := make([]string, 0, len(blk.Positional)+len(orderedKeys))
		parts = append(parts, blk.Positional...)
		for _, k := range orderedKeys {
			parts = append(parts, fmt.Sprintf("%s:%s", k, blk.KV[k]))
		}
		return "::STATE{" + strings.Join(parts, ", ") + "}"
	case "DECIDE":
		parts := make([]string, 0, len(blk.Positional)+len(orderedKeys))
		parts = append(parts, blk.Positional...)
		for _, k := range orderedKeys {
			parts = append(parts, fmt.Sprintf("%s:%s", k, blk.KV[k]))
		}
		return fmt.Sprintf("::DECIDE{%s}{%s}", blk.Entity, strings.Join(parts, "|"))
	default:
		parts := make([]string, 0, len(blk.Positional)+len(orderedKeys))
		parts = append(parts, blk.Positional...)
		for _, k := range orderedKeys {
			parts = append(parts, fmt.Sprintf("%s:%s", k, blk.KV[k]))
		}
		return fmt.Sprintf("::%s{%s}", blk.Kind, strings.Join(parts, "|"))
	}
}

// PrepareBlockForOwnerSigning clones/parses rawBlockLine, applies kvOverrides (defaulting `by:owner_confirmed`),
// strips any stale `sig`, and returns the updated block plus its 32-byte signing digest.
func PrepareBlockForOwnerSigning(space, rawBlockLine string, kvOverrides map[string]string) (*CanonicalProvenanceBlock, [32]byte, error) {
	var zero [32]byte
	blk, err := ParseProvenanceBlock(rawBlockLine)
	if err != nil {
		return nil, zero, err
	}
	delete(blk.KV, "sig")
	blk.SigHex = ""
	for k, v := range kvOverrides {
		if _, exists := blk.KV[k]; !exists {
			blk.KeyOrder = append(blk.KeyOrder, k)
		}
		blk.KV[k] = v
	}
	if !IsOwnerProvenanceSource(blk.KV["by"]) {
		if _, exists := blk.KV["by"]; !exists {
			blk.KeyOrder = append(blk.KeyOrder, "by")
		}
		blk.KV["by"] = "owner_confirmed"
	}
	return blk, ProvenanceBlockDigest(space, blk), nil
}

// VerifyProvenanceBlockSignature verifies that rawBlockLine carries `by:owner_confirmed` (or `owner_verbatim`)
// and a valid strict low-S DER secp256k1 ECDSA signature `sig:<hex>` from pinnedOwnerPubHex over `(space, block)`.
func VerifyProvenanceBlockSignature(pinnedOwnerPubHex, space, rawBlockLine string) (*CanonicalProvenanceBlock, error) {
	pub := strings.ToLower(strings.TrimSpace(pinnedOwnerPubHex))
	if pub == "" {
		return nil, errors.New("provenance: pinned owner public key is empty")
	}
	blk, err := ParseProvenanceBlock(rawBlockLine)
	if err != nil {
		return nil, err
	}
	if !IsOwnerProvenanceSource(blk.KV["by"]) || blk.SigHex == "" {
		return nil, ErrProvenanceUnsigned
	}
	if blk.PubHintHex != "" && !strings.EqualFold(blk.PubHintHex, pub) {
		return nil, fmt.Errorf("provenance: block pub hint %s does not match pinned owner key %s", blk.PubHintHex, pub)
	}
	digest := ProvenanceBlockDigest(space, blk)
	if err := FastVerifyStrictHex(pub, blk.SigHex, digest[:]); err != nil {
		return nil, fmt.Errorf("provenance: owner ECDSA verification failed: %w", err)
	}
	return blk, nil
}

// SplitSemicolonItems splits Mem-Forever `;` / `；` separated lists, filtering empty and `"none"` / `"无"` placeholders.
func SplitSemicolonItems(raw string) []string {
	parts := reItemSplit.Split(strings.TrimSpace(raw), -1)
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || strings.EqualFold(p, "none") || p == "无" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// SplitScopeTags normalizes whitespace- or comma-separated scope tags to sorted unique lowercase strings.
func SplitScopeTags(raw string) []string {
	fields := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(raw)), func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t'
	})
	seen := make(map[string]bool, len(fields))
	var out []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" || f == "none" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// ParsedHandoffProgress holds structured, server-verifiable fields extracted from a `::PROGRESS{...}` block.
type ParsedHandoffProgress struct {
	Block           *CanonicalProvenanceBlock
	Date            string
	Done            string
	Next            string
	Unverified      string
	DoneItems       []string
	NextItems       []string
	UnverifiedItems []string
	Scope           []string
	HandoffSeq      uint64
	ExpiresAtUnix   int64
	By              string
	SigHex          string
}

// ParseHandoffProgressBlock parses and validates a `::PROGRESS{...}` declaration line.
func ParseHandoffProgressBlock(rawBlockLine string) (*ParsedHandoffProgress, error) {
	blk, err := ParseProvenanceBlock(rawBlockLine)
	if err != nil {
		return nil, err
	}
	if blk.Kind != "PROGRESS" {
		return nil, fmt.Errorf("provenance: expected ::PROGRESS block, got ::%s", blk.Kind)
	}
	p := &ParsedHandoffProgress{
		Block:           blk,
		Date:            strings.TrimSpace(blk.KV["date"]),
		Done:            strings.TrimSpace(blk.KV["done"]),
		Next:            strings.TrimSpace(blk.KV["next"]),
		Unverified:      strings.TrimSpace(blk.KV["unverified"]),
		DoneItems:       SplitSemicolonItems(blk.KV["done"]),
		NextItems:       SplitSemicolonItems(blk.KV["next"]),
		UnverifiedItems: SplitSemicolonItems(blk.KV["unverified"]),
		Scope:           SplitScopeTags(blk.KV["scope"]),
		By:              strings.TrimSpace(blk.KV["by"]),
		SigHex:          blk.SigHex,
	}
	if seqStr := strings.TrimSpace(blk.KV["handoff_seq"]); seqStr != "" && !strings.EqualFold(seqStr, "none") {
		seq, sErr := strconv.ParseUint(seqStr, 10, 64)
		if sErr != nil {
			return nil, fmt.Errorf("provenance: invalid handoff_seq %q: %w", seqStr, sErr)
		}
		p.HandoffSeq = seq
	}
	if expStr := strings.TrimSpace(blk.KV["expires"]); expStr != "" && !strings.EqualFold(expStr, "none") {
		if unixVal, uErr := strconv.ParseInt(expStr, 10, 64); uErr == nil {
			p.ExpiresAtUnix = unixVal
		} else if ts, tErr := time.Parse(time.RFC3339, expStr); tErr == nil {
			p.ExpiresAtUnix = ts.Unix()
		} else {
			return nil, fmt.Errorf("provenance: invalid expires %q (expected RFC3339 or unix seconds)", expStr)
		}
	}
	return p, nil
}

// VerifyFreshSignedHandoffProgress verifies the Owner's BRC-100 ECDSA signature on a `::PROGRESS` block
// AND enforces monotonic `handoff_seq >= max(1, minActiveSeq)` + optional `expires` anti-replay bounds.
func VerifyFreshSignedHandoffProgress(
	pinnedOwnerPubHex, space, rawProgressLine string,
	minActiveSeq uint64,
	nowUnix int64,
) (*ParsedHandoffProgress, error) {
	if _, err := VerifyProvenanceBlockSignature(pinnedOwnerPubHex, space, rawProgressLine); err != nil {
		return nil, err
	}
	prog, err := ParseHandoffProgressBlock(rawProgressLine)
	if err != nil {
		return nil, err
	}
	floor := minActiveSeq
	if floor == 0 {
		floor = 1
	}
	if prog.HandoffSeq == 0 || prog.HandoffSeq < floor {
		return prog, fmt.Errorf("%w: got handoff_seq=%d, required >= %d", ErrHandoffSeqReplay, prog.HandoffSeq, floor)
	}
	if prog.ExpiresAtUnix > 0 && nowUnix > prog.ExpiresAtUnix {
		return prog, fmt.Errorf("%w: expired at %d (now %d)", ErrHandoffExpired, prog.ExpiresAtUnix, nowUnix)
	}
	return prog, nil
}

// ProgressNextNamesDoor reports whether at least one active `next` item explicitly names `doorName`
// on strict identifier boundaries (`@DOOR`, `{{DOOR}}`, or standalone identifier token `DOOR`),
// preventing prefix-substring spoofing (e.g. `@PROD_DB_READONLY` will NOT match `@PROD_DB`).
func ProgressNextNamesDoor(nextItems []string, doorName string) bool {
	target := NormalizeDoorIdentifier(doorName)
	if target == "" {
		return false
	}
	isIdentChar := func(b byte) bool {
		return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	for _, item := range nextItems {
		up := strings.ToUpper(item)
		idx := 0
		for idx < len(up) {
			pos := strings.Index(up[idx:], target)
			if pos < 0 {
				break
			}
			abs := idx + pos
			end := abs + len(target)
			leftOK := abs == 0 || !isIdentChar(up[abs-1])
			rightOK := end == len(up) || !isIdentChar(up[end])
			if leftOK && rightOK {
				return true
			}
			idx = abs + 1
		}
	}
	return false
}

// DoorScopeSatisfied checks whether `doorScopes` lies inside the task's authorized scope.
// Security rule: when the `::PROGRESS` block declares `progressScopes`, that set is the ceiling
// (caller-supplied `requestedScopes` may narrow it, NEVER widen it!).
func DoorScopeSatisfied(doorScopes, requestedScopes, progressScopes []string) bool {
	normSet := func(tags []string) map[string]bool {
		m := make(map[string]bool, len(tags))
		for _, raw := range tags {
			for _, t := range SplitScopeTags(raw) {
				m[t] = true
			}
		}
		return m
	}
	doorSet := normSet(doorScopes)
	if len(doorSet) == 0 {
		return true
	}
	progSet := normSet(progressScopes)
	reqSet := normSet(requestedScopes)

	var effective map[string]bool
	switch {
	case len(progSet) > 0 && len(reqSet) > 0:
		// Intersection: requestedScopes cannot widen the Owner's signed progressScopes.
		effective = make(map[string]bool)
		for k := range reqSet {
			if progSet[k] {
				effective[k] = true
			}
		}
	case len(progSet) > 0:
		effective = progSet
	default:
		effective = reqSet
	}
	if len(effective) == 0 {
		return false
	}
	for k := range doorSet {
		if !effective[k] {
			return false
		}
	}
	return true
}
