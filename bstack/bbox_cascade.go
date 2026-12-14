package bstack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lightwebinc/bbox/boxrec"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// BboxCascadeBox is the LightBSV `bbox` box name (`boxrec.CheckBox("cascade") == nil`)
	// carrying BRC-169 signed + BRC-78 encrypted AORG cascade notifications.
	BboxCascadeBox = "cascade"

	// BboxCascadeExt is the application extension member (`boxrec.Plaintext.Extension("nektarCascade")`)
	// carrying structured cascade lineage & diff coordinates inside encrypted `boxrec.Plaintext`.
	BboxCascadeExt = "nektarCascade"

	// BboxCascadeSubBox is the LightBSV `bbox` box name (`boxrec.CheckBox("cascade_sub") == nil`)
	// carrying authenticated downstream capsule watcher registrations across multi-hop Hubs.
	BboxCascadeSubBox = "cascade_sub"

	// BboxCascadeSubExt is the application extension member (`boxrec.Plaintext.Extension("nektarCascadeSub")`).
	BboxCascadeSubExt = "nektarCascadeSub"

	// DefaultBboxCascadeOffice is the default normalized BRC-87 office name for local vault cascade envelopes.
	DefaultBboxCascadeOffice = "nektar_cascade"

	// MaxNetworkCascadeHops bounds transitive agent-to-agent knowledge supply-chain cascade hops.
	MaxNetworkCascadeHops = 4

	// MaxCascadePremiseTextBytes bounds inline replacement premise text inside a 16 KiB boxrec.Envelope.
	MaxCascadePremiseTextBytes = 4096
)

// BboxCascadeNoticeSpec describes one AORG dependent-note cascade update or upstream premise notice
// sealed inside a LightBSV `bbe\x01` `boxrec.Envelope`.
//
// When HopDepth == 0 (local self-sealed vault inbox notice), DerivedShard and OldDerivedSeq identify
// the recipient's local impacted note. When HopDepth >= 1 (cross-peer upstream premise notification),
// DerivedShard and OldDerivedSeq may be omitted so the recipient's private derived notes are never
// disclosed to the upstream publisher.
type BboxCascadeNoticeSpec struct {
	Status           string   `json:"status"` // "updated" | "needs_review"
	OriginEventID    string   `json:"originEventId,omitempty"`
	HopDepth         int      `json:"hopDepth,omitempty"`
	GenesisShardID   string   `json:"genesisShardId,omitempty"`
	PremiseShard     string   `json:"premiseShard"`
	OldPremiseSeq    int64    `json:"oldPremiseSeq"`
	NewPremiseSeq    int64    `json:"newPremiseSeq,omitempty"`
	OldPremiseHDP    string   `json:"oldPremiseHdp,omitempty"`
	NewPremiseHDP    string   `json:"newPremiseHdp,omitempty"`
	NewPremiseText   string   `json:"newPremiseText,omitempty"`
	DerivedShard     string   `json:"derivedShard,omitempty"`
	OldDerivedSeq    int64    `json:"oldDerivedSeq,omitempty"`
	NewDerivedSeq    int64    `json:"newDerivedSeq,omitempty"`
	PrevRev          int      `json:"prevRev,omitempty"`
	NewRev           int      `json:"newRev,omitempty"`
	OldEntity        string   `json:"oldEntity,omitempty"`
	NewEntity        string   `json:"newEntity,omitempty"`
	Summary          string   `json:"summary"`
	Reason           string   `json:"reason,omitempty"`
	PremiseStoreRoot string   `json:"premiseStoreRoot,omitempty"`
	CommitHash       string   `json:"commitHash,omitempty"`
	VisitedPubs      []string `json:"visitedPubs,omitempty"`
	RelaySecretHex   string   `json:"relaySecretHex,omitempty"`
}

// BboxCascadeSubSpec registers a downstream buyer/importer as an authenticated cascade watcher
// for an upstream publisher's Memory repo / GenesisShardID over `tm_bbox_<office>`.
type BboxCascadeSubSpec struct {
	UpstreamRepo     string   `json:"upstreamRepo"`
	GenesisShardID   string   `json:"genesisShardId,omitempty"`
	SubscriberOffice string   `json:"subscriberOffice,omitempty"`
	SubscriberHosts  []string `json:"subscriberHosts,omitempty"`
	AllowTextSync    bool     `json:"allowTextSync"`
	RelaySecretHex   string   `json:"relaySecretHex,omitempty"`
}

func validateCascadeNoticeSpec(spec BboxCascadeNoticeSpec) error {
	if spec.Status != "updated" && spec.Status != "needs_review" {
		return fmt.Errorf("bbox cascade: invalid status %q", spec.Status)
	}
	if spec.HopDepth < 0 || spec.HopDepth > MaxNetworkCascadeHops {
		return fmt.Errorf("bbox cascade: hopDepth %d outside 0..%d", spec.HopDepth, MaxNetworkCascadeHops)
	}
	if strings.TrimSpace(spec.PremiseShard) == "" || spec.OldPremiseSeq <= 0 {
		return errors.New("bbox cascade: premiseShard and oldPremiseSeq required")
	}
	if spec.HopDepth == 0 && (strings.TrimSpace(spec.DerivedShard) == "" || spec.OldDerivedSeq <= 0) {
		return errors.New("bbox cascade: local hopDepth=0 notice requires derivedShard and oldDerivedSeq")
	}
	if len(spec.NewPremiseText) > MaxCascadePremiseTextBytes {
		return fmt.Errorf("bbox cascade: newPremiseText exceeds %d bytes", MaxCascadePremiseTextBytes)
	}
	return nil
}

func normalizeVisitedPubList(pubs []string) []string {
	var out []string
	for _, raw := range pubs {
		for tok := range strings.SplitSeq(raw, ",") {
			p := strings.ToLower(strings.TrimSpace(tok))
			if p == "" {
				continue
			}
			if _, _, err := core.ParseStrictCompressedPubKey(p); err != nil {
				continue
			}
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
			if len(out) >= MaxNetworkCascadeHops+2 {
				return out
			}
		}
	}
	return out
}

func normalizeHostList(hosts []string) []string {
	var out []string
	for _, raw := range hosts {
		for tok := range strings.SplitSeq(raw, "\n") {
			u := strings.TrimRight(strings.TrimSpace(tok), "/")
			if u == "" || (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) {
				continue
			}
			if !slices.Contains(out, u) {
				out = append(out, u)
			}
			if len(out) >= 8 {
				return out
			}
		}
	}
	return out
}

func buildCascadePlainBody(spec BboxCascadeNoticeSpec) string {
	sum := strings.TrimSpace(spec.Summary)
	if len(sum) > 240 {
		sum = sum[:240] + "…"
	}
	if spec.Status == "updated" {
		if spec.OldEntity != "" && spec.NewEntity != "" {
			return fmt.Sprintf("Linked note updated (%s -> %s): %s", spec.OldEntity, spec.NewEntity, sum)
		}
		return "Linked note updated: " + sum
	}
	return "Linked note needs review (source changed): " + sum
}

func setOptionalExtStrings(ext *boxrec.Object, pairs [][2]string) {
	for _, kv := range pairs {
		if val := strings.TrimSpace(kv[1]); val != "" {
			ext.Set(kv[0], val)
		}
	}
}

func setOptionalExtInts(ext *boxrec.Object, pairs []struct {
	key string
	val int64
}) {
	for _, kv := range pairs {
		if kv.val > 0 {
			ext.Set(kv.key, boxrec.Int(kv.val))
		}
	}
}

func populateCascadeExtObject(spec BboxCascadeNoticeSpec) *boxrec.Object {
	ext := &boxrec.Object{}
	ext.Set("status", strings.TrimSpace(spec.Status))
	ext.Set("premiseShard", strings.TrimSpace(spec.PremiseShard))
	ext.Set("oldPremiseSeq", boxrec.Int(spec.OldPremiseSeq))
	setOptionalExtInts(ext, []struct {
		key string
		val int64
	}{
		{"hopDepth", int64(spec.HopDepth)},
		{"newPremiseSeq", spec.NewPremiseSeq},
		{"oldDerivedSeq", spec.OldDerivedSeq},
		{"newDerivedSeq", spec.NewDerivedSeq},
		{"prevRev", int64(spec.PrevRev)},
		{"newRev", int64(spec.NewRev)},
	})
	vis := normalizeVisitedPubList(spec.VisitedPubs)
	setOptionalExtStrings(ext, [][2]string{
		{"originEventId", strings.ToLower(spec.OriginEventID)},
		{"genesisShardId", spec.GenesisShardID},
		{"oldPremiseHdp", strings.ToLower(spec.OldPremiseHDP)},
		{"newPremiseHdp", strings.ToLower(spec.NewPremiseHDP)},
		{"newPremiseText", spec.NewPremiseText},
		{"derivedShard", spec.DerivedShard},
		{"oldEntity", spec.OldEntity},
		{"newEntity", spec.NewEntity},
		{"summary", spec.Summary},
		{"reason", spec.Reason},
		{"premiseStoreRoot", strings.ToLower(spec.PremiseStoreRoot)},
		{"commitHash", strings.ToLower(spec.CommitHash)},
		{"visitedPubs", strings.Join(vis, ",")},
	})
	return ext
}

// SealNativeBboxCascadeNotice seals spec into a canonical LightBSV `bbe\x01` `boxrec.Envelope`
// (BRC-169 signed under `[1, "bbox message"]` key `"signature"` and BRC-78 encrypted to toPubHex).
// It returns the validated Envelope, its canonical CBOR bytes, and its 32-byte commitment hash.
//
//nolint:revive // matches SealNativeBboxEnvelope exported API signature
func SealNativeBboxCascadeNotice(
	ctx context.Context,
	w boxrec.Sealer,
	office, fromPubHex, toPubHex string,
	spec BboxCascadeNoticeSpec,
	created, expires uint64,
) (*boxrec.Envelope, []byte, [32]byte, error) {
	var zero [32]byte
	if w == nil {
		return nil, nil, zero, errors.New("bbox cascade: sealer wallet required")
	}
	if err := validateCascadeNoticeSpec(spec); err != nil {
		return nil, nil, zero, err
	}
	_, fromBytes, err := core.ParseStrictCompressedPubKey(fromPubHex)
	if err != nil {
		return nil, nil, zero, fmt.Errorf("bbox cascade: invalid sender pubkey: %w", err)
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(toPubHex)
	if err != nil {
		return nil, nil, zero, fmt.Errorf("bbox cascade: invalid recipient pubkey: %w", err)
	}
	if created == 0 {
		created = 1
	}
	if expires != 0 && expires <= created {
		expires = created + 14*24*3600
	}
	if strings.TrimSpace(office) == "" {
		office = DefaultBboxCascadeOffice
	}

	doc := &boxrec.Object{}
	doc.Set(boxrec.PlainBody, buildCascadePlainBody(spec))
	doc.Set(BboxCascadeExt, populateCascadeExtObject(spec))
	SetPlaintextRelaySecret(doc, spec.RelaySecretHex)
	canonPlain, err := boxrec.EncodePlaintext(doc)
	if err != nil {
		return nil, nil, zero, fmt.Errorf("bbox cascade: encode plaintext: %w", err)
	}
	env, envCBOR, err := sealCanonicalBboxDoc(ctx, w, office, BboxCascadeBox, fromBytes, toBytes, canonPlain, created, expires)
	if err != nil {
		return nil, nil, zero, err
	}
	commitment := sha256.Sum256(envCBOR)
	return env, envCBOR, commitment, nil
}

// ParseBboxCascadeExtension extracts a BboxCascadeNoticeSpec from `pt.Extension("nektarCascade")`.
func ParseBboxCascadeExtension(pt *boxrec.Plaintext) (BboxCascadeNoticeSpec, error) {
	if pt == nil {
		return BboxCascadeNoticeSpec{}, errors.New("bbox cascade: nil plaintext")
	}
	ext, ok := pt.Extension(BboxCascadeExt)
	if !ok || ext == nil {
		return BboxCascadeNoticeSpec{}, errors.New("bbox cascade: missing nektarCascade extension")
	}
	strField := func(k string) string {
		if v, exists := ext.Get(k); exists {
			if s, sOK := v.(string); sOK {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	intField := func(k string) int64 {
		if v, exists := ext.Get(k); exists {
			if n, nOK := v.(boxrec.Int); nOK {
				return int64(n)
			}
		}
		return 0
	}
	spec := BboxCascadeNoticeSpec{
		Status:           strField("status"),
		OriginEventID:    strField("originEventId"),
		HopDepth:         int(intField("hopDepth")),
		GenesisShardID:   strField("genesisShardId"),
		PremiseShard:     strField("premiseShard"),
		OldPremiseSeq:    intField("oldPremiseSeq"),
		NewPremiseSeq:    intField("newPremiseSeq"),
		OldPremiseHDP:    strField("oldPremiseHdp"),
		NewPremiseHDP:    strField("newPremiseHdp"),
		NewPremiseText:   strField("newPremiseText"),
		DerivedShard:     strField("derivedShard"),
		OldDerivedSeq:    intField("oldDerivedSeq"),
		NewDerivedSeq:    intField("newDerivedSeq"),
		PrevRev:          int(intField("prevRev")),
		NewRev:           int(intField("newRev")),
		OldEntity:        strField("oldEntity"),
		NewEntity:        strField("newEntity"),
		Summary:          strField("summary"),
		Reason:           strField("reason"),
		PremiseStoreRoot: strField("premiseStoreRoot"),
		CommitHash:       strField("commitHash"),
		VisitedPubs:      normalizeVisitedPubList([]string{strField("visitedPubs")}),
	}
	if err := validateCascadeNoticeSpec(spec); err != nil {
		return BboxCascadeNoticeSpec{}, err
	}
	if sec, ok := ExtractPlaintextRelaySecret(pt); ok {
		spec.RelaySecretHex = hex.EncodeToString(sec[:])
	}
	return spec, nil
}

// OpenNativeBboxCascadeEnvelope verifies BRC-169 signature + decrypts BRC-78 ciphertext on an
// already-parsed `*boxrec.Envelope` (e.g. from `bbox/reader.Item.Envelope()`).
func OpenNativeBboxCascadeEnvelope(
	ctx context.Context,
	w boxrec.Decrypter,
	expectedToPubHex string,
	env *boxrec.Envelope,
) (BboxCascadeNoticeSpec, [32]byte, error) {
	var zero [32]byte
	if w == nil || env == nil {
		return BboxCascadeNoticeSpec{}, zero, errors.New("bbox cascade: decrypter wallet and envelope required")
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(expectedToPubHex)
	if err != nil {
		return BboxCascadeNoticeSpec{}, zero, fmt.Errorf("bbox cascade: invalid recipient pubkey: %w", err)
	}
	if env.Box != BboxCascadeBox {
		return BboxCascadeNoticeSpec{}, zero, fmt.Errorf("bbox cascade: unexpected box %q", env.Box)
	}
	if !bytes.Equal(env.To, toBytes) {
		return BboxCascadeNoticeSpec{}, zero, errors.New("bbox cascade: envelope recipient mismatch")
	}
	envCBOR, err := env.Encode()
	if err != nil {
		return BboxCascadeNoticeSpec{}, zero, fmt.Errorf("bbox cascade: encode envelope: %w", err)
	}
	checked, err := boxrec.CheckContent(env)
	if err != nil {
		return BboxCascadeNoticeSpec{}, zero, fmt.Errorf("bbox cascade: check content: %w", err)
	}
	canonPlain, err := boxrec.Open(ctx, w, Originator, checked, env.From)
	if err != nil {
		return BboxCascadeNoticeSpec{}, zero, fmt.Errorf("bbox cascade: decrypt envelope: %w", err)
	}
	pt, err := boxrec.ParsePlaintext(canonPlain)
	if err != nil {
		return BboxCascadeNoticeSpec{}, zero, fmt.Errorf("bbox cascade: parse plaintext: %w", err)
	}
	spec, err := ParseBboxCascadeExtension(pt)
	if err != nil {
		return BboxCascadeNoticeSpec{}, zero, err
	}
	return spec, sha256.Sum256(envCBOR), nil
}

// OpenNativeBboxCascadeNotice decodes a canonical `bbe\x01` CBOR envelope, verifies its BRC-169
// signature (`boxrec.CheckContent`), decrypts its BRC-78 ciphertext (`boxrec.Open`) for expectedToPubHex,
// and parses the structured BboxCascadeNoticeSpec.
func OpenNativeBboxCascadeNotice(
	ctx context.Context,
	w boxrec.Decrypter,
	expectedToPubHex string,
	envCBOR []byte,
) (BboxCascadeNoticeSpec, *boxrec.Envelope, [32]byte, error) {
	var zero [32]byte
	env, err := boxrec.DecodeEnvelope(envCBOR)
	if err != nil {
		return BboxCascadeNoticeSpec{}, nil, zero, fmt.Errorf("bbox cascade: decode envelope: %w", err)
	}
	spec, _, err := OpenNativeBboxCascadeEnvelope(ctx, w, expectedToPubHex, env)
	if err != nil {
		return BboxCascadeNoticeSpec{}, nil, zero, err
	}
	return spec, env, sha256.Sum256(envCBOR), nil
}

// SealNativeBboxCascadeSub seals a downstream capsule watcher subscription into a canonical
// LightBSV `bbe\x01` `boxrec.Envelope` (`Box: "cascade_sub"`).
//
//nolint:revive // matches SealNativeBboxEnvelope exported API signature
func SealNativeBboxCascadeSub(
	ctx context.Context,
	w boxrec.Sealer,
	office, fromPubHex, toPubHex string,
	spec BboxCascadeSubSpec,
	created, expires uint64,
) (*boxrec.Envelope, []byte, [32]byte, error) {
	var zero [32]byte
	if w == nil {
		return nil, nil, zero, errors.New("bbox cascade_sub: sealer wallet required")
	}
	repo := strings.TrimSpace(spec.UpstreamRepo)
	genID := strings.TrimSpace(spec.GenesisShardID)
	if repo == "" && genID == "" {
		return nil, nil, zero, errors.New("bbox cascade_sub: upstreamRepo or genesisShardId required")
	}
	_, fromBytes, err := core.ParseStrictCompressedPubKey(fromPubHex)
	if err != nil {
		return nil, nil, zero, fmt.Errorf("bbox cascade_sub: invalid sender pubkey: %w", err)
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(toPubHex)
	if err != nil {
		return nil, nil, zero, fmt.Errorf("bbox cascade_sub: invalid recipient pubkey: %w", err)
	}
	if created == 0 {
		created = 1
	}
	if expires != 0 && expires <= created {
		expires = created + 14*24*3600
	}
	if strings.TrimSpace(office) == "" {
		office = DefaultBboxCascadeOffice
	}
	ext := &boxrec.Object{}
	setOptionalExtStrings(ext, [][2]string{
		{"upstreamRepo", repo},
		{"genesisShardId", genID},
		{"subscriberOffice", NormalizeBboxOffice(spec.SubscriberOffice)},
		{"subscriberHosts", strings.Join(normalizeHostList(spec.SubscriberHosts), "\n")},
	})
	if spec.AllowTextSync {
		ext.Set("allowTextSync", boxrec.Int(1))
	}
	doc := &boxrec.Object{}
	doc.Set(boxrec.PlainBody, "Register cascade watcher for "+maxNonEmpty(repo, genID))
	doc.Set(BboxCascadeSubExt, ext)
	SetPlaintextRelaySecret(doc, spec.RelaySecretHex)
	canonPlain, err := boxrec.EncodePlaintext(doc)
	if err != nil {
		return nil, nil, zero, fmt.Errorf("bbox cascade_sub: encode plaintext: %w", err)
	}
	env, envCBOR, err := sealCanonicalBboxDoc(ctx, w, office, BboxCascadeSubBox, fromBytes, toBytes, canonPlain, created, expires)
	if err != nil {
		return nil, nil, zero, err
	}
	return env, envCBOR, sha256.Sum256(envCBOR), nil
}

func maxNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// OpenNativeBboxCascadeSubEnvelope verifies and decrypts a `"cascade_sub"` `*boxrec.Envelope`.
func OpenNativeBboxCascadeSubEnvelope(
	ctx context.Context,
	w boxrec.Decrypter,
	expectedToPubHex string,
	env *boxrec.Envelope,
) (BboxCascadeSubSpec, [32]byte, error) {
	var zero [32]byte
	if w == nil || env == nil {
		return BboxCascadeSubSpec{}, zero, errors.New("bbox cascade_sub: decrypter wallet and envelope required")
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(expectedToPubHex)
	if err != nil {
		return BboxCascadeSubSpec{}, zero, fmt.Errorf("bbox cascade_sub: invalid recipient pubkey: %w", err)
	}
	if env.Box != BboxCascadeSubBox {
		return BboxCascadeSubSpec{}, zero, fmt.Errorf("bbox cascade_sub: unexpected box %q", env.Box)
	}
	if !bytes.Equal(env.To, toBytes) {
		return BboxCascadeSubSpec{}, zero, errors.New("bbox cascade_sub: envelope recipient mismatch")
	}
	envCBOR, err := env.Encode()
	if err != nil {
		return BboxCascadeSubSpec{}, zero, fmt.Errorf("bbox cascade_sub: encode envelope: %w", err)
	}
	checked, err := boxrec.CheckContent(env)
	if err != nil {
		return BboxCascadeSubSpec{}, zero, fmt.Errorf("bbox cascade_sub: check content: %w", err)
	}
	canonPlain, err := boxrec.Open(ctx, w, Originator, checked, env.From)
	if err != nil {
		return BboxCascadeSubSpec{}, zero, fmt.Errorf("bbox cascade_sub: decrypt envelope: %w", err)
	}
	pt, err := boxrec.ParsePlaintext(canonPlain)
	if err != nil {
		return BboxCascadeSubSpec{}, zero, fmt.Errorf("bbox cascade_sub: parse plaintext: %w", err)
	}
	ext, ok := pt.Extension(BboxCascadeSubExt)
	if !ok || ext == nil {
		return BboxCascadeSubSpec{}, zero, errors.New("bbox cascade_sub: missing nektarCascadeSub extension")
	}
	strField := func(k string) string {
		if v, exists := ext.Get(k); exists {
			if s, sOK := v.(string); sOK {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	allowSync := false
	if v, exists := ext.Get("allowTextSync"); exists {
		if n, nOK := v.(boxrec.Int); nOK && int64(n) > 0 {
			allowSync = true
		}
	}
	spec := BboxCascadeSubSpec{
		UpstreamRepo:     strField("upstreamRepo"),
		GenesisShardID:   strField("genesisShardId"),
		SubscriberOffice: strField("subscriberOffice"),
		SubscriberHosts:  normalizeHostList([]string{strField("subscriberHosts")}),
		AllowTextSync:    allowSync,
	}
	if spec.UpstreamRepo == "" && spec.GenesisShardID == "" {
		return BboxCascadeSubSpec{}, zero, errors.New("bbox cascade_sub: empty subscription coordinates")
	}
	if sec, ok := ExtractPlaintextRelaySecret(pt); ok {
		spec.RelaySecretHex = hex.EncodeToString(sec[:])
	}
	return spec, sha256.Sum256(envCBOR), nil
}

// OpenNativeBboxCascadeSub decodes and decrypts a raw CBOR `"cascade_sub"` envelope.
func OpenNativeBboxCascadeSub(
	ctx context.Context,
	w boxrec.Decrypter,
	expectedToPubHex string,
	envCBOR []byte,
) (BboxCascadeSubSpec, *boxrec.Envelope, [32]byte, error) {
	var zero [32]byte
	env, err := boxrec.DecodeEnvelope(envCBOR)
	if err != nil {
		return BboxCascadeSubSpec{}, nil, zero, fmt.Errorf("bbox cascade_sub: decode envelope: %w", err)
	}
	spec, _, err := OpenNativeBboxCascadeSubEnvelope(ctx, w, expectedToPubHex, env)
	if err != nil {
		return BboxCascadeSubSpec{}, nil, zero, err
	}
	return spec, env, sha256.Sum256(envCBOR), nil
}

// EncodeNativeBboxCascadeReceipt encodes a canonical LightBSV `bbr\x01` `boxrec.Receipt`
// acknowledging 1..64 cascade envelope 32-byte commitment hashes.
func EncodeNativeBboxCascadeReceipt(office, byPubHex string, commitmentHexes []string, created uint64) ([]byte, error) {
	_, byBytes, err := core.ParseStrictCompressedPubKey(byPubHex)
	if err != nil {
		return nil, fmt.Errorf("bbox cascade receipt: invalid recipient pubkey: %w", err)
	}
	if strings.TrimSpace(office) == "" {
		office = DefaultBboxCascadeOffice
	}
	seen := make(map[[32]byte]struct{}, len(commitmentHexes))
	acks := make([][32]byte, 0, min(len(commitmentHexes), boxrec.MaxAcks))
	for _, hx := range commitmentHexes {
		raw, dErr := hex.DecodeString(strings.ToLower(strings.TrimSpace(hx)))
		if dErr != nil || len(raw) != 32 {
			return nil, fmt.Errorf("bbox cascade receipt: invalid 64-hex commitment %q", hx)
		}
		var c [32]byte
		copy(c[:], raw)
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		acks = append(acks, c)
		if len(acks) >= boxrec.MaxAcks {
			break
		}
	}
	if len(acks) == 0 {
		return nil, boxrec.ErrAcks
	}
	slices.SortFunc(acks, func(a, b [32]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	if created == 0 {
		created = 1
	}
	rec := &boxrec.Receipt{
		Office:  NormalizeBboxOffice(office),
		By:      byBytes,
		Acks:    acks,
		Created: created,
	}
	return rec.Encode()
}

// DecodeNativeBboxCascadeReceipt decodes and validates a canonical `bbr\x01` `boxrec.Receipt`
// and returns the acknowledged 64-hex commitment strings.
func DecodeNativeBboxCascadeReceipt(raw []byte, expectedOffice, expectedByPubHex string) ([]string, error) {
	_, byBytes, err := core.ParseStrictCompressedPubKey(expectedByPubHex)
	if err != nil {
		return nil, fmt.Errorf("bbox cascade receipt: invalid expected pubkey: %w", err)
	}
	rec, err := boxrec.DecodeReceipt(raw)
	if err != nil {
		return nil, fmt.Errorf("bbox cascade receipt: decode: %w", err)
	}
	if !bytes.Equal(rec.By, byBytes) {
		return nil, errors.New("bbox cascade receipt: signer pubkey mismatch")
	}
	if strings.TrimSpace(expectedOffice) != "" && rec.Office != NormalizeBboxOffice(expectedOffice) {
		return nil, fmt.Errorf("bbox cascade receipt: office %q != %q", rec.Office, NormalizeBboxOffice(expectedOffice))
	}
	out := make([]string, 0, len(rec.Acks))
	for _, a := range rec.Acks {
		out = append(out, hex.EncodeToString(a[:]))
	}
	return out, nil
}
