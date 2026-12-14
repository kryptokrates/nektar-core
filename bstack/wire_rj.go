package bstack

import (
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// DomainLawBookRelease signs formal Law Book `.zip` release advertisements on `ls_nektar`.
	DomainLawBookRelease = "nektar lawbook_release v1"
	// DomainAdjudicationHead signs formal Robot Judge automaton head state transitions on `ls_nektar`.
	DomainAdjudicationHead = "nektar adjudication_head v1"

	// KindNumLawBookRelease is the RFC 6709 non-critical odd kind number for KindLawBookRelease.
	KindNumLawBookRelease uint64 = 11
	// KindNumAdjudicationHead is the RFC 6709 non-critical odd kind number for KindAdjudicationHead.
	KindNumAdjudicationHead uint64 = 13

	KindLawBookRelease   ArtifactKind = "lawbook_release"
	KindAdjudicationHead ArtifactKind = "adjudication_head"
)

var (
	lawBookReleaseDomainTag   = []byte(DomainLawBookRelease)
	adjudicationHeadDomainTag = []byte(DomainAdjudicationHead)
	lawBookReleaseKnownKeys   = core.KnownKeyRange(1, 10)
	adjudicationHeadKnownKeys = core.KnownKeyRange(1, 12)
)

// SignedLawBookRelease advertises a signed `.zip` Law Book release (`nektar-lawbook-archive/v2`) on `ls_nektar`.
type SignedLawBookRelease struct {
	Release LawBookReleaseAd `json:"release"`
	Sig     string           `json:"sig"`
	RawCBOR []byte           `json:"-"`
	Extra   []cbor.Pair      `json:"-"`
}

// LawBookReleaseAd commits a Law Book shard's ABoxRoot, RulesRoot, PolicyRoot, and optional bstore SHA-256 hash.
type LawBookReleaseAd struct {
	ReleaseID     string      `json:"releaseId"`
	Pub           string      `json:"pub"`
	Net           string      `json:"net"`
	Shard         string      `json:"shard"`
	ABoxRoot      string      `json:"aboxRoot"`
	RulesRoot     string      `json:"rulesRoot"`
	PolicyRoot    string      `json:"policyRoot,omitempty"`
	BstoreHashHex string      `json:"bstoreHashHex,omitempty"`
	PriceSats     uint64      `json:"priceSats,omitempty"`
	Exp           int64       `json:"exp"`
	Extra         []cbor.Pair `json:"-"`
}

func (r LawBookReleaseAd) DomainTag() []byte { return lawBookReleaseDomainTag }

func (r LawBookReleaseAd) EncodeCanonicalCBOR() ([]byte, error) {
	m := cbor.Map{
		{Key: uint64(1), Val: r.ReleaseID},
		{Key: uint64(2), Val: r.Pub},
		{Key: uint64(3), Val: r.Net},
		{Key: uint64(4), Val: r.Shard},
		{Key: uint64(5), Val: r.ABoxRoot},
		{Key: uint64(6), Val: r.RulesRoot},
		{Key: uint64(10), Val: r.Exp},
	}
	if r.PolicyRoot != "" {
		m = append(m, cbor.Pair{Key: uint64(7), Val: r.PolicyRoot})
	}
	if r.BstoreHashHex != "" {
		m = append(m, cbor.Pair{Key: uint64(8), Val: r.BstoreHashHex})
	}
	if r.PriceSats > 0 {
		m = append(m, cbor.Pair{Key: uint64(9), Val: r.PriceSats})
	}
	var err error
	m, err = core.AppendExtraPairs(m, lawBookReleaseKnownKeys, r.Extra)
	if err != nil {
		return nil, err
	}
	m = core.MaybeAppendGrease(m, core.WireGreaseEnabled())
	return core.EncodeCBOR(m)
}

func decodeLawBookReleaseCBOR(raw []byte) (LawBookReleaseAd, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return LawBookReleaseAd{}, fmt.Errorf("bstack: decode lawbook_release cbor: %w", err)
	}
	m, extra, err := core.SplitCBORMap(v, lawBookReleaseKnownKeys)
	if err != nil {
		return LawBookReleaseAd{}, fmt.Errorf("bstack: lawbook_release map: %w", err)
	}
	var r LawBookReleaseAd
	r.Extra = extra
	if r.ReleaseID, err = core.CBORText(m, 1); err != nil {
		return LawBookReleaseAd{}, err
	}
	if r.Pub, err = core.CBORText(m, 2); err != nil {
		return LawBookReleaseAd{}, err
	}
	if r.Net, err = core.CBORText(m, 3); err != nil {
		return LawBookReleaseAd{}, err
	}
	if r.Shard, err = core.CBORText(m, 4); err != nil {
		return LawBookReleaseAd{}, err
	}
	if r.ABoxRoot, err = core.CBORText(m, 5); err != nil {
		return LawBookReleaseAd{}, err
	}
	if r.RulesRoot, err = core.CBORText(m, 6); err != nil {
		return LawBookReleaseAd{}, err
	}
	if r.PolicyRoot, err = core.CBORText(m, 7); err != nil {
		return LawBookReleaseAd{}, err
	}
	if r.BstoreHashHex, err = core.CBORText(m, 8); err != nil {
		return LawBookReleaseAd{}, err
	}
	if r.PriceSats, err = core.CBORUint(m, 9); err != nil {
		return LawBookReleaseAd{}, err
	}
	if r.Exp, err = core.CBORInt(m, 10); err != nil {
		return LawBookReleaseAd{}, err
	}
	return r, nil
}

// NewLawBookReleasePayload encodes a SignedLawBookRelease into a pure RFC 8949 CDE CBOR MarketPayload.
func NewLawBookReleasePayload(sr SignedLawBookRelease) (MarketPayload, error) {
	raw := sr.RawCBOR
	if len(raw) == 0 {
		var err error
		raw, err = sr.Release.EncodeCanonicalCBOR()
		if err != nil {
			return MarketPayload{}, err
		}
	}
	body, err := encodeSignedEnvelope(raw, sr.Sig, sr.Extra)
	if err != nil {
		return MarketPayload{}, err
	}
	return MarketPayload{Kind: KindLawBookRelease, KindNum: KindNumLawBookRelease, Body: body}, nil
}

// DecodeLawBookReleasePayload decodes a pure CBOR SignedLawBookRelease body.
func DecodeLawBookReleasePayload(body []byte) (SignedLawBookRelease, error) {
	rawAd, sigHex, envExtra, err := decodeSignedEnvelope(body)
	if err != nil {
		return SignedLawBookRelease{}, err
	}
	r, err := decodeLawBookReleaseCBOR(rawAd)
	if err != nil {
		return SignedLawBookRelease{}, err
	}
	return SignedLawBookRelease{Release: r, Sig: sigHex, RawCBOR: rawAd, Extra: envExtra}, nil
}

func validateLawBookReleasePayload(body []byte, expectedNet, expectedTopic string, nowMs, maxExp int64) error {
	sr, err := DecodeLawBookReleasePayload(body)
	if err != nil {
		return fmt.Errorf("invalid lawbook_release CBOR: %w", err)
	}
	r := sr.Release
	if strings.TrimSpace(r.ReleaseID) == "" || strings.TrimSpace(r.Pub) == "" || strings.TrimSpace(r.Shard) == "" {
		return errors.New("lawbook_release missing releaseId, pub, or shard")
	}
	if !netsCompatible(expectedNet, r.Net) {
		return fmt.Errorf("lawbook_release net %q != %q", r.Net, expectedNet)
	}
	if err := validateOptionalHash32("lawbook_release aboxRoot", r.ABoxRoot); err != nil || r.ABoxRoot == "" {
		return errors.New("lawbook_release requires 64-hex aboxRoot")
	}
	if err := validateOptionalHash32("lawbook_release rulesRoot", r.RulesRoot); err != nil || r.RulesRoot == "" {
		return errors.New("lawbook_release requires 64-hex rulesRoot")
	}
	if err := validateOptionalHash32("lawbook_release policyRoot", r.PolicyRoot); err != nil {
		return err
	}
	if err := validateOptionalHash32("lawbook_release bstoreHashHex", r.BstoreHashHex); err != nil {
		return err
	}
	if r.Exp <= 0 || r.Exp < nowMs || r.Exp > maxExp {
		return errors.New("lawbook_release missing exp, expired, or lifetime too long")
	}
	if err := VerifyArtifactRaw(r.Pub, sr.Sig, r.DomainTag(), sr.RawCBOR); err != nil {
		return err
	}
	if expectedTopic != "" && !isCustomHallTopic(expectedTopic) && !topicMatchesAd(expectedNet, expectedTopic, []string{r.Shard}, r.RulesRoot) {
		return errors.New("lawbook_release shard/rulesRoot does not match topic lane")
	}
	return nil
}

// SignedAdjudicationHead advertises a Robot Judge automaton head state transition on `ls_nektar`.
type SignedAdjudicationHead struct {
	Head    AdjudicationHeadAd `json:"head"`
	Sig     string             `json:"sig"`
	RawCBOR []byte             `json:"-"`
	Extra   []cbor.Pair        `json:"-"`
}

// AdjudicationHeadAd commits the latest `AdjudicationTransition` tip (`PostStateRoot`, `RulesRoot`,
// `PolicyRoot`, `ClearanceRoot`, `RevocationSMTRoot`, `Verdict`, and optional `AnchorTxID`) for a shard.
type AdjudicationHeadAd struct {
	Pub               string      `json:"pub"`
	Net               string      `json:"net"`
	Shard             string      `json:"shard"`
	Seq               int64       `json:"seq"`
	PostStateRoot     string      `json:"postStateRoot"`
	RulesRoot         string      `json:"rulesRoot"`
	PolicyRoot        string      `json:"policyRoot,omitempty"`
	ClearanceRoot     string      `json:"clearanceRoot"`
	RevocationSMTRoot string      `json:"revocationSmtRoot,omitempty"`
	Verdict           string      `json:"verdict"`
	AnchorTxID        string      `json:"anchorTxId,omitempty"`
	Exp               int64       `json:"exp"`
	Extra             []cbor.Pair `json:"-"`
}

func (h AdjudicationHeadAd) DomainTag() []byte { return adjudicationHeadDomainTag }

func (h AdjudicationHeadAd) EncodeCanonicalCBOR() ([]byte, error) {
	m := cbor.Map{
		{Key: uint64(1), Val: h.Pub},
		{Key: uint64(2), Val: h.Net},
		{Key: uint64(3), Val: h.Shard},
		{Key: uint64(4), Val: h.Seq},
		{Key: uint64(5), Val: h.PostStateRoot},
		{Key: uint64(6), Val: h.RulesRoot},
		{Key: uint64(8), Val: h.ClearanceRoot},
		{Key: uint64(10), Val: h.Verdict},
		{Key: uint64(12), Val: h.Exp},
	}
	if h.PolicyRoot != "" {
		m = append(m, cbor.Pair{Key: uint64(7), Val: h.PolicyRoot})
	}
	if h.RevocationSMTRoot != "" {
		m = append(m, cbor.Pair{Key: uint64(9), Val: h.RevocationSMTRoot})
	}
	if h.AnchorTxID != "" {
		m = append(m, cbor.Pair{Key: uint64(11), Val: h.AnchorTxID})
	}
	var err error
	m, err = core.AppendExtraPairs(m, adjudicationHeadKnownKeys, h.Extra)
	if err != nil {
		return nil, err
	}
	m = core.MaybeAppendGrease(m, core.WireGreaseEnabled())
	return core.EncodeCBOR(m)
}

func decodeAdjudicationHeadCBOR(raw []byte) (AdjudicationHeadAd, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return AdjudicationHeadAd{}, fmt.Errorf("bstack: decode adjudication_head cbor: %w", err)
	}
	m, extra, err := core.SplitCBORMap(v, adjudicationHeadKnownKeys)
	if err != nil {
		return AdjudicationHeadAd{}, fmt.Errorf("bstack: adjudication_head map: %w", err)
	}
	var h AdjudicationHeadAd
	h.Extra = extra
	if h.Pub, err = core.CBORText(m, 1); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.Net, err = core.CBORText(m, 2); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.Shard, err = core.CBORText(m, 3); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.Seq, err = core.CBORInt(m, 4); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.PostStateRoot, err = core.CBORText(m, 5); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.RulesRoot, err = core.CBORText(m, 6); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.PolicyRoot, err = core.CBORText(m, 7); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.ClearanceRoot, err = core.CBORText(m, 8); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.RevocationSMTRoot, err = core.CBORText(m, 9); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.Verdict, err = core.CBORText(m, 10); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.AnchorTxID, err = core.CBORText(m, 11); err != nil {
		return AdjudicationHeadAd{}, err
	}
	if h.Exp, err = core.CBORInt(m, 12); err != nil {
		return AdjudicationHeadAd{}, err
	}
	return h, nil
}

// NewAdjudicationHeadPayload encodes a SignedAdjudicationHead into a pure RFC 8949 CDE CBOR MarketPayload.
func NewAdjudicationHeadPayload(sh SignedAdjudicationHead) (MarketPayload, error) {
	raw := sh.RawCBOR
	if len(raw) == 0 {
		var err error
		raw, err = sh.Head.EncodeCanonicalCBOR()
		if err != nil {
			return MarketPayload{}, err
		}
	}
	body, err := encodeSignedEnvelope(raw, sh.Sig, sh.Extra)
	if err != nil {
		return MarketPayload{}, err
	}
	return MarketPayload{Kind: KindAdjudicationHead, KindNum: KindNumAdjudicationHead, Body: body}, nil
}

// DecodeAdjudicationHeadPayload decodes a pure CBOR SignedAdjudicationHead body.
func DecodeAdjudicationHeadPayload(body []byte) (SignedAdjudicationHead, error) {
	rawAd, sigHex, envExtra, err := decodeSignedEnvelope(body)
	if err != nil {
		return SignedAdjudicationHead{}, err
	}
	h, err := decodeAdjudicationHeadCBOR(rawAd)
	if err != nil {
		return SignedAdjudicationHead{}, err
	}
	return SignedAdjudicationHead{Head: h, Sig: sigHex, RawCBOR: rawAd, Extra: envExtra}, nil
}

func validateAdjudicationHeadPayload(body []byte, expectedNet, expectedTopic string, nowMs, maxExp int64) error {
	sh, err := DecodeAdjudicationHeadPayload(body)
	if err != nil {
		return fmt.Errorf("invalid adjudication_head CBOR: %w", err)
	}
	h := sh.Head
	if strings.TrimSpace(h.Pub) == "" || strings.TrimSpace(h.Shard) == "" {
		return errors.New("adjudication_head missing pub or shard")
	}
	if !netsCompatible(expectedNet, h.Net) {
		return fmt.Errorf("adjudication_head net %q != %q", h.Net, expectedNet)
	}
	if h.Seq <= 0 {
		return errors.New("adjudication_head seq must be positive")
	}
	if err := validateOptionalHash32("adjudication_head postStateRoot", h.PostStateRoot); err != nil || h.PostStateRoot == "" {
		return errors.New("adjudication_head requires 64-hex postStateRoot")
	}
	if err := validateOptionalHash32("adjudication_head rulesRoot", h.RulesRoot); err != nil || h.RulesRoot == "" {
		return errors.New("adjudication_head requires 64-hex rulesRoot")
	}
	if err := validateOptionalHash32("adjudication_head clearanceRoot", h.ClearanceRoot); err != nil || h.ClearanceRoot == "" {
		return errors.New("adjudication_head requires 64-hex clearanceRoot")
	}
	if err := validateOptionalHash32("adjudication_head policyRoot", h.PolicyRoot); err != nil {
		return err
	}
	if err := validateOptionalHash32("adjudication_head revocationSmtRoot", h.RevocationSMTRoot); err != nil {
		return err
	}
	if err := validateOptionalHash32("adjudication_head anchorTxId", h.AnchorTxID); err != nil {
		return err
	}
	if h.Verdict != "PROVEN" && h.Verdict != "DENIED" && h.Verdict != "UNPROVABLE" {
		return fmt.Errorf("adjudication_head invalid verdict %q", h.Verdict)
	}
	if h.Exp <= 0 || h.Exp < nowMs || h.Exp > maxExp {
		return errors.New("adjudication_head missing exp, expired, or lifetime too long")
	}
	if err := VerifyArtifactRaw(h.Pub, sh.Sig, h.DomainTag(), sh.RawCBOR); err != nil {
		return err
	}
	if expectedTopic != "" && !isCustomHallTopic(expectedTopic) && !topicMatchesAd(expectedNet, expectedTopic, []string{h.Shard}, h.RulesRoot) {
		return errors.New("adjudication_head shard/rulesRoot does not match topic lane")
	}
	return nil
}
