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

	// KindNumLawBookRelease is the RFC 6709 non-critical odd kind number for KindLawBookRelease.
	KindNumLawBookRelease uint64 = 11

	KindLawBookRelease ArtifactKind = "lawbook_release"
)

var (
	lawBookReleaseDomainTag = []byte(DomainLawBookRelease)
	lawBookReleaseKnownKeys = core.KnownKeyRange(1, 10)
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
	if r.PriceSats > 0 {
		return errors.New("lawbook_release commercial .zip selling is retired (priceSats must be 0)")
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
