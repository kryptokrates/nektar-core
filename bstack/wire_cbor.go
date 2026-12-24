package bstack

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

// SignedCBORArtifact is implemented by every protocol message signed via SignArtifact/VerifyArtifact.
// Every artifact type MUST declare its own explicit domain-separation tag and canonical RFC 8949 CDE CBOR
// encoding — there is NO generic fallback tag.
type SignedCBORArtifact interface {
	DomainTag() []byte
	EncodeCanonicalCBOR() ([]byte, error)
}

var (
	wantDomainTag        = []byte(DomainWant)
	offerDomainTag       = []byte(DomainOffer)
	attestationDomainTag = []byte(DomainAttestation)
	retirementDomainTag  = []byte(DomainRetirement)
)

// --- WantAd CBOR ---

var wantKnownKeys = func() map[uint64]struct{} {
	k := core.KnownKeyRange(1, 14)
	k[101] = struct{}{}
	k[103] = struct{}{}
	k[105] = struct{}{}
	k[107] = struct{}{}
	return k
}()

func (w WantAd) DomainTag() []byte { return wantDomainTag }

func (w WantAd) EncodeCanonicalCBOR() ([]byte, error) {
	m := cbor.Map{
		{Key: uint64(1), Val: w.WantID},
		{Key: uint64(2), Val: w.Pub},
		{Key: uint64(3), Val: w.Net},
		{Key: uint64(4), Val: core.CBORStringsVal(w.Domains)},
		{Key: uint64(5), Val: w.Query},
		{Key: uint64(7), Val: w.MaxSats},
		{Key: uint64(13), Val: int64(w.Revision)},
		{Key: uint64(14), Val: w.Exp},
	}
	if w.OntologyID != "" {
		m = append(m, cbor.Pair{Key: uint64(6), Val: w.OntologyID})
	}
	if w.MinGrade != "" {
		m = append(m, cbor.Pair{Key: uint64(8), Val: w.MinGrade})
	}
	if w.MaxSatsPer1kUnits > 0 {
		m = append(m, cbor.Pair{Key: uint64(9), Val: w.MaxSatsPer1kUnits})
	}
	if w.FreshnessClass != "" {
		m = append(m, cbor.Pair{Key: uint64(10), Val: w.FreshnessClass})
	}
	if w.RequiredRights != "" {
		m = append(m, cbor.Pair{Key: uint64(11), Val: w.RequiredRights})
	}
	if w.PricingMode != "" {
		m = append(m, cbor.Pair{Key: uint64(12), Val: w.PricingMode})
	}
	if w.RequireZK {
		m = append(m, cbor.Pair{Key: uint64(101), Val: true})
	}
	if w.ZKOnChain {
		m = append(m, cbor.Pair{Key: uint64(103), Val: true})
	}
	if w.ZKMinUnits > 0 {
		m = append(m, cbor.Pair{Key: uint64(105), Val: uint64(w.ZKMinUnits)})
	}
	if w.ZKNonce != "" {
		m = append(m, cbor.Pair{Key: uint64(107), Val: w.ZKNonce})
	}
	var err error
	m, err = core.AppendExtraPairs(m, wantKnownKeys, w.Extra)
	if err != nil {
		return nil, err
	}
	m = core.MaybeAppendGrease(m, core.WireGreaseEnabled())
	return core.EncodeCBOR(m)
}

func decodeWantCBOR(raw []byte) (WantAd, []cbor.Pair, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return WantAd{}, nil, fmt.Errorf("bstack: decode want cbor: %w", err)
	}
	m, extra, err := core.SplitCBORMap(v, wantKnownKeys)
	if err != nil {
		return WantAd{}, nil, fmt.Errorf("bstack: want map: %w", err)
	}
	var w WantAd
	w.Extra = extra
	if w.WantID, err = core.CBORText(m, 1); err != nil {
		return WantAd{}, nil, err
	}
	if w.Pub, err = core.CBORText(m, 2); err != nil {
		return WantAd{}, nil, err
	}
	if w.Net, err = core.CBORText(m, 3); err != nil {
		return WantAd{}, nil, err
	}
	if w.Domains, err = core.CBORStrings(m, 4); err != nil {
		return WantAd{}, nil, err
	}
	if w.Query, err = core.CBORText(m, 5); err != nil {
		return WantAd{}, nil, err
	}
	if w.OntologyID, err = core.CBORText(m, 6); err != nil {
		return WantAd{}, nil, err
	}
	if w.MaxSats, err = core.CBORUint(m, 7); err != nil {
		return WantAd{}, nil, err
	}
	if w.MinGrade, err = core.CBORText(m, 8); err != nil {
		return WantAd{}, nil, err
	}
	if w.MaxSatsPer1kUnits, err = core.CBORUint(m, 9); err != nil {
		return WantAd{}, nil, err
	}
	if w.FreshnessClass, err = core.CBORText(m, 10); err != nil {
		return WantAd{}, nil, err
	}
	if w.RequiredRights, err = core.CBORText(m, 11); err != nil {
		return WantAd{}, nil, err
	}
	if w.PricingMode, err = core.CBORText(m, 12); err != nil {
		return WantAd{}, nil, err
	}
	rev, err := core.CBORInt(m, 13)
	if err != nil {
		return WantAd{}, nil, err
	}
	w.Revision = int(rev)
	if w.Exp, err = core.CBORInt(m, 14); err != nil {
		return WantAd{}, nil, err
	}
	if w.RequireZK, err = core.CBORBool(m, 101); err != nil {
		return WantAd{}, nil, err
	}
	if w.ZKOnChain, err = core.CBORBool(m, 103); err != nil {
		return WantAd{}, nil, err
	}
	zkMinU, err := core.CBORUint(m, 105)
	if err != nil {
		return WantAd{}, nil, err
	}
	w.ZKMinUnits = uint32(zkMinU)
	if w.ZKNonce, err = core.CBORText(m, 107); err != nil {
		return WantAd{}, nil, err
	}
	return w, extra, nil
}

// --- OfferAd CBOR ---

var offerKnownKeys = func() map[uint64]struct{} {
	k := core.KnownKeyRange(1, 37)
	k[101] = struct{}{}
	k[103] = struct{}{}
	k[105] = struct{}{}
	k[107] = struct{}{}
	k[109] = struct{}{}
	k[111] = struct{}{}
	k[113] = struct{}{}
	k[115] = struct{}{}
	return k
}()

func (o OfferAd) DomainTag() []byte { return offerDomainTag }

func (o OfferAd) EncodeCanonicalCBOR() ([]byte, error) {
	m := cbor.Map{
		{Key: uint64(1), Val: o.OfferID},
		{Key: uint64(2), Val: o.WantID},
		{Key: uint64(3), Val: o.Pub},
		{Key: uint64(4), Val: o.BuyerPub},
		{Key: uint64(5), Val: o.Net},
		{Key: uint64(6), Val: core.CBORStringsVal(o.Domains)},
		{Key: uint64(7), Val: o.PriceSats},
		{Key: uint64(35), Val: int64(o.Revision)},
		{Key: uint64(36), Val: o.Exp},
	}
	addStr := func(k uint64, s string) {
		if s != "" {
			m = append(m, cbor.Pair{Key: k, Val: s})
		}
	}
	addUint := func(k uint64, u uint64) {
		if u > 0 {
			m = append(m, cbor.Pair{Key: k, Val: u})
		}
	}
	addInt := func(k uint64, n int64) {
		if n != 0 {
			m = append(m, cbor.Pair{Key: k, Val: n})
		}
	}
	addBool := func(k uint64, b bool) {
		if b {
			m = append(m, cbor.Pair{Key: k, Val: true})
		}
	}
	addStr(8, o.Grade)
	addUint(9, uint64(o.UnitCount))
	addUint(10, o.SatsPer1kUnits)
	addStr(11, o.FreshnessClass)
	addInt(12, o.ValidUntilUnix)
	addStr(13, o.SubjectVersion)
	addStr(14, o.UsageRights)
	addStr(15, o.PricingMode)
	addInt(16, o.SubscriptionSec)
	addStr(17, o.FeedURL)
	addStr(18, o.Shard)
	addStr(19, o.Leaf)
	addStr(20, o.OntologyID)
	addStr(21, o.EdgesRoot)
	addStr(22, o.ChirpURL)
	addStr(23, o.KeyCommitHex)
	addStr(24, o.PayAddress)
	addStr(25, o.PayIdentityKey)
	addStr(26, o.SellerURL)
	addStr(27, o.BboxOffice)
	if len(o.SaleOffer) > 0 {
		m = append(m, cbor.Pair{Key: uint64(28), Val: []byte(o.SaleOffer)})
	}
	addStr(29, o.Description)
	if len(o.Tags) > 0 {
		m = append(m, cbor.Pair{Key: uint64(30), Val: core.CBORStringsVal(o.Tags)})
	}
	addStr(31, o.BondOutpoint)
	addStr(32, o.BondBEEFHex)
	addBool(33, o.IsHub)
	addBool(34, o.Direct)
	addStr(37, o.PayloadFormat)
	addStr(101, o.ZKScheme)
	if len(o.ZKProofCBOR) > 0 {
		m = append(m, cbor.Pair{Key: uint64(103), Val: o.ZKProofCBOR})
	}
	addStr(105, o.CiphertextMode)
	addStr(107, o.VerdictOutpoint)
	if len(o.VerdictBEEF) > 0 {
		m = append(m, cbor.Pair{Key: uint64(109), Val: o.VerdictBEEF})
	}
	addStr(111, o.ZKAnchorMetaJSON)
	addStr(113, o.ZKNonce)
	if len(o.RoyaltySplits) > 0 {
		m = append(m, cbor.Pair{Key: uint64(115), Val: encodeRoyaltySplitsCBOR(o.RoyaltySplits)})
	}
	var err error
	m, err = core.AppendExtraPairs(m, offerKnownKeys, o.Extra)
	if err != nil {
		return nil, err
	}
	m = core.MaybeAppendGrease(m, core.WireGreaseEnabled())
	return core.EncodeCBOR(m)
}

func decodeOfferCBOR(raw []byte) (OfferAd, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return OfferAd{}, fmt.Errorf("bstack: decode offer cbor: %w", err)
	}
	m, extra, err := core.SplitCBORMap(v, offerKnownKeys)
	if err != nil {
		return OfferAd{}, fmt.Errorf("bstack: offer map: %w", err)
	}
	var o OfferAd
	o.Extra = extra
	if err := decodeOfferCoreFields(m, &o); err != nil {
		return OfferAd{}, err
	}
	if err := decodeOfferNMUFields(m, &o); err != nil {
		return OfferAd{}, err
	}
	if err := decodeOfferDeliveryFields(m, &o); err != nil {
		return OfferAd{}, err
	}
	return o, nil
}

func decodeOfferCoreFields(m map[uint64]cbor.Value, o *OfferAd) error {
	var err error
	if o.OfferID, err = core.CBORText(m, 1); err != nil {
		return err
	}
	if o.WantID, err = core.CBORText(m, 2); err != nil {
		return err
	}
	if o.Pub, err = core.CBORText(m, 3); err != nil {
		return err
	}
	if o.BuyerPub, err = core.CBORText(m, 4); err != nil {
		return err
	}
	if o.Net, err = core.CBORText(m, 5); err != nil {
		return err
	}
	if o.Domains, err = core.CBORStrings(m, 6); err != nil {
		return err
	}
	if o.PriceSats, err = core.CBORUint(m, 7); err != nil {
		return err
	}
	return nil
}

func decodeOfferNMUFields(m map[uint64]cbor.Value, o *OfferAd) error {
	var err error
	if o.Grade, err = core.CBORText(m, 8); err != nil {
		return err
	}
	uc, err := core.CBORUint(m, 9)
	if err != nil {
		return err
	}
	o.UnitCount = uint32(uc)
	if o.SatsPer1kUnits, err = core.CBORUint(m, 10); err != nil {
		return err
	}
	if o.FreshnessClass, err = core.CBORText(m, 11); err != nil {
		return err
	}
	if o.ValidUntilUnix, err = core.CBORInt(m, 12); err != nil {
		return err
	}
	if o.SubjectVersion, err = core.CBORText(m, 13); err != nil {
		return err
	}
	if o.UsageRights, err = core.CBORText(m, 14); err != nil {
		return err
	}
	if o.PricingMode, err = core.CBORText(m, 15); err != nil {
		return err
	}
	if o.SubscriptionSec, err = core.CBORInt(m, 16); err != nil {
		return err
	}
	if o.FeedURL, err = core.CBORText(m, 17); err != nil {
		return err
	}
	if o.Shard, err = core.CBORText(m, 18); err != nil {
		return err
	}
	if o.Leaf, err = core.CBORText(m, 19); err != nil {
		return err
	}
	if o.OntologyID, err = core.CBORText(m, 20); err != nil {
		return err
	}
	if o.EdgesRoot, err = core.CBORText(m, 21); err != nil {
		return err
	}
	return nil
}

func decodeOfferDeliveryFields(m map[uint64]cbor.Value, o *OfferAd) error {
	var err error
	if o.ChirpURL, err = core.CBORText(m, 22); err != nil {
		return err
	}
	if o.KeyCommitHex, err = core.CBORText(m, 23); err != nil {
		return err
	}
	if o.PayAddress, err = core.CBORText(m, 24); err != nil {
		return err
	}
	if o.PayIdentityKey, err = core.CBORText(m, 25); err != nil {
		return err
	}
	if o.SellerURL, err = core.CBORText(m, 26); err != nil {
		return err
	}
	if o.BboxOffice, err = core.CBORText(m, 27); err != nil {
		return err
	}
	if soBytes, err := core.CBORBytes(m, 28); err != nil {
		return err
	} else if len(soBytes) > 0 {
		o.SaleOffer = soBytes
	}
	if o.Description, err = core.CBORText(m, 29); err != nil {
		return err
	}
	o.Description = core.SanitizeUntrustedText(o.Description, 280)
	if o.Tags, err = core.CBORStrings(m, 30); err != nil {
		return err
	}
	if o.BondOutpoint, err = core.CBORText(m, 31); err != nil {
		return err
	}
	if o.BondBEEFHex, err = core.CBORText(m, 32); err != nil {
		return err
	}
	if o.IsHub, err = core.CBORBool(m, 33); err != nil {
		return err
	}
	if o.Direct, err = core.CBORBool(m, 34); err != nil {
		return err
	}
	rev, err := core.CBORInt(m, 35)
	if err != nil {
		return err
	}
	o.Revision = int(rev)
	if o.Exp, err = core.CBORInt(m, 36); err != nil {
		return err
	}
	if o.PayloadFormat, err = core.CBORText(m, 37); err != nil {
		return err
	}
	if o.ZKScheme, err = core.CBORText(m, 101); err != nil {
		return err
	}
	if o.ZKProofCBOR, err = core.CBORBytes(m, 103); err != nil {
		return err
	}
	if o.CiphertextMode, err = core.CBORText(m, 105); err != nil {
		return err
	}
	if o.VerdictOutpoint, err = core.CBORText(m, 107); err != nil {
		return err
	}
	if o.VerdictBEEF, err = core.CBORBytes(m, 109); err != nil {
		return err
	}
	if o.ZKAnchorMetaJSON, err = core.CBORText(m, 111); err != nil {
		return err
	}
	if o.ZKNonce, err = core.CBORText(m, 113); err != nil {
		return err
	}
	if rawSplits, ok := m[115]; ok {
		var sErr error
		if o.RoyaltySplits, sErr = decodeRoyaltySplitsCBOR(rawSplits); sErr != nil {
			return sErr
		}
	}
	return nil
}

// --- PackRef CBOR ---

var packRefKnownKeys = func() map[uint64]struct{} {
	k := core.KnownKeyRange(1, 20)
	for _, ext := range []uint64{101, 103, 105, 107, 109, 111, 113, 115} {
		k[ext] = struct{}{}
	}
	return k
}()

func decodePackRefCBOR(v cbor.Value) (PackRef, error) {
	m, extra, err := core.SplitCBORMap(v, packRefKnownKeys)
	if err != nil {
		return PackRef{}, err
	}
	var pk PackRef
	pk.Extra = extra
	if pk.Shard, err = core.CBORText(m, 1); err != nil {
		return PackRef{}, err
	}
	if pk.Domains, err = core.CBORStrings(m, 2); err != nil {
		return PackRef{}, err
	}
	if pk.ChirpURL, err = core.CBORText(m, 3); err != nil {
		return PackRef{}, err
	}
	if pk.RootHex, err = core.CBORText(m, 4); err != nil {
		return PackRef{}, err
	}
	if pk.OntologyID, err = core.CBORText(m, 5); err != nil {
		return PackRef{}, err
	}
	if pk.TargetOntologyID, err = core.CBORText(m, 6); err != nil {
		return PackRef{}, err
	}
	cnt, err := core.CBORInt(m, 7)
	if err != nil {
		return PackRef{}, err
	}
	pk.Count = int(cnt)
	if pk.Grade, err = core.CBORText(m, 8); err != nil {
		return PackRef{}, err
	}
	uc, err := core.CBORUint(m, 9)
	if err != nil {
		return PackRef{}, err
	}
	pk.UnitCount = uint32(uc)
	if pk.PricingMode, err = core.CBORText(m, 10); err != nil {
		return PackRef{}, err
	}
	if pk.EnabledModes, err = core.CBORStrings(m, 11); err != nil {
		return PackRef{}, err
	}
	if pk.PriceSats, err = core.CBORUint(m, 12); err != nil {
		return PackRef{}, err
	}
	if pk.SatsPer1kUnits, err = core.CBORUint(m, 13); err != nil {
		return PackRef{}, err
	}
	if pk.QueryPriceSats, err = core.CBORUint(m, 14); err != nil {
		return PackRef{}, err
	}
	if pk.SubscriptionPriceSats, err = core.CBORUint(m, 15); err != nil {
		return PackRef{}, err
	}
	if pk.SubscriptionSec, err = core.CBORInt(m, 16); err != nil {
		return PackRef{}, err
	}
	if pk.FreshnessClass, err = core.CBORText(m, 17); err != nil {
		return PackRef{}, err
	}
	if pk.UsageRights, err = core.CBORText(m, 18); err != nil {
		return PackRef{}, err
	}
	if pk.QueryEndpoint, err = core.CBORText(m, 19); err != nil {
		return PackRef{}, err
	}
	if pk.FeedEndpoint, err = core.CBORText(m, 20); err != nil {
		return PackRef{}, err
	}
	if err := decodePackRefSkillExt(m, &pk); err != nil {
		return PackRef{}, err
	}
	return pk, nil
}

func decodePackRefSkillExt(m map[uint64]cbor.Value, pk *PackRef) error {
	var err error
	if pk.SkillName, err = core.CBORText(m, 101); err != nil {
		return err
	}
	if pk.SkillVersion, err = core.CBORText(m, 103); err != nil {
		return err
	}
	if pk.WasmSHA256, err = core.CBORText(m, 105); err != nil {
		return err
	}
	if pk.CallPriceSats, err = core.CBORUint(m, 107); err != nil {
		return err
	}
	if pk.SkillUnsealURL, err = core.CBORText(m, 109); err != nil {
		return err
	}
	if pk.Description, err = core.CBORText(m, 111); err != nil {
		return err
	}
	pk.Description = core.SanitizeUntrustedText(pk.Description, 280)
	if pk.PreviewSample, err = core.CBORText(m, 113); err != nil {
		return err
	}
	pk.PreviewSample = core.SanitizeUntrustedText(pk.PreviewSample, 280)
	pk.BondSats, err = core.CBORUint(m, 115)
	return err
}

// --- AttestationAd CBOR ---

var attestationKnownKeys = core.KnownKeyRange(1, 13)

func (a AttestationAd) DomainTag() []byte { return attestationDomainTag }

func (a AttestationAd) EncodeCanonicalCBOR() ([]byte, error) {
	m := cbor.Map{
		{Key: uint64(1), Val: a.AttestHash},
		{Key: uint64(2), Val: a.Role},
		{Key: uint64(3), Val: a.Pub},
		{Key: uint64(4), Val: a.SubjectPub},
		{Key: uint64(5), Val: a.Net},
		{Key: uint64(8), Val: a.DealID},
		{Key: uint64(9), Val: a.DealReceiptHash},
		{Key: uint64(10), Val: a.Token},
		{Key: uint64(11), Val: a.CompositeBP},
		{Key: uint64(12), Val: a.Exp},
	}
	if len(a.Domains) > 0 {
		m = append(m, cbor.Pair{Key: uint64(6), Val: core.CBORStringsVal(a.Domains)})
	}
	if a.OntologyID != "" {
		m = append(m, cbor.Pair{Key: uint64(7), Val: a.OntologyID})
	}
	if a.CounterProofToken != "" {
		m = append(m, cbor.Pair{Key: uint64(13), Val: a.CounterProofToken})
	}
	var err error
	m, err = core.AppendExtraPairs(m, attestationKnownKeys, a.Extra)
	if err != nil {
		return nil, err
	}
	m = core.MaybeAppendGrease(m, core.WireGreaseEnabled())
	return core.EncodeCBOR(m)
}

func decodeAttestationCBOR(raw []byte) (AttestationAd, []cbor.Pair, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return AttestationAd{}, nil, fmt.Errorf("bstack: decode attestation cbor: %w", err)
	}
	m, extra, err := core.SplitCBORMap(v, attestationKnownKeys)
	if err != nil {
		return AttestationAd{}, nil, fmt.Errorf("bstack: attestation map: %w", err)
	}
	var a AttestationAd
	a.Extra = extra
	if a.AttestHash, err = core.CBORText(m, 1); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.Role, err = core.CBORText(m, 2); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.Pub, err = core.CBORText(m, 3); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.SubjectPub, err = core.CBORText(m, 4); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.Net, err = core.CBORText(m, 5); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.Domains, err = core.CBORStrings(m, 6); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.OntologyID, err = core.CBORText(m, 7); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.DealID, err = core.CBORText(m, 8); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.DealReceiptHash, err = core.CBORText(m, 9); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.Token, err = core.CBORText(m, 10); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.CompositeBP, err = core.CBORInt(m, 11); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.Exp, err = core.CBORInt(m, 12); err != nil {
		return AttestationAd{}, nil, err
	}
	if a.CounterProofToken, err = core.CBORText(m, 13); err != nil {
		return AttestationAd{}, nil, err
	}
	return a, extra, nil
}

// --- Signed Envelope Helpers ({1: rawCanonicalAdCBOR (bstr), 2: sigDERBytes (bstr)}) ---

var signedEnvelopeKnownKeys = core.KnownKeyRange(1, 2)

func encodeSignedEnvelope(rawAd []byte, sigHex string, extra []cbor.Pair) ([]byte, error) {
	sigBytes, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil {
		return nil, fmt.Errorf("bstack: invalid signature hex: %w", err)
	}
	m := cbor.Map{
		{Key: uint64(1), Val: rawAd},
		{Key: uint64(2), Val: sigBytes},
	}
	m, err = core.AppendExtraPairs(m, signedEnvelopeKnownKeys, extra)
	if err != nil {
		return nil, err
	}
	return core.EncodeCBOR(m)
}

func decodeSignedEnvelope(body []byte) (rawAd []byte, sigHex string, extra []cbor.Pair, err error) {
	v, err := core.DecodeCBOR(body)
	if err != nil {
		return nil, "", nil, fmt.Errorf("bstack: decode signed envelope: %w", err)
	}
	m, extra, err := core.SplitCBORMap(v, signedEnvelopeKnownKeys)
	if err != nil {
		return nil, "", nil, fmt.Errorf("bstack: signed envelope map: %w", err)
	}
	rawAd, err = core.CBORBytes(m, 1)
	if err != nil || len(rawAd) == 0 {
		if err == nil {
			err = errors.New("bstack: signed envelope missing payload bytes")
		}
		return nil, "", nil, err
	}
	sigBytes, err := core.CBORBytes(m, 2)
	if err != nil {
		return nil, "", nil, err
	}
	return rawAd, hex.EncodeToString(sigBytes), extra, nil
}

// NewWantPayload encodes a SignedWant into a pure RFC 8949 CDE CBOR MarketPayload.
func NewWantPayload(sw SignedWant) (MarketPayload, error) {
	raw := sw.RawCBOR
	if len(raw) == 0 {
		var err error
		raw, err = sw.Want.EncodeCanonicalCBOR()
		if err != nil {
			return MarketPayload{}, err
		}
	}
	body, err := encodeSignedEnvelope(raw, sw.Sig, sw.Extra)
	if err != nil {
		return MarketPayload{}, err
	}
	return MarketPayload{Kind: KindWant, KindNum: 1, Body: body}, nil
}

// DecodeWantPayload decodes a pure CBOR SignedWant body (preserving RawCBOR & odd Extra keys).
func DecodeWantPayload(body []byte) (SignedWant, error) {
	rawAd, sigHex, envExtra, err := decodeSignedEnvelope(body)
	if err != nil {
		return SignedWant{}, err
	}
	w, _, err := decodeWantCBOR(rawAd)
	if err != nil {
		return SignedWant{}, err
	}
	return SignedWant{Want: w, Sig: sigHex, RawCBOR: rawAd, Extra: envExtra}, nil
}

// NewOfferPayload encodes a SignedOffer into a pure RFC 8949 CDE CBOR MarketPayload.
func NewOfferPayload(so SignedOffer) (MarketPayload, error) {
	raw := so.RawCBOR
	if len(raw) == 0 {
		var err error
		raw, err = so.Offer.EncodeCanonicalCBOR()
		if err != nil {
			return MarketPayload{}, err
		}
	}
	body, err := encodeSignedEnvelope(raw, so.Sig, so.Extra)
	if err != nil {
		return MarketPayload{}, err
	}
	return MarketPayload{Kind: KindOffer, KindNum: 2, Body: body}, nil
}

// DecodeOfferPayload decodes a pure CBOR SignedOffer body (preserving RawCBOR & odd Extra keys).
func DecodeOfferPayload(body []byte) (SignedOffer, error) {
	rawAd, sigHex, envExtra, err := decodeSignedEnvelope(body)
	if err != nil {
		return SignedOffer{}, err
	}
	o, err := decodeOfferCBOR(rawAd)
	if err != nil {
		return SignedOffer{}, err
	}
	return SignedOffer{Offer: o, Sig: sigHex, RawCBOR: rawAd, Extra: envExtra}, nil
}

// NewAttestationPayload encodes a SignedAttestation into a pure RFC 8949 CDE CBOR MarketPayload.
func NewAttestationPayload(sat SignedAttestation) (MarketPayload, error) {
	raw := sat.RawCBOR
	if len(raw) == 0 {
		var err error
		raw, err = sat.Attestation.EncodeCanonicalCBOR()
		if err != nil {
			return MarketPayload{}, err
		}
	}
	body, err := encodeSignedEnvelope(raw, sat.Sig, sat.Extra)
	if err != nil {
		return MarketPayload{}, err
	}
	return MarketPayload{Kind: KindAttestation, KindNum: 4, Body: body}, nil
}

// DecodeAttestationPayload decodes a pure CBOR SignedAttestation body (preserving RawCBOR & odd Extra keys).
func DecodeAttestationPayload(body []byte) (SignedAttestation, error) {
	rawAd, sigHex, envExtra, err := decodeSignedEnvelope(body)
	if err != nil {
		return SignedAttestation{}, err
	}
	att, _, err := decodeAttestationCBOR(rawAd)
	if err != nil {
		return SignedAttestation{}, err
	}
	return SignedAttestation{Attestation: att, Sig: sigHex, RawCBOR: rawAd, Extra: envExtra}, nil
}

// --- RetirementAd CBOR (`nkr\x01`) ---

var retirementKnownKeys = core.KnownKeyRange(1, 6)

func (r RetirementAd) DomainTag() []byte { return retirementDomainTag }

func (r RetirementAd) EncodeCanonicalCBOR() ([]byte, error) {
	m := cbor.Map{
		{Key: uint64(1), Val: r.TargetID},
		{Key: uint64(2), Val: r.Target},
		{Key: uint64(3), Val: r.Pub},
		{Key: uint64(4), Val: r.Net},
		{Key: uint64(6), Val: r.Exp},
	}
	if len(r.Domains) > 0 {
		m = append(m, cbor.Pair{Key: uint64(5), Val: core.CBORStringsVal(r.Domains)})
	}
	var err error
	m, err = core.AppendExtraPairs(m, retirementKnownKeys, r.Extra)
	if err != nil {
		return nil, err
	}
	m = core.MaybeAppendGrease(m, core.WireGreaseEnabled())
	return core.EncodeCBOR(m)
}

func decodeRetirementCBOR(raw []byte) (RetirementAd, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return RetirementAd{}, fmt.Errorf("bstack: decode retirement cbor: %w", err)
	}
	m, extra, err := core.SplitCBORMap(v, retirementKnownKeys)
	if err != nil {
		return RetirementAd{}, fmt.Errorf("bstack: retirement map: %w", err)
	}
	var r RetirementAd
	r.Extra = extra
	if r.TargetID, err = core.CBORText(m, 1); err != nil {
		return RetirementAd{}, err
	}
	if r.Target, err = core.CBORText(m, 2); err != nil {
		return RetirementAd{}, err
	}
	if r.Pub, err = core.CBORText(m, 3); err != nil {
		return RetirementAd{}, err
	}
	if r.Net, err = core.CBORText(m, 4); err != nil {
		return RetirementAd{}, err
	}
	if r.Domains, err = core.CBORStrings(m, 5); err != nil {
		return RetirementAd{}, err
	}
	if r.Exp, err = core.CBORInt(m, 6); err != nil {
		return RetirementAd{}, err
	}
	return r, nil
}

// NewRetirementPayload encodes a SignedRetirement into a pure RFC 8949 CDE CBOR MarketPayload (`nkr\x01`).
func NewRetirementPayload(sr SignedRetirement) (MarketPayload, error) {
	raw := sr.RawCBOR
	if len(raw) == 0 {
		var err error
		raw, err = sr.Retirement.EncodeCanonicalCBOR()
		if err != nil {
			return MarketPayload{}, err
		}
	}
	body, err := encodeSignedEnvelope(raw, sr.Sig, sr.Extra)
	if err != nil {
		return MarketPayload{}, err
	}
	return MarketPayload{Kind: KindRetirement, KindNum: 8, Body: body}, nil
}

// DecodeRetirementPayload decodes a pure CBOR SignedRetirement body (`nkr\x01`).
func DecodeRetirementPayload(body []byte) (SignedRetirement, error) {
	rawAd, sigHex, envExtra, err := decodeSignedEnvelope(body)
	if err != nil {
		return SignedRetirement{}, err
	}
	r, err := decodeRetirementCBOR(rawAd)
	if err != nil {
		return SignedRetirement{}, err
	}
	return SignedRetirement{Retirement: r, Sig: sigHex, RawCBOR: rawAd, Extra: envExtra}, nil
}
