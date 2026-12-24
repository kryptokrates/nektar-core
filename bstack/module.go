package bstack

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/pushdrop"

	policy "github.com/kryptokrates/nektar-core/guard"
)

const (
	// MaxMarketBEEFBytes caps carrier AtomicBEEFs admitted into tm_nektar_* (matching bbox DefaultMaxBEEF = 64 KiB).
	MaxMarketBEEFBytes = 65_536
	// MaxUnminedFundingTreeOutputs bounds direct 0-conf nk\x02 funding trees before first confirmation.
	MaxUnminedFundingTreeOutputs = 32
	// MaxUnminedAncestorOutputs bounds unmined ancestor funding transactions (e.g. wallet fanouts,
	// exchange batch payouts, or sibling bb\x02 funding trees whose change funds nk\x02).
	MaxUnminedAncestorOutputs = 256
	// MinLiveFundingTreeFeeSatPerKB requires 0-conf nk\x02 funding trees on live networks to pay real relay fee.
	MinLiveFundingTreeFeeSatPerKB = 100
)

var ErrMarketTakedown = errors.New("market record blocked by operator takedown policy")

// MarketEvent is emitted whenever the Nektar overlay LookupService admits a verified market artifact.
// The embedded Hub assigns monotonic Seq numbers and fans these out over cursored SSE (/events).
// BEEF carries the verified transaction bytes so subscribers & federation peers verify locally without refetch.
type MarketEvent struct {
	Seq        int64         `json:"seq,omitempty"`
	Topic      string        `json:"topic"`
	TxID       string        `json:"txid"`
	Vout       uint32        `json:"vout"`
	AdmittedAt int64         `json:"admittedAt"`
	Payload    MarketPayload `json:"payload"`
	BEEF       []byte        `json:"beef,omitempty"`
	RawJSON    []byte        `json:"-"` // optional pre-marshaled JSON shared across Hub SSE fanout
	SlimJSON   []byte        `json:"-"` // optional pre-marshaled JSON omitting raw BEEF for ?format=slim SSE clients
	BuyerPub   string        `json:"-"` // optional OfferAd recipient pubkey for targeted Hub SSE delivery
}

// FundingOutpointTracker enforces 1-carrier-per-funding-outpoint, single-use unmined root UTXO tracking,
// and kill-switch sweep retraction inside MarketTopicManager.
type FundingOutpointTracker interface {
	CheckFundingSlot(fundingOutpoint, carrierTxid string) error
	CheckUnminedTreeRoot(rootOutpoint, fundTxid string) error
}

// MarketTopicManager implements lightwebinc/bcommon/module.TopicManager for one `tm_nektar_*` lane or hall.
type MarketTopicManager struct {
	Net       string
	Topic     string
	Nibble    string
	Outpoints        FundingOutpointTracker
	Deny             *policy.DenyList
	VerifyAnchorHead func(ctx context.Context, ad AnchorHeadAd, net string) error
	Now              func() time.Time
}

func (m *MarketTopicManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// MarketRefusalError implements LightBSV overlay-engine/pkg/module.Refusal (`Refused() bool`)
// structurally so invalid carrier submissions are answered as HTTP 400 refusals rather than HTTP 500 host faults.
type MarketRefusalError struct {
	Err error
}

func (e *MarketRefusalError) Error() string {
	if e == nil || e.Err == nil {
		return "market carrier refused"
	}
	return "market carrier refused: " + e.Err.Error()
}

func (e *MarketRefusalError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func (e *MarketRefusalError) Refused() bool {
	return true
}

// ExtractMarketPayload extracts a canonical Nektar CBOR record from a canonical PushDrop locking script.
func ExtractMarketPayload(s *script.Script) (MarketPayload, bool, error) {
	if s == nil {
		return MarketPayload{}, false, nil
	}
	if pushdrop.CheckCanonical(s) != nil {
		return MarketPayload{}, false, nil //nolint:nilerr // non-canonical PushDrop scripts are simply not market records
	}
	if fields, ok := pushdrop.Fields(*s); ok && len(fields) > 0 {
		p, decErr := DecodePayload(fields[0])
		if decErr == nil {
			return p, true, nil
		}
	}
	return MarketPayload{}, false, nil
}

// ExtractNkt1Payload is preserved as an alias for ExtractMarketPayload.
func ExtractNkt1Payload(s *script.Script) (MarketPayload, bool, error) {
	return ExtractMarketPayload(s)
}

func isCustomHallTopic(topic string) bool {
	hall, ok := strings.CutPrefix(topic, TopicPrefix)
	return ok && CheckMarketHall(hall) == nil
}

func netsCompatible(expectedNet, gotNet string) bool {
	if expectedNet == "" {
		return true
	}
	if strings.EqualFold(expectedNet, gotNet) {
		return true
	}
	return NetTopicToken(expectedNet) == NetTopicToken(gotNet)
}

// TopicMatchesPayload checks whether an already-signature-verified MarketPayload matches expectedTopic
// on expectedNet (avoiding redundant ECDSA verification when one submission targets multiple topics on the same Hub).
func TopicMatchesPayload(expectedNet, expectedTopic string, p MarketPayload) bool {
	if expectedTopic == "" || isCustomHallTopic(expectedTopic) {
		return true
	}
	switch p.Kind {
	case KindWant:
		sw, err := DecodeWantPayload(p.Body)
		if err != nil {
			return false
		}
		return topicMatchesAd(expectedNet, expectedTopic, sw.Want.Domains, sw.Want.OntologyID)
	case KindOffer:
		so, err := DecodeOfferPayload(p.Body)
		if err != nil {
			return false
		}
		return topicMatchesAd(expectedNet, expectedTopic, so.Offer.Domains, so.Offer.OntologyID)
	case KindAttestation:
		sat, err := DecodeAttestationPayload(p.Body)
		if err != nil {
			return false
		}
		doms := sat.Attestation.Domains
		if len(doms) == 0 {
			doms = []string{"general"}
		}
		return topicMatchesAd(expectedNet, expectedTopic, doms, sat.Attestation.OntologyID)
	case KindRetirement:
		sr, err := DecodeRetirementPayload(p.Body)
		if err != nil {
			return false
		}
		doms := sr.Retirement.Domains
		if len(doms) == 0 {
			return true
		}
		return topicMatchesAd(expectedNet, expectedTopic, doms, "")
	case KindLawBookRelease:
		sr, err := DecodeLawBookReleasePayload(p.Body)
		if err != nil {
			return false
		}
		return topicMatchesAd(expectedNet, expectedTopic, []string{sr.Release.Shard}, sr.Release.RulesRoot)
	case KindAnchorHead:
		ad, err := DecodeAnchorHeadPayload(p.Body)
		if err != nil {
			return false
		}
		return topicMatchesAd(expectedNet, expectedTopic, []string{ad.ShardTag}, "")
	default:
		return false
	}
}

// ValidateMarketPayload verifies the signed body, network tag, domain bounds, lane routing, and expiry.
func ValidateMarketPayload(p MarketPayload, expectedNet, expectedTopic string, now time.Time) error {
	nowMs := now.UnixMilli()
	maxExp := now.Add(MaxLifetime + 5*time.Minute).UnixMilli()
	switch p.Kind {
	case KindWant:
		return validateWantPayload(p.Body, expectedNet, expectedTopic, nowMs, maxExp)
	case KindOffer:
		return validateOfferPayload(p.Body, expectedNet, expectedTopic, nowMs, maxExp)
	case KindAttestation:
		return validateAttestationPayload(p.Body, expectedNet, expectedTopic, nowMs, maxExp)
	case KindRetirement:
		return validateRetirementPayload(p.Body, expectedNet, expectedTopic, nowMs, maxExp)
	case KindLawBookRelease:
		return validateLawBookReleasePayload(p.Body, expectedNet, expectedTopic, nowMs, maxExp)
	case KindAnchorHead:
		ad, err := DecodeAnchorHeadPayload(p.Body)
		if err != nil {
			return err
		}
		if !netsCompatible(expectedNet, ad.Net) {
			return fmt.Errorf("anchor_head net %q != %q", ad.Net, expectedNet)
		}
		if expectedTopic != "" && !isCustomHallTopic(expectedTopic) && !topicMatchesAd(expectedNet, expectedTopic, []string{ad.ShardTag}, "") {
			return errors.New("anchor_head shardTag does not match topic lane")
		}
		return nil
	default:
		return fmt.Errorf("unsupported market kind %q", p.Kind)
	}
}

func validateWantPayload(body []byte, expectedNet, expectedTopic string, nowMs, maxExp int64) error {
	sw, err := DecodeWantPayload(body)
	if err != nil {
		return fmt.Errorf("invalid want CBOR: %w", err)
	}
	if sw.Want.WantID == "" || sw.Want.Pub == "" {
		return errors.New("want missing wantId or pub")
	}
	if !netsCompatible(expectedNet, sw.Want.Net) {
		return fmt.Errorf("want net %q != %q", sw.Want.Net, expectedNet)
	}
	if len(sw.Want.Domains) == 0 || len(sw.Want.Domains) > MaxDomains {
		return errors.New("want domains out of range")
	}
	if len(sw.Want.Query) > 1024 {
		return errors.New("want query exceeds 1024 bytes")
	}
	if err := validateOptionalHash32("want ontologyId", sw.Want.OntologyID); err != nil {
		return err
	}
	if sw.Want.Exp <= 0 || sw.Want.Exp < nowMs || sw.Want.Exp > maxExp {
		return errors.New("want missing exp, expired, or lifetime too long")
	}
	if err := VerifyArtifactRaw(sw.Want.Pub, sw.Sig, sw.Want.DomainTag(), sw.RawCBOR); err != nil {
		return err
	}
	if expectedTopic != "" && !isCustomHallTopic(expectedTopic) && !topicMatchesAd(expectedNet, expectedTopic, sw.Want.Domains, sw.Want.OntologyID) {
		return errors.New("want domain or ontology does not match topic lane")
	}
	return nil
}

func validateOfferPayload(body []byte, expectedNet, expectedTopic string, nowMs, maxExp int64) error {
	so, err := DecodeOfferPayload(body)
	if err != nil {
		return fmt.Errorf("invalid offer CBOR: %w", err)
	}
	if err := validateOfferFields(so.Offer, expectedNet, nowMs, maxExp); err != nil {
		return err
	}
	if err := VerifyArtifactRaw(so.Offer.Pub, so.Sig, so.Offer.DomainTag(), so.RawCBOR); err != nil {
		return err
	}
	if expectedTopic != "" && !isCustomHallTopic(expectedTopic) && !topicMatchesAd(expectedNet, expectedTopic, so.Offer.Domains, so.Offer.OntologyID) {
		return errors.New("offer domain or ontology does not match topic lane")
	}
	return nil
}

func validateOfferFields(off OfferAd, expectedNet string, nowMs, maxExp int64) error {
	if off.OfferID == "" || off.WantID == "" || off.Pub == "" {
		return errors.New("offer missing required ids or pub")
	}
	leafRaw, lErr := hex.DecodeString(strings.TrimSpace(off.Leaf))
	if lErr != nil || len(leafRaw) != 32 {
		return errors.New("offer missing or invalid 32-byte hex leaf")
	}
	if err := validateOptionalHash32("offer ontologyId", off.OntologyID); err != nil {
		return err
	}
	if err := validateOptionalHash32("offer edgesRoot", off.EdgesRoot); err != nil {
		return err
	}
	if !netsCompatible(expectedNet, off.Net) {
		return fmt.Errorf("offer net %q != %q", off.Net, expectedNet)
	}
	if len(off.Domains) == 0 || len(off.Domains) > MaxDomains {
		return errors.New("offer domains out of range")
	}
	if len(off.Description) > 280 {
		return errors.New("offer description exceeds 280 bytes")
	}
	if len(off.Tags) > 8 {
		return errors.New("offer tags exceed max 8")
	}
	for _, tag := range off.Tags {
		if len(tag) > 32 {
			return errors.New("offer tag exceeds 32 bytes")
		}
	}
	if off.Exp <= 0 || off.Exp < nowMs || off.Exp > maxExp {
		return errors.New("offer missing exp, expired, or lifetime too long")
	}
	return nil
}

func validateAttestationPayload(body []byte, expectedNet, expectedTopic string, nowMs, maxExp int64) error {
	sat, err := DecodeAttestationPayload(body)
	if err != nil {
		return fmt.Errorf("invalid attestation CBOR: %w", err)
	}
	att := sat.Attestation
	if err := validateAttestationFields(att, expectedNet, nowMs, maxExp); err != nil {
		return err
	}
	if err := VerifyArtifactRaw(att.Pub, sat.Sig, att.DomainTag(), sat.RawCBOR); err != nil {
		return err
	}
	if expectedTopic == "" || isCustomHallTopic(expectedTopic) {
		return nil
	}
	doms := att.Domains
	if len(doms) == 0 {
		doms = []string{"general"}
	}
	if !topicMatchesAd(expectedNet, expectedTopic, doms, att.OntologyID) {
		return errors.New("attestation domain does not match topic lane")
	}
	return nil
}

func validateAttestationFields(att AttestationAd, expectedNet string, nowMs, maxExp int64) error {
	if att.AttestHash == "" || att.Pub == "" || att.SubjectPub == "" || att.DealID == "" || att.DealReceiptHash == "" {
		return errors.New("attestation missing required fields")
	}
	if strings.EqualFold(att.Pub, att.SubjectPub) {
		return errors.New("attestation self-rating is forbidden")
	}
	switch att.Role {
	case "buyer_rates_seller", "buyer_rates_box_seller", "buyer_unilateral_fault", "seller_rates_buyer":
	default:
		return fmt.Errorf("attestation invalid role %q", att.Role)
	}
	if !strings.HasPrefix(strings.TrimSpace(att.Token), "nektarrep2.") {
		return errors.New(`attestation token must have prefix "nektarrep2."`)
	}
	if len(att.Token) > 65536 {
		return errors.New("attestation token exceeds size cap")
	}
	if err := validateOptionalHash32("attestation attestHash", att.AttestHash); err != nil {
		return err
	}
	if err := validateOptionalHash32("attestation dealReceiptHash", att.DealReceiptHash); err != nil {
		return err
	}
	if att.OntologyID != "" && !strings.EqualFold(att.OntologyID, "global") {
		if err := validateOptionalHash32("attestation ontologyId", att.OntologyID); err != nil {
			return err
		}
	}
	if att.CompositeBP < 0 || att.CompositeBP > 10000 {
		return errors.New("attestation compositeBp out of range [0, 10000]")
	}
	if !netsCompatible(expectedNet, att.Net) {
		return fmt.Errorf("attestation net %q != %q", att.Net, expectedNet)
	}
	if len(att.Domains) > MaxDomains {
		return errors.New("attestation domains out of range")
	}
	if att.Exp <= 0 || att.Exp < nowMs || att.Exp > maxExp {
		return errors.New("attestation missing exp, expired, or lifetime too long")
	}
	return nil
}

func validateRetirementPayload(body []byte, expectedNet, expectedTopic string, nowMs, maxExp int64) error {
	sr, err := DecodeRetirementPayload(body)
	if err != nil {
		return fmt.Errorf("invalid retirement CBOR: %w", err)
	}
	ret := sr.Retirement
	if ret.TargetID == "" || ret.Pub == "" || (ret.Target != string(KindWant) && ret.Target != string(KindOffer)) {
		return errors.New("retirement missing targetId, pub, or valid target kind")
	}
	if !netsCompatible(expectedNet, ret.Net) {
		return fmt.Errorf("retirement net %q != %q", ret.Net, expectedNet)
	}
	if len(ret.Domains) > MaxDomains {
		return errors.New("retirement domains out of range")
	}
	if ret.Exp <= 0 || ret.Exp < nowMs || ret.Exp > maxExp {
		return errors.New("retirement missing exp, expired, or lifetime too long")
	}
	if err := VerifyArtifactRaw(ret.Pub, sr.Sig, ret.DomainTag(), sr.RawCBOR); err != nil {
		return err
	}
	if expectedTopic != "" && !isCustomHallTopic(expectedTopic) && len(ret.Domains) > 0 && !topicMatchesAd(expectedNet, expectedTopic, ret.Domains, "") {
		return errors.New("retirement domain does not match topic lane")
	}
	return nil
}

func validateOptionalHash32(label, val string) error {
	s := strings.TrimSpace(val)
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return fmt.Errorf("%s must be 32-byte hex", label)
	}
	return nil
}

func topicMatchesAd(net, topic string, domains []string, ontologyID string) bool {
	if ot := OntologyTopic(net, ontologyID); ot != "" && ot == topic {
		return true
	}
	for _, d := range domains {
		if DomainTopic(net, d) == topic || LaneOf(net, d) == topic {
			return true
		}
	}
	return false
}

// DynamicTopicForMarket returns an on-demand MarketTopicManager when topic is a valid
// `tm_nektar_<net>_dom_<slug>` or `tm_nektar_<net>_ont_<id16>` topic for net.
func DynamicTopicForMarket(net, topic string) *MarketTopicManager {
	if !IsValidDynamicMarketTopic(net, topic) {
		return nil
	}
	return &MarketTopicManager{
		Net:   net,
		Topic: topic,
	}
}

// ClassifyNkt1 implements bcommon/carrier.Classify for canonical CBOR Nektar PushDrop records.
func ClassifyNkt1(payload []byte) (bool, error) {
	if _, ok := ClaimsMarketMagic(payload); !ok {
		return false, nil
	}
	if _, err := DecodePayload(payload); err != nil {
		return true, err
	}
	return true, nil
}

// ExtractPayloadIdentity returns the compressed 33-byte identity pubkey declared inside a MarketPayload.
func ExtractPayloadIdentity(p MarketPayload) ([]byte, error) {
	var pubHex string
	switch p.Kind {
	case KindWant:
		sw, err := DecodeWantPayload(p.Body)
		if err != nil {
			return nil, fmt.Errorf("invalid want CBOR: %w", err)
		}
		pubHex = sw.Want.Pub
	case KindOffer:
		so, err := DecodeOfferPayload(p.Body)
		if err != nil {
			return nil, fmt.Errorf("invalid offer CBOR: %w", err)
		}
		pubHex = so.Offer.Pub
	case KindAttestation:
		sat, err := DecodeAttestationPayload(p.Body)
		if err != nil {
			return nil, fmt.Errorf("invalid attestation CBOR: %w", err)
		}
		pubHex = sat.Attestation.Pub
	case KindRetirement:
		sr, err := DecodeRetirementPayload(p.Body)
		if err != nil {
			return nil, fmt.Errorf("invalid retirement CBOR: %w", err)
		}
		pubHex = sr.Retirement.Pub
	case KindLawBookRelease:
		sr, err := DecodeLawBookReleasePayload(p.Body)
		if err != nil {
			return nil, fmt.Errorf("invalid lawbook_release CBOR: %w", err)
		}
		pubHex = sr.Release.Pub
	case KindAnchorHead:
		if _, err := DecodeAnchorHeadPayload(p.Body); err != nil {
			return nil, fmt.Errorf("invalid anchor_head CBOR: %w", err)
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported market kind %q", p.Kind)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(raw) != 33 {
		return nil, errors.New("invalid 33-byte compressed identity pubkey")
	}
	return raw, nil
}

func isLiveMarketNet(net string) bool {
	tok := NetTopicToken(net)
	return tok == "main" || tok == "test"
}

// MaxUnminedFundingTreeDepth caps unmined ancestor hops beneath an unmined nk\x02 funding tree on
// live networks: depth 3 lets a newly funded user deposit -> anchor -> fund carrier tree -> publish
// (or fall back to 0-conf KindBboxRelay) immediately without waiting for L1 confirmation while
// strictly requiring finality, bounded width, and >= MinLiveFundingTreeFeeSatPerKB on every hop.
const (
	MaxUnminedFundingTreeDepth = 3
	MaxMarketCarrierBEEFTxs    = 12
)

func verifyMarketFundingParent(tx *transaction.Transaction, expectedNet string) error {
	if tx == nil || len(tx.Inputs) == 0 || tx.Inputs[0] == nil {
		return errors.New("carrier missing funding input")
	}
	in0 := tx.Inputs[0]
	fundTx := in0.SourceTransaction
	if fundTx == nil {
		return nil // unit tests calling VerifyMarketCarrier on standalone tx without BEEF parent
	}
	if int(in0.SourceTxOutIndex) >= len(fundTx.Outputs) || fundTx.Outputs[in0.SourceTxOutIndex] == nil {
		return errors.New("carrier funding output index out of range")
	}
	srcOut := fundTx.Outputs[in0.SourceTxOutIndex]
	if _, ok := carrier.DecodeFunding(srcOut.LockingScript, TagFunding); !ok {
		return errors.New("carrier input 0 does not spend a canonical nk\\x02 funding output")
	}
	if fundTx.MerklePath != nil || !isLiveMarketNet(expectedNet) {
		return nil
	}
	return verifyLiveUnminedFundingTx(fundTx, MaxUnminedFundingTreeDepth, true)
}

func verifyLiveUnminedFundingTx(cur *transaction.Transaction, remainingDepth int, isDirectTree bool) error {
	if cur == nil {
		return errors.New("unmined nk\\x02 funding tree missing parent")
	}
	if cur.MerklePath != nil {
		return nil
	}
	if remainingDepth <= 0 {
		return errors.New("multi-hop unmined ancestor chain refused for nk\\x02 carrier")
	}
	maxOuts := MaxUnminedAncestorOutputs
	if isDirectTree {
		maxOuts = MaxUnminedFundingTreeOutputs
	}
	if cur.LockTime != 0 || len(cur.Inputs) == 0 || len(cur.Outputs) > maxOuts {
		return errors.New("unmined nk\\x02 funding tree violates finality or width bound")
	}
	var inSum, outSum uint64
	for _, fin := range cur.Inputs {
		if fin == nil || fin.SequenceNumber != transaction.MaxTxInSequenceNum || fin.SourceTransaction == nil {
			return errors.New("unmined nk\\x02 funding tree missing final parent")
		}
		if fin.SourceTransaction.MerklePath == nil {
			if err := verifyLiveUnminedFundingTx(fin.SourceTransaction, remainingDepth-1, false); err != nil {
				return err
			}
		}
		if int(fin.SourceTxOutIndex) >= len(fin.SourceTransaction.Outputs) || fin.SourceTransaction.Outputs[fin.SourceTxOutIndex] == nil {
			return errors.New("unmined nk\\x02 funding tree parent output out of range")
		}
		inSum += fin.SourceTransaction.Outputs[fin.SourceTxOutIndex].Satoshis
	}
	for _, fout := range cur.Outputs {
		if fout != nil {
			outSum += fout.Satoshis
		}
	}
	if inSum <= outSum {
		return errors.New("zero-fee unmined nk\\x02 funding tree refused on live network")
	}
	feeSats := inSum - outSum
	txSize := uint64(max(len(cur.Bytes()), 1))
	if feeSats*1000 < txSize*MinLiveFundingTreeFeeSatPerKB {
		return fmt.Errorf("unmined nk\\x02 funding tree fee %d sats below %d sat/kB floor", feeSats, MinLiveFundingTreeFeeSatPerKB)
	}
	return nil
}

// VerifyMarketCarrier decodes and enforces all bcommon/carrier REFUSED-* rules
// (canonical PushDrop shape, unmineable locktime/sequence, canonical single-push unlocking script,
// BRC-42 key derivation from the payload's declared identity key, PushDrop field signature, and
// canonical nk\x02 funding parent verification) followed by ValidateMarketPayload.
func VerifyMarketCarrier(tx *transaction.Transaction, expectedNet, expectedTopic string, now time.Time) (uint32, MarketPayload, error) {
	c, err := carrier.Decode(tx, ClassifyNkt1)
	if err != nil {
		return 0, MarketPayload{}, err
	}
	p, err := DecodePayload(c.Payload)
	if err != nil {
		return 0, MarketPayload{}, err
	}
	if p.Kind == KindAnchorHead {
		if err := ValidateMarketPayload(p, expectedNet, expectedTopic, now); err != nil {
			return 0, MarketPayload{}, err
		}
		return c.OutputIndex, p, nil
	}
	idBytes, err := ExtractPayloadIdentity(p)
	if err != nil {
		return 0, MarketPayload{}, err
	}
	if err := c.Validate(MarketCarrierParams, idBytes); err != nil {
		return 0, MarketPayload{}, err
	}
	if err := verifyMarketFundingParent(tx, expectedNet); err != nil {
		return 0, MarketPayload{}, err
	}
	if err := ValidateMarketPayload(p, expectedNet, expectedTopic, now); err != nil {
		return 0, MarketPayload{}, err
	}
	return c.OutputIndex, p, nil
}

// IsMarketFundingSweep reports whether tx is a mineable kill-switch sweep spending at least one
// Nektar `nk\x02` funding-tree output (`LockTime == 0`, final input sequence, >=1 output).
func IsMarketFundingSweep(tx *transaction.Transaction) ([]string, bool) {
	return IsMarketFundingSweepForNet(tx, "")
}

// IsMarketFundingSweepForNet enforces mined finality (`MerklePath != nil`) on live networks unless
// an explicit relay fee >= 100 sat/kB is paid, preventing 0-fee unmined sweep RAM/disk flooding.
func IsMarketFundingSweepForNet(tx *transaction.Transaction, net string) ([]string, bool) {
	if tx == nil || tx.LockTime != 0 || len(tx.Inputs) == 0 || len(tx.Outputs) == 0 {
		return nil, false
	}
	if len(tx.Inputs) > 256 {
		return nil, false
	}
	var swept []string
	var inSum, outSum uint64
	allParentsPresent := true
	for _, in := range tx.Inputs {
		if in == nil || in.SourceTXID == nil || in.SequenceNumber != transaction.MaxTxInSequenceNum {
			return nil, false
		}
		if in.SourceTransaction == nil || int(in.SourceTxOutIndex) >= len(in.SourceTransaction.Outputs) {
			allParentsPresent = false
			continue
		}
		srcOut := in.SourceTransaction.Outputs[in.SourceTxOutIndex]
		if srcOut == nil || srcOut.LockingScript == nil {
			allParentsPresent = false
			continue
		}
		inSum += srcOut.Satoshis
		if _, ok := carrier.DecodeFunding(srcOut.LockingScript, TagFunding); ok {
			swept = append(swept, fmt.Sprintf("%s.%d", in.SourceTXID.String(), in.SourceTxOutIndex))
		}
	}
	if len(swept) == 0 {
		return nil, false
	}
	if isLiveMarketNet(net) && tx.MerklePath == nil {
		for _, fout := range tx.Outputs {
			if fout != nil {
				outSum += fout.Satoshis
			}
		}
		if !allParentsPresent || inSum <= outSum {
			return nil, false
		}
		fee := inSum - outSum
		if fee*1000 < uint64(max(len(tx.Bytes()), 1))*MinLiveFundingTreeFeeSatPerKB {
			return nil, false
		}
	}
	return swept, true
}

type parsedMarketTxKey struct{}

type parsedMarketTx struct {
	tx   *transaction.Transaction
	txid string
}

// WithParsedMarketTx attaches an already-parsed subject transaction to ctx so MarketTopicManager.Precheck
// and MarketLookupService.OutputAdmittedByTopic can reuse it without re-parsing BEEF bytes.
func WithParsedMarketTx(ctx context.Context, tx *transaction.Transaction, txid *chainhash.Hash) context.Context {
	if tx == nil || txid == nil {
		return ctx
	}
	return context.WithValue(ctx, parsedMarketTxKey{}, parsedMarketTx{tx: tx, txid: txid.String()})
}

// ParsedMarketTxFrom retrieves an already-parsed subject transaction attached via WithParsedMarketTx.
func ParsedMarketTxFrom(ctx context.Context) (*transaction.Transaction, string, bool) {
	if ctx == nil {
		return nil, "", false
	}
	p, ok := ctx.Value(parsedMarketTxKey{}).(parsedMarketTx)
	if !ok || p.tx == nil || p.txid == "" {
		return nil, "", false
	}
	return p.tx, p.txid, true
}

type sharedMarketPrecheckKey struct{}

type sharedMarketPrecheck struct {
	txid    string
	net     string
	isSweep bool
	vout    uint32
	payload MarketPayload
	err     error
}

type marketPrecheckKey struct{ m *MarketTopicManager }

type marketPrecheckVerdict struct {
	txid    string
	isSweep bool
	vout    uint32
	err     error
}

// Precheck implements LightBSV overlay-engine's module.Prechecker contract:
// runs stateless CBOR decoding, carrier framing, and ECDSA field signature verification
// ONCE per transaction BEFORE the host acquires the per-topic lock, then checks TopicMatchesPayload
// for each target topic without re-running ECDSA.
func (m *MarketTopicManager) Precheck(ctx context.Context) context.Context {
	var tx *transaction.Transaction
	var txidHex string
	if p, ok := ctx.Value(parsedMarketTxKey{}).(parsedMarketTx); ok && p.tx != nil && p.txid != "" {
		tx = p.tx
		txidHex = p.txid
	} else if raw, ok := module.Submission(ctx); ok && len(raw) > 0 {
		beef, subject, txid, err := guard.ParseBEEF(raw, guard.DefaultBound)
		if err != nil || subject == nil || txid == nil {
			return ctx
		}
		if linked := beef.FindAtomicTransactionByHash(txid); linked != nil {
			tx = linked
		} else {
			tx = subject
		}
		txidHex = txid.String()
	} else {
		return ctx
	}

	shared, ok := ctx.Value(sharedMarketPrecheckKey{}).(*sharedMarketPrecheck)
	if !ok || shared == nil || shared.txid != txidHex || !netsCompatible(m.Net, shared.net) {
		if _, isSweep := IsMarketFundingSweepForNet(tx, m.Net); isSweep {
			shared = &sharedMarketPrecheck{txid: txidHex, net: m.Net, isSweep: true}
		} else {
			vout, payload, err := VerifyMarketCarrier(tx, m.Net, "", m.now())
			if err == nil && m.Deny != nil {
				if _, blocked := m.Deny.Check(policy.DenyKindTxID, txidHex); blocked {
					err = ErrMarketTakedown
				} else if idBytes, idErr := ExtractPayloadIdentity(payload); idErr == nil {
					if _, blocked := m.Deny.Check(policy.DenyKindPubKey, hex.EncodeToString(idBytes)); blocked {
						err = ErrMarketTakedown
					}
				}
			}
			shared = &sharedMarketPrecheck{
				txid:    txidHex,
				net:     m.Net,
				vout:    vout,
				payload: payload,
				err:     err,
			}
		}
		ctx = context.WithValue(ctx, sharedMarketPrecheckKey{}, shared)
	}

	if shared.isSweep {
		return context.WithValue(ctx, marketPrecheckKey{m}, &marketPrecheckVerdict{txid: txidHex, isSweep: true})
	}
	err := shared.err
	if err == nil && !TopicMatchesPayload(m.Net, m.Topic, shared.payload) {
		err = errors.New("market payload domain or ontology does not match topic lane")
	}
	if err == nil && shared.payload.Kind == KindAnchorHead {
		ad, decErr := DecodeAnchorHeadPayload(shared.payload.Body)
		switch {
		case decErr != nil:
			err = decErr
		case m.VerifyAnchorHead != nil:
			err = m.VerifyAnchorHead(ctx, ad, m.Net)
		case isLiveMarketNet(m.Net):
			err = errors.New("anchor_head SPV verifier not configured on live hub")
		}
	}
	return context.WithValue(ctx, marketPrecheckKey{m}, &marketPrecheckVerdict{txid: txidHex, vout: shared.vout, err: err})
}

func (m *MarketTopicManager) IdentifyAdmissibleOutputs(ctx context.Context, beef *transaction.Beef, txid *chainhash.Hash, _ []uint32) (overlay.AdmittanceInstructions, error) {
	var out overlay.AdmittanceInstructions
	if beef == nil || txid == nil {
		return out, nil
	}
	if raw, ok := module.Submission(ctx); ok && len(raw) > MaxMarketBEEFBytes {
		return out, &MarketRefusalError{Err: fmt.Errorf("market carrier BEEF %d bytes exceeds max %d", len(raw), MaxMarketBEEFBytes)}
	}
	if len(beef.Transactions) > MaxMarketCarrierBEEFTxs {
		return out, &MarketRefusalError{Err: fmt.Errorf("market carrier BEEF contains %d transactions (max %d)", len(beef.Transactions), MaxMarketCarrierBEEFTxs)}
	}
	txidHex := txid.String()
	if m.Deny != nil {
		if reason, blocked := m.Deny.Check(policy.DenyKindTxID, txidHex); blocked {
			return out, &MarketRefusalError{Err: fmt.Errorf("%w: %s", ErrMarketTakedown, reason)}
		}
	}
	tx := beef.FindAtomicTransactionByHash(txid)
	if tx == nil {
		tx = beef.FindTransaction(txidHex)
	}
	if tx == nil {
		return out, nil
	}
	var vout uint32
	if v, ok := ctx.Value(marketPrecheckKey{m}).(*marketPrecheckVerdict); ok && v != nil && v.txid == txidHex {
		if v.isSweep {
			out.OutputsToAdmit = append(out.OutputsToAdmit, 0)
			return out, nil
		}
		if v.err != nil {
			return out, &MarketRefusalError{Err: v.err}
		}
		vout = v.vout
	} else {
		if _, isSweep := IsMarketFundingSweepForNet(tx, m.Net); isSweep {
			out.OutputsToAdmit = append(out.OutputsToAdmit, 0)
			return out, nil
		}
		var payload MarketPayload
		var err error
		vout, payload, err = VerifyMarketCarrier(tx, m.Net, m.Topic, m.now())
		if err != nil {
			return out, &MarketRefusalError{Err: err}
		}
		if m.Deny != nil {
			if idBytes, idErr := ExtractPayloadIdentity(payload); idErr == nil {
				if reason, blocked := m.Deny.Check(policy.DenyKindPubKey, hex.EncodeToString(idBytes)); blocked {
					return out, &MarketRefusalError{Err: fmt.Errorf("%w: %s", ErrMarketTakedown, reason)}
				}
			}
		}
	}
	if len(tx.Inputs) == 0 || tx.Inputs[0] == nil || tx.Inputs[0].SourceTXID == nil {
		return out, &MarketRefusalError{Err: errors.New("carrier missing funding input")}
	}
	if tx.Inputs[0].SourceTransaction == nil {
		if pTx := beef.FindTransaction(tx.Inputs[0].SourceTXID.String()); pTx != nil {
			tx.Inputs[0].SourceTransaction = pTx
		}
	}
	if err := verifyMarketFundingParent(tx, m.Net); err != nil {
		return out, &MarketRefusalError{Err: err}
	}
	if m.Outpoints != nil {
		fop := fmt.Sprintf("%s.%d", tx.Inputs[0].SourceTXID.String(), tx.Inputs[0].SourceTxOutIndex)
		if err := m.Outpoints.CheckFundingSlot(fop, txidHex); err != nil {
			return out, &MarketRefusalError{Err: err}
		}
		if fundTx := tx.Inputs[0].SourceTransaction; fundTx != nil && fundTx.MerklePath == nil {
			fundTxID := tx.Inputs[0].SourceTXID.String()
			for _, fin := range fundTx.Inputs {
				if fin != nil && fin.SourceTXID != nil {
					rop := fmt.Sprintf("%s.%d", fin.SourceTXID.String(), fin.SourceTxOutIndex)
					if err := m.Outpoints.CheckUnminedTreeRoot(rop, fundTxID); err != nil {
						return out, &MarketRefusalError{Err: err}
					}
				}
			}
		}
	}
	out.OutputsToAdmit = append(out.OutputsToAdmit, vout)
	return out, nil
}

func (m *MarketTopicManager) GetDocumentation() string {
	return "Nektar v0.1 market lane topic manager (`tm_nektar_<net>_<nibble>`) validating signed canonical CBOR `nkt1` wants, offers, and directory announcements."
}

func (m *MarketTopicManager) GetMetaData() *overlay.MetaData {
	return &overlay.MetaData{
		Name:        m.Topic,
		Description: "Nektar v0.1 signed market lane",
		Version:     "0.1.0",
	}
}

// MarketTopics returns all 16 canonical nibble market lane topic names (`tm_nektar_<net>_0..f`).
func MarketTopics(net string) []string {
	tok := NetTopicToken(net)
	out := make([]string, 16)
	for i := range 16 {
		out[i] = fmt.Sprintf("tm_nektar_%s_%c", tok, 'a'+i)
	}
	return out
}

// ParseLaneNibbles normalizes an optional slice or comma-separated list of hex nibbles ("0".."f")
// into a deduplicated ordered slice. Empty input returns all 16 nibble lanes ("0".."f").
func ParseLaneNibbles(raw []string) []string {
	seen := make(map[string]bool, 16)
	var out []string
	for _, item := range raw {
		for tok := range strings.SplitSeq(item, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if idx := strings.LastIndex(tok, "_"); idx >= 0 && idx+1 < len(tok) {
				tok = tok[idx+1:]
			}
			if len(tok) == 1 && tok[0] >= 'a' && tok[0] <= 'p' && !seen[tok] {
				seen[tok] = true
				out = append(out, tok)
			}
		}
	}
	if len(out) == 0 {
		out = make([]string, 16)
		for i := range 16 {
			out[i] = string('a' + byte(i))
		}
	}
	return out
}

// NewMarketModuleWithLanes registers only the configured subset of nibble lanes (or all 0..f when lanes is empty),
// enabling horizontal Hub sharding across independent nodes.
func NewMarketModuleWithLanes(net string, lanes []string, onAdmit func(MarketEvent)) module.Factory {
	shards := ParseLaneNibbles(lanes)
	netTok := NetTopicToken(net)
	return func(h module.Host) (module.Module, error) {
		ls := NewMarketLookupService(h, onAdmit)
		topics := make(map[string]module.TopicManager, len(shards))
		for _, shard := range shards {
			name := fmt.Sprintf("tm_nektar_%s_%s", netTok, shard)
			topics[name] = &MarketTopicManager{
				Net:       net,
				Topic:     name,
				Nibble:    shard,
				Outpoints: ls,
			}
		}
		return module.Module{
			Topics: topics,
			Lookups: map[string]module.LookupService{
				LookupService: ls,
			},
		}, nil
	}
}
