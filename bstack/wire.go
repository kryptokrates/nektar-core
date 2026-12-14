package bstack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"

	"github.com/kryptokrates/nektar-core/artifactsig"
	"github.com/kryptokrates/nektar-core/core"
)

const (
	// MaxPayload caps encoded nkt1 CBOR records at 64 KiB so live Testnet/Mainnet
	// bilateral nektarrep2.* attestations carrying multi-hop SPV PaymentBEEFs and
	// 0-conf KindBboxRelay envelopes fit cleanly without truncating SPV proofs.
	MaxPayload = 65536
	// SingleDatagramPayloadTarget (Paper 013 §2.2, DEV-15) is the recommended CBOR payload ceiling
	// so the complete PushDrop carrier + AtomicBEEF fits in a single 1308 B WireGuard UDP datagram
	// without IP fragmentation or multi-frame reassembly overhead.
	SingleDatagramPayloadTarget = 1024
	// SingleDatagramBEEFCeiling is the 1BSV Paper 013 §2.2 single-datagram WireGuard MTU ceiling (1308 bytes).
	SingleDatagramBEEFCeiling = 1308
	MaxDomains                = 3
	MaxLifetime               = 7 * 24 * time.Hour
	LookupService             = "ls_nektar"
	Originator                = "nektar"
)

// ExceedsSingleDatagramBudget reports whether an encoded market carrier exceeds the Paper 013
// 1308 B WireGuard single-datagram budget (advisory telemetry for keeping public ads compact).
func ExceedsSingleDatagramBudget(beefLen int) bool {
	return beefLen > SingleDatagramBEEFCeiling
}

var (
	MarketMagic = MagicMarket
	FundingTag  = TagFunding

	// MarketCarrierParams pins Nektar's PushDrop carrier derivation ([1, "nektar"], key "record")
	// and funding-tree tag ("nk\x02") on Lightweb's bcommon/carrier (bcommon/docs/registry.md).
	MarketCarrierParams = carrier.Params{
		Derivation: RecordDerivation,
		FundingTag: TagFunding,
		ValidatePayload: func(b []byte) error {
			_, err := DecodePayload(b)
			return err
		},
	}
)

type ArtifactKind string

const (
	KindWant        ArtifactKind = "want"
	KindOffer       ArtifactKind = "offer"
	KindAttestation ArtifactKind = "attestation"
	KindRetirement  ArtifactKind = "retirement"
	// KindFeedUpdate (odd non-critical RFC 6709 kind 9) carries an encrypted Grade S live feed frame
	// broadcast ONCE onto tm_nektar_<net>_feed_<alpha16> (1BSV Paper 006 §6, DEV-08).
	KindFeedUpdate ArtifactKind = "feed_update"
)

// ErrUnknownCriticalKind is returned when an nkt1 payload carries an unknown EVEN kind >= 6 (RFC 6709 / RFC-003).
var ErrUnknownCriticalKind = errors.New("bstack: unknown critical (even) artifact kind")

// MarketPayload is the canonical nkt1 pure RFC 8949 CDE CBOR envelope riding on tm_nektar_<net>_<nibble> lanes.
type MarketPayload struct {
	Kind    ArtifactKind `json:"kind"`
	KindNum uint64       `json:"kindNum,omitempty"` // numeric kind (1..4 core, odd 5..255 non-critical extension)
	Body    []byte       `json:"body"`              // exact canonical RFC 8949 CDE CBOR bytes of Signed* envelope
	Extra   []cbor.Pair  `json:"extra,omitempty"`   // preserved non-critical odd extension keys
}

// IsUnknownExtensionKind reports whether p carries an unrecognized forward-compatible non-critical odd extension kind.
func (p MarketPayload) IsUnknownExtensionKind() bool {
	if strings.HasPrefix(string(p.Kind), "ext:") {
		return true
	}
	switch p.Kind {
	case KindWant, KindOffer, KindAttestation, KindRetirement, KindFeedUpdate, KindLawBookRelease, KindAdjudicationHead:
		return false
	default:
		return p.KindNum >= 5 && p.KindNum%2 == 1
	}
}

// SignedWant advertises a buyer's knowledge request on the market lanes.
type SignedWant struct {
	Want    WantAd      `json:"want"`
	Sig     string      `json:"sig"`
	RawCBOR []byte      `json:"-"`
	Extra   []cbor.Pair `json:"-"` // preserved non-critical odd envelope extension keys
}

type WantAd struct {
	WantID            string   `json:"wantId"`
	Pub               string   `json:"pub"`
	Net               string   `json:"net"`
	Domains           []string `json:"domains"`
	Query             string   `json:"query"`
	OntologyID        string   `json:"ontologyId,omitempty"` // optional 32-byte hex committed TBox OntologyID
	MaxSats           uint64   `json:"maxSats"`
	MinGrade          string   `json:"minGrade,omitempty"`          // NMU-1 minimum grade: C | B | A | S
	MaxSatsPer1kUnits uint64   `json:"maxSatsPer1kUnits,omitempty"` // NMU-1 max normalized unit price (milli-sats/triple)
	FreshnessClass    string   `json:"freshnessClass,omitempty"`    // NMU-1: ephemeral | versioned | evergreen
	RequiredRights    string   `json:"requiredRights,omitempty"`    // NMU-1: inference_only | distill_resellable
	PricingMode       string   `json:"pricingMode,omitempty"`       // NMU-1: spot | per_query | subscription
	Revision          int      `json:"revision"`
	Exp               int64    `json:"exp"` // unix ms
	// RFC-003 non-critical odd extension keys (101..107): Zero-Knowledge Blind-Purchase preferences.
	RequireZK  bool        `json:"requireZk,omitempty"`
	ZKOnChain  bool        `json:"zkOnChain,omitempty"`
	ZKMinUnits uint32      `json:"zkMinUnits,omitempty"`
	ZKNonce    string      `json:"zkNonce,omitempty"` // 16-byte hex anti-replay challenge
	Extra      []cbor.Pair `json:"-"`                 // preserved non-critical odd CBOR extension keys
}

// SignedOffer advertises a seller's signed quote answering a WantAd.
type SignedOffer struct {
	Offer   OfferAd     `json:"offer"`
	Sig     string      `json:"sig"`
	RawCBOR []byte      `json:"-"`
	Extra   []cbor.Pair `json:"-"` // preserved non-critical odd envelope extension keys
}

type OfferAd struct {
	OfferID         string          `json:"offerId"`
	WantID          string          `json:"wantId"`
	Pub             string          `json:"pub"`
	BuyerPub        string          `json:"buyerPub"`
	Net             string          `json:"net"`
	Domains         []string        `json:"domains"`
	PriceSats       uint64          `json:"priceSats"`
	Grade           string          `json:"grade,omitempty"`           // NMU-1 commodity grade: C | B | A | S
	UnitCount       uint32          `json:"unitCount,omitempty"`       // NMU-1 verified unique triples (or 1 text unit for C)
	SatsPer1kUnits  uint64          `json:"satsPer1kUnits,omitempty"`  // NMU-1 exact (priceSats*1000)/max(1,unitCount)
	FreshnessClass  string          `json:"freshnessClass,omitempty"`  // NMU-1: ephemeral | versioned | evergreen
	ValidUntilUnix  int64           `json:"validUntilUnix,omitempty"`  // NMU-1 unix seconds TTL for ephemeral units
	SubjectVersion  string          `json:"subjectVersion,omitempty"`  // NMU-1 version pin (e.g. "go-1.27.4")
	UsageRights     string          `json:"usageRights,omitempty"`     // NMU-1: inference_only | distill_resellable
	PricingMode     string          `json:"pricingMode,omitempty"`     // NMU-1: spot | per_query | subscription
	SubscriptionSec int64           `json:"subscriptionSec,omitempty"` // NMU-1 duration seconds when pricingMode==subscription
	FeedURL         string          `json:"feedUrl,omitempty"`         // NMU-1 live SSE supersession endpoint (Grade S / subscription)
	Shard           string          `json:"shard,omitempty"`
	Leaf            string          `json:"leaf,omitempty"`
	OntologyID      string          `json:"ontologyId,omitempty"` // optional 32-byte hex TBox OntologyID
	EdgesRoot       string          `json:"edgesRoot,omitempty"`  // optional 32-byte hex accepted-edge Merkle root
	ChirpURL        string          `json:"chirpUrl,omitempty"`
	KeyCommitHex    string          `json:"keyCommitHex,omitempty"`
	PayAddress      string          `json:"payAddress,omitempty"`
	PayIdentityKey  string          `json:"payIdentityKey,omitempty"`
	SellerURL       string          `json:"sellerUrl,omitempty"`
	BboxOffice      string          `json:"bboxOffice,omitempty"`
	SaleOffer       json.RawMessage `json:"saleOffer,omitempty"`
	Description     string          `json:"description,omitempty"`
	Tags            []string        `json:"tags,omitempty"`
	BondOutpoint    string          `json:"bondOutpoint,omitempty"`
	BondBEEFHex     string          `json:"bondBeefHex,omitempty"`
	IsHub           bool            `json:"isHub,omitempty"`
	Direct          bool            `json:"direct,omitempty"`
	Revision        int             `json:"revision"`
	Exp             int64           `json:"exp"`
	PayloadFormat   string          `json:"payloadFormat,omitempty"` // "nkt" for self-verifying .nkt capsule delivery
	// RFC-003 non-critical odd extension keys (101..113): Gear 1 & Gear 2 Zero-Knowledge Blind-Purchase proofs.
	ZKScheme         string            `json:"zkScheme,omitempty"`         // "plonk-bn254-v1" | "groth16-bn254-v1"
	ZKProofCBOR      []byte            `json:"zkProofCbor,omitempty"`      // canonical CBOR zk.ProofEnvelope (<= 2 KiB)
	CiphertextMode   string            `json:"ciphertextMode,omitempty"`   // "brc369" | "poseidon2-aead-v1" | "poseidon2-chunk-v1"
	VerdictOutpoint  string            `json:"verdictOutpoint,omitempty"`  // Gear 2 ClaimVerdict "<txid>:<vout>"
	VerdictBEEF      []byte            `json:"verdictBeef,omitempty"`      // Gear 2 ClaimVerdict BEEF bytes
	ZKAnchorMetaJSON string            `json:"zkAnchorMetaJson,omitempty"` // JSON store.BatchAnchorZKMeta for pre-pay VerifyAnchorMetaV2
	ZKNonce          string            `json:"zkNonce,omitempty"`          // 16-byte hex anti-replay offer nonce bound into OfferBindHash
	RoyaltySplits    []core.PayeeShare `json:"royaltySplits,omitempty"`    // optional multi-payee basis-point splits settled atomically in 1 BRC-29 tx
	Extra            []cbor.Pair       `json:"-"`                          // preserved non-critical odd CBOR extension keys
}

// PackRef advertises a content-addressed CHIRP shard pack (or ontology/bridge repo) in a signed AnnounceAd.
type PackRef struct {
	Shard                 string   `json:"shard"`
	Domains               []string `json:"domains,omitempty"`
	ChirpURL              string   `json:"chirpUrl"`
	RootHex               string   `json:"rootHex,omitempty"`
	OntologyID            string   `json:"ontologyId,omitempty"`
	TargetOntologyID      string   `json:"targetOntologyId,omitempty"` // populated for cross-ontology Bridge Shards
	Count                 int      `json:"count,omitempty"`
	Grade                 string   `json:"grade,omitempty"`                 // NMU-1 highest provable grade in shard
	UnitCount             uint32   `json:"unitCount,omitempty"`             // NMU-1 verified units per pack/average
	PricingMode           string   `json:"pricingMode,omitempty"`           // primary pricing mode (spot | per_query | subscription)
	EnabledModes          []string `json:"enabledModes,omitempty"`          // independent enabled modes for multi-mode listings
	PriceSats             uint64   `json:"priceSats,omitempty"`             // spot ask in sats
	SatsPer1kUnits        uint64   `json:"satsPer1kUnits,omitempty"`        // normalized spot unit price (milli-sats/triple)
	QueryPriceSats        uint64   `json:"queryPriceSats,omitempty"`        // per_query metered recall ask (BRC-105 402)
	SubscriptionPriceSats uint64   `json:"subscriptionPriceSats,omitempty"` // subscription feed ask
	SubscriptionSec       int64    `json:"subscriptionSec,omitempty"`       // subscription window duration in seconds
	FreshnessClass        string   `json:"freshnessClass,omitempty"`
	UsageRights           string   `json:"usageRights,omitempty"`
	QueryEndpoint         string   `json:"queryEndpoint,omitempty"` // POST /v1/market/query URL
	FeedEndpoint          string   `json:"feedEndpoint,omitempty"`  // GET /v1/market/feeds/{shard} SSE URL
	// Non-critical odd CBOR extension keys (101..109): Pay-Per-Call Buyer-TEE WASM Skill discovery.
	SkillName      string `json:"skillName,omitempty"`
	SkillVersion   string `json:"skillVersion,omitempty"`
	WasmSHA256     string `json:"wasmSha256,omitempty"`
	CallPriceSats  uint64 `json:"callPriceSats,omitempty"`
	SkillUnsealURL string `json:"skillUnsealUrl,omitempty"`
	// Non-critical odd CBOR extension keys (111..115): Blind-trade trust metadata (scrubbed description, safe preview, bond).
	Description   string      `json:"description,omitempty"`
	PreviewSample string      `json:"previewSample,omitempty"`
	BondSats      uint64      `json:"bondSats,omitempty"`
	Extra         []cbor.Pair `json:"-"` // preserved non-critical odd CBOR extension keys
}

// SignedAttestation advertises a signed bilateral reputation attestation (`nektarrep1.*`) on the overlay.
type SignedAttestation struct {
	Attestation AttestationAd `json:"attestation"`
	Sig         string        `json:"sig"`
	RawCBOR     []byte        `json:"-"`
	Extra       []cbor.Pair   `json:"-"` // preserved non-critical odd envelope extension keys
}

// AttestationAd wraps a signed canonical CBOR `nektarrep1.*` token for overlay broadcast & ls_nektar lookup.
type AttestationAd struct {
	AttestHash        string      `json:"attestHash"`
	Role              string      `json:"role"` // buyer_rates_seller | seller_rates_buyer
	Pub               string      `json:"pub"`  // issuer compressed pubkey (33-byte hex)
	SubjectPub        string      `json:"subjectPub"`
	Net               string      `json:"net"`
	Domains           []string    `json:"domains,omitempty"`
	OntologyID        string      `json:"ontologyId,omitempty"`
	DealID            string      `json:"dealId"`
	DealReceiptHash   string      `json:"dealReceiptHash"`
	Token             string      `json:"token"` // nektarrep2.<base64url>
	CompositeBP       int64       `json:"compositeBp"`
	Exp               int64       `json:"exp"`                         // unix ms
	CounterProofToken string      `json:"counterProofToken,omitempty"` // optional nektarcounter1.* refuting false non-delivery
	Extra             []cbor.Pair `json:"-"`                           // preserved non-critical odd CBOR extension keys
}

// SignedRetirement advertises a signed carrier retirement/revocation (`nkr\x01`) on the overlay.
type SignedRetirement struct {
	Retirement RetirementAd `json:"retirement"`
	Sig        string       `json:"sig"`
	RawCBOR    []byte       `json:"-"`
	Extra      []cbor.Pair  `json:"-"`
}

// RetirementAd retires a previously advertised WantID or OfferID signed by its original author.
type RetirementAd struct {
	TargetID string      `json:"targetId"`
	Target   string      `json:"target"` // want | offer
	Pub      string      `json:"pub"`
	Net      string      `json:"net"`
	Domains  []string    `json:"domains,omitempty"`
	Exp      int64       `json:"exp"`
	Extra    []cbor.Pair `json:"-"`
}

// EncodePayload encodes a MarketPayload as a pure RFC 8949 CDE CBOR record via bcommon/record
// using Nektar's registered 4-byte magics (`nkw\x01`, `nko\x01`, `nka\x01`, `nkr\x01`, `nkm\x01`).
func EncodePayload(p MarketPayload) ([]byte, error) {
	var kindNum uint64
	magic := MagicMarket
	switch p.Kind {
	case KindWant:
		kindNum = 1
		magic = MagicWant
	case KindOffer:
		kindNum = 2
		magic = MagicOffer
	case KindAttestation:
		kindNum = 4
		magic = MagicAttestation
	case KindRetirement:
		kindNum = 8
		magic = MagicRetirement
	case KindFeedUpdate:
		kindNum = KindNumFeedUpdate
		magic = MagicMarket
	case KindLawBookRelease:
		kindNum = KindNumLawBookRelease
		magic = MagicMarket
	case KindAdjudicationHead:
		kindNum = KindNumAdjudicationHead
		magic = MagicMarket
	default:
		if p.KindNum >= 5 && p.KindNum <= 255 {
			kindNum = p.KindNum
		} else if strings.HasPrefix(string(p.Kind), "ext:") {
			var parsed uint64
			if _, err := fmt.Sscanf(strings.TrimPrefix(string(p.Kind), "ext:"), "%d", &parsed); err == nil && parsed >= 5 && parsed <= 255 {
				kindNum = parsed
			}
		}
		if kindNum == 0 {
			return nil, fmt.Errorf("bstack: unknown artifact kind %q", p.Kind)
		}
		if kindNum%2 == 0 {
			return nil, fmt.Errorf("%w: %d", ErrUnknownCriticalKind, kindNum)
		}
	}
	if len(p.Body) == 0 {
		return nil, errors.New("bstack: empty market record body")
	}
	if _, err := core.DecodeCBOR(p.Body); err != nil {
		return nil, fmt.Errorf("bstack: market record body must be canonical CBOR: %w", err)
	}
	m := cbor.Map{
		{Key: uint64(0), Val: magic},
		{Key: uint64(1), Val: kindNum},
		{Key: uint64(2), Val: p.Body},
	}
	var extra cbor.Map
	if len(p.Extra) > 0 {
		extra = make(cbor.Map, 0, len(p.Extra)+1)
		for _, pair := range p.Extra {
			k, ok := pair.Key.(uint64)
			if !ok || k <= 2 {
				return nil, fmt.Errorf("bstack: invalid market record extension key %v", pair.Key)
			}
			if k%2 == 0 {
				return nil, fmt.Errorf("bstack: %w: %d", core.ErrUnknownCriticalKey, k)
			}
			extra = append(extra, pair)
		}
	}
	if core.WireGreaseEnabled() {
		extra = core.MaybeAppendGrease(extra, true)
	}
	return record.Encode(m, extra, MaxPayload)
}

// DecodePayload decodes a pure RFC 8949 CDE CBOR Nektar market record via bcommon/record,
// enforcing 4-byte magic alignment (`nkw\x01`, `nko\x01`, `nka\x01`, `nkr\x01`, `nkm\x01`),
// critical (even) unknown-key/kind rejection, and non-critical (odd) extension preservation.
func DecodePayload(b []byte) (MarketPayload, error) {
	matchedMagic, ok := ClaimsMarketMagic(b)
	if !ok {
		if len(b) >= 4 && b[0] == 'n' && b[1] == 'k' && b[3] > 0x01 {
			return MarketPayload{}, fmt.Errorf("%w: market record version %d requires newer nektar binary (run `nektar upgrade`)", core.ErrUpgradeRequired, b[3])
		}
		return MarketPayload{}, errors.New("bstack: payload does not carry registered nk*\\x01 record magic")
	}
	f, err := record.Decode(b, MaxPayload, 2, matchedMagic)
	if err != nil {
		return MarketPayload{}, fmt.Errorf("bstack: decode market record: %w", err)
	}
	kindNum, err := f.Uint(1, 1, 255)
	if err != nil {
		return MarketPayload{}, fmt.Errorf("bstack: kind field: %w", err)
	}
	bodyBytes, err := f.Bytes(2)
	if err != nil {
		return MarketPayload{}, fmt.Errorf("bstack: body field: %w", err)
	}
	if len(bodyBytes) == 0 {
		return MarketPayload{}, errors.New("bstack: empty market record body")
	}
	if _, err := core.DecodeCBOR(bodyBytes); err != nil {
		return MarketPayload{}, fmt.Errorf("bstack: market record body is not canonical CBOR: %w", err)
	}
	var extra []cbor.Pair
	for _, p := range f.Extra {
		k, ok := p.Key.(uint64)
		if !ok {
			return MarketPayload{}, fmt.Errorf("bstack: non-uint extension key %T", p.Key)
		}
		if k%2 == 0 {
			return MarketPayload{}, fmt.Errorf("bstack: %w (%w: key %d — run `nektar upgrade`)", core.ErrUnknownCriticalKey, core.ErrUpgradeRequired, k)
		}
		extra = append(extra, p)
	}
	var kind ArtifactKind
	switch kindNum {
	case 1:
		if string(matchedMagic) != string(MagicWant) && string(matchedMagic) != string(MagicMarket) {
			return MarketPayload{}, record.ErrMagic
		}
		kind = KindWant
	case 2:
		if string(matchedMagic) != string(MagicOffer) && string(matchedMagic) != string(MagicMarket) {
			return MarketPayload{}, record.ErrMagic
		}
		kind = KindOffer
	case 4:
		if string(matchedMagic) != string(MagicAttestation) && string(matchedMagic) != string(MagicMarket) {
			return MarketPayload{}, record.ErrMagic
		}
		kind = KindAttestation
	case 8:
		if string(matchedMagic) != string(MagicRetirement) && string(matchedMagic) != string(MagicMarket) {
			return MarketPayload{}, record.ErrMagic
		}
		kind = KindRetirement
	case KindNumFeedUpdate:
		if string(matchedMagic) != string(MagicMarket) {
			return MarketPayload{}, record.ErrMagic
		}
		kind = KindFeedUpdate
	case KindNumLawBookRelease:
		if string(matchedMagic) != string(MagicMarket) {
			return MarketPayload{}, record.ErrMagic
		}
		kind = KindLawBookRelease
	case KindNumAdjudicationHead:
		if string(matchedMagic) != string(MagicMarket) {
			return MarketPayload{}, record.ErrMagic
		}
		kind = KindAdjudicationHead
	default:
		if kindNum%2 == 0 {
			return MarketPayload{}, fmt.Errorf("%w: %d", ErrUnknownCriticalKind, kindNum)
		}
		if string(matchedMagic) != string(MagicMarket) {
			return MarketPayload{}, record.ErrMagic
		}
		kind = ArtifactKind(fmt.Sprintf("ext:%d", kindNum))
	}
	cp := make([]byte, len(bodyBytes))
	copy(cp, bodyBytes)
	return MarketPayload{Kind: kind, KindNum: kindNum, Body: cp, Extra: extra}, nil
}

// LaneNibble hashes domain to one BRC-87 lowercase shard letter ["a".."p"] (no digits, BRC-87 compliant).
func LaneNibble(domain string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(domain))))
	return string('a' + (sum[0] >> 4))
}

// LaneOf returns the BRC-87 shard overlay topic name `tm_nektar_<main|test|reg>_<a..p>`.
func LaneOf(net, domain string) string {
	return fmt.Sprintf("tm_nektar_%s_%s", NetTopicToken(net), LaneNibble(domain))
}

// DomainSlug canonicalizes a free-form domain label into a strict BRC-87 slug ([a-z_]{1,28}, no digits/hyphens/__).
func DomainSlug(domain string) string {
	return SanitizeBRC87Label(domain, "general", MaxDomainSlug)
}

// DomainTopic returns the dynamic BRC-87/BRC-223 semantic domain topic `tm_nektar_<main|test|reg>_dom_<slug>`.
func DomainTopic(net, domain string) string {
	return fmt.Sprintf("tm_nektar_%s_dom_%s", NetTopicToken(net), DomainSlug(domain))
}

// OntologyTopic returns the dynamic BRC-87/BRC-223 ontology topic `tm_nektar_<main|test|reg>_ont_<alpha16>` (empty if invalid).
func OntologyTopic(net, ontologyID string) string {
	oid := strings.ToLower(strings.TrimSpace(ontologyID))
	if len(oid) < OntologyAlpha16 || strings.EqualFold(oid, "global") {
		return ""
	}
	alpha16, ok := encodeHexToAlpha16(oid[:OntologyAlpha16])
	if !ok {
		return ""
	}
	return fmt.Sprintf("tm_nektar_%s_ont_%s", NetTopicToken(net), alpha16)
}

// FeedTopic returns the BRC-87/BRC-148/149 encrypted broadcast topic `tm_nektar_<net>_feed_<alpha16>`
// for a seller's live Grade S shard feed (1BSV Paper 006 §6, DEV-08: O(1) emit-once broadcast instead of O(N) SSE).
func FeedTopic(net, sellerPubHex, shard string) string {
	seller := strings.ToLower(strings.TrimSpace(sellerPubHex))
	sh := strings.TrimSpace(shard)
	if seller == "" || sh == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("nektar:feed:v1:" + seller + ":" + sh))
	alpha16, ok := encodeHexToAlpha16(hex.EncodeToString(sum[:8]))
	if !ok {
		return ""
	}
	return fmt.Sprintf("tm_nektar_%s_feed_%s", NetTopicToken(net), alpha16)
}

// TopicsForMarketAd returns the deduplicated static 16-shard BRC-87 market topics
// (`tm_nektar_<main|test|reg>_<a..p>`) for a market artifact, placing the primary domain's
// shard lane at index 0 so Hub restarts restore 100% of ls_nektar state from the 16 static lanes.
func TopicsForMarketAd(net string, domains []string, _ string) []string {
	doms := domains
	if len(doms) == 0 {
		doms = []string{"general"}
	}
	seen := make(map[string]bool, len(doms))
	out := make([]string, 0, len(doms))
	for _, d := range doms {
		t := LaneOf(net, d)
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// IsValidDynamicMarketTopic validates whether topic is a BRC-87 compliant `tm_nektar_<net>_dom_<slug>`,
// `tm_nektar_<net>_ont_<alpha16>`, `tm_nektar_<net>_feed_<alpha16>`, or `tm_nektar_<name>_<10letters>` hall topic.
func IsValidDynamicMarketTopic(net, topic string) bool {
	if CheckBRC87Topic(topic) != nil {
		return false
	}
	tok := NetTopicToken(net)
	domPfx := "tm_nektar_" + tok + "_dom_"
	if slug, ok := strings.CutPrefix(topic, domPfx); ok {
		return len(slug) >= 1 && len(slug) <= MaxDomainSlug
	}
	for _, alphaPfx := range []string{
		"tm_nektar_" + tok + "_ont_",
		"tm_nektar_" + tok + "_feed_",
	} {
		if alpha16, ok := strings.CutPrefix(topic, alphaPfx); ok {
			if len(alpha16) != OntologyAlpha16 {
				return false
			}
			for i := 0; i < len(alpha16); i++ {
				if !isAlpha16Byte(alpha16[i]) {
					return false
				}
			}
			return true
		}
	}
	if hall, ok := strings.CutPrefix(topic, TopicPrefix); ok {
		return CheckMarketHall(hall) == nil
	}
	return false
}

// DigestSigner signs 32-byte digests without exposing raw *ec.PrivateKey across package boundaries (ARCH-S1).
type DigestSigner interface {
	PubHex() string
	SignDigest(digest32 []byte) ([]byte, error)
}

// SignArtifactRawWithSigner signs exact canonical CBOR bytes under an explicit domain tag via DigestSigner.
func SignArtifactRawWithSigner(signer DigestSigner, tag, canonCBOR []byte) (string, error) {
	if signer == nil || signer.PubHex() == "" {
		return "", errors.New("bstack: nil signing key")
	}
	if len(tag) == 0 || len(canonCBOR) == 0 {
		return "", errors.New("bstack: domain tag and canonical CBOR required")
	}
	digest := core.DSHA256(core.Concat(tag, canonCBOR))
	der, err := signer.SignDigest(digest)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(der), nil
}

// SignArtifactWithSigner canonically signs any registered SignedCBORArtifact via DigestSigner.
func SignArtifactWithSigner(signer DigestSigner, artifact any) (string, error) {
	a, ok := artifact.(SignedCBORArtifact)
	if !ok {
		return "", fmt.Errorf("bstack: unregistered artifact type %T (must implement SignedCBORArtifact)", artifact)
	}
	canon, err := a.EncodeCanonicalCBOR()
	if err != nil {
		return "", err
	}
	return SignArtifactRawWithSigner(signer, a.DomainTag(), canon)
}

// SignArtifactRaw signs exact canonical CBOR bytes under an explicit domain tag.
func SignArtifactRaw(priv *ec.PrivateKey, tag, canonCBOR []byte) (string, error) {
	if priv == nil {
		return "", errors.New("bstack: nil signing key")
	}
	if len(tag) == 0 || len(canonCBOR) == 0 {
		return "", errors.New("bstack: domain tag and canonical CBOR required")
	}
	digest := core.DSHA256(core.Concat(tag, canonCBOR))
	sig, err := priv.Sign(digest)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sig.Serialize()), nil
}

const ArtifactKeyID = "artifact"

// BRC100SignatureCreator is the minimal BRC-100 signature subset satisfied by both sdkwallet.Interface and *sdkwallet.ProtoWallet.
type BRC100SignatureCreator interface {
	CreateSignature(ctx context.Context, args sdkwallet.CreateSignatureArgs, originator string) (*sdkwallet.CreateSignatureResult, error)
}

// SignArtifactRawWithWallet signs exact canonical CBOR bytes under an explicit domain tag via
// BRC-100 / BRC-43 ([1, "nektar"], key "artifact", CounterpartyAnyone), working identically in
// embedded and client (BSV Desktop) wallet modes without exposing raw private keys.
func SignArtifactRawWithWallet(ctx context.Context, w BRC100SignatureCreator, tag, canonCBOR []byte) (string, error) {
	if w == nil {
		return "", errors.New("bstack: nil BRC-100 wallet")
	}
	if len(tag) == 0 || len(canonCBOR) == 0 {
		return "", errors.New("bstack: domain tag and canonical CBOR required")
	}
	digest := core.DSHA256(core.Concat(tag, canonCBOR))
	res, err := w.CreateSignature(ctx, sdkwallet.CreateSignatureArgs{
		EncryptionArgs: sdkwallet.EncryptionArgs{
			ProtocolID:   Protocol,
			KeyID:        ArtifactKeyID,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeAnyone},
		},
		Data: digest,
	}, Originator)
	if err != nil || res == nil || res.Signature == nil {
		if err != nil {
			return "", err
		}
		return "", errors.New("bstack: empty BRC-100 signature result")
	}
	return hex.EncodeToString(res.Signature.Serialize()), nil
}

// SignArtifactWithWallet canonically signs any registered SignedCBORArtifact via BRC-100 / BRC-43.
func SignArtifactWithWallet(ctx context.Context, w BRC100SignatureCreator, artifact any) (string, error) {
	a, ok := artifact.(SignedCBORArtifact)
	if !ok {
		return "", fmt.Errorf("bstack: unregistered artifact type %T (must implement SignedCBORArtifact)", artifact)
	}
	canon, err := a.EncodeCanonicalCBOR()
	if err != nil {
		return "", err
	}
	return SignArtifactRawWithWallet(ctx, w, a.DomainTag(), canon)
}

// VerifyArtifactRaw verifies a domain-separated signature over exact canonical CBOR bytes,
// checking root-key ECDSA first (for persisted .nkt capsules & ads) and BRC-43 CounterpartyAnyone
// ([1, "nektar"], key "artifact") derived from pubHex for BRC-100 client wallets.
func VerifyArtifactRaw(pubHex, sigHex string, tag, canonCBOR []byte) error {
	return artifactsig.VerifyRaw(pubHex, sigHex, tag, canonCBOR)
}

// SignArtifact canonically signs any registered SignedCBORArtifact under its explicit domain-separation tag.
// Unregistered types fail closed (zero generic fallback tag).
func SignArtifact(priv *ec.PrivateKey, artifact any) (string, error) {
	a, ok := artifact.(SignedCBORArtifact)
	if !ok {
		return "", fmt.Errorf("bstack: unregistered artifact type %T (must implement SignedCBORArtifact)", artifact)
	}
	canon, err := a.EncodeCanonicalCBOR()
	if err != nil {
		return "", err
	}
	return SignArtifactRaw(priv, a.DomainTag(), canon)
}

// VerifyArtifact verifies a domain-separated CBOR signature produced by SignArtifact against canonical
// compressed pubHex, rejecting unregistered types, uncompressed/hybrid pubkeys, non-canonical DER
// trailing bytes, malleable high-S signatures, and cross-type artifact replays.
func VerifyArtifact(pubHex, sigHex string, artifact any) error {
	a, ok := artifact.(SignedCBORArtifact)
	if !ok {
		return fmt.Errorf("bstack: unregistered artifact type %T (must implement SignedCBORArtifact)", artifact)
	}
	canon, err := a.EncodeCanonicalCBOR()
	if err != nil {
		return err
	}
	return VerifyArtifactRaw(pubHex, sigHex, a.DomainTag(), canon)
}
