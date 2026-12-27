package bstack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	bboxboxrec "github.com/lightwebinc/bbox/boxrec"
	bboxreader "github.com/lightwebinc/bbox/reader"
	"github.com/lightwebinc/bcommon/boxrec"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	blookup "github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bcommon/payee"
	"github.com/lightwebinc/bcommon/race"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// MarketProductMemoryPacket identifies a one-time addressed MemoryPacket bundle of exact space#seq fragments.
	MarketProductMemoryPacket = "memory_packet"
	// MarketProductKeyRingPass identifies an epoch-bounded [MinEpoch..MaxEpoch] KeyRing license wrapped via krtransport.
	MarketProductKeyRingPass = "keyring_pass"
)

// ErrVaultFragmentForbidden fails closed if any Vault-level ([!LOCK] / bsecret:// / level >= 80) content
// or marker is passed into a public market listing metadata card.
var ErrVaultFragmentForbidden = errors.New("bstack market: Vault fragments ([!LOCK] / bsecret://) can never be listed or previewed")

// ListedFragmentRef describes one exact hash-addressed Memory Fragment (`space#seq`) included in a Market listing.
type ListedFragmentRef struct {
	Ref          string `json:"ref"`                    // e.g. "nektar#42"
	Space        string `json:"space,omitempty"`        // e.g. "nektar"
	Seq          uint64 `json:"seq"`                    // 1-based sequence number
	Title        string `json:"title"`                  // plain-English fragment title
	Kind         string `json:"kind,omitempty"`         // fix | decision | ruled_out | note
	HDP          string `json:"hdp,omitempty"`          // 64-hex immutable fragment HDP commitment
	ProofBadge   string `json:"proofBadge,omitempty"`   // verify_pass | ruled_out | anchored
	RefinesCount int    `json:"refinesCount,omitempty"` // upstream Refines DAG edges included
	Preview      string `json:"preview,omitempty"`      // public-safe teaser line (zero Vault content)
	AccessLevel  int    `json:"accessLevel,omitempty"`  // must be < 80 (0=Public, 25=Context)
}

// FragmentListingMeta is stored canonically in `OfferAd.SaleOffer` (CBOR key 28) so every Hub replica
// and buyer sees exact `space#seq` fragments, Shared-vs-Private counts, and KeyRing epoch bounds.
type FragmentListingMeta struct {
	Schema           string              `json:"schema"` // "nektar-fragment-listing/v1"
	ProductKind      string              `json:"productKind"`
	AccessTier       string              `json:"accessTier,omitempty"` // public | context_e2e | vault_e2e
	Title            string              `json:"title"`
	SellerHandle     string              `json:"sellerHandle,omitempty"`
	Space            string              `json:"space"`
	Fragments        []ListedFragmentRef `json:"fragments,omitempty"`
	SharedCount      int                 `json:"sharedCount"`
	KeptPrivateCount int                 `json:"keptPrivateCount"`
	MinEpoch         uint64              `json:"minEpoch,omitempty"`
	MaxEpoch         uint64              `json:"maxEpoch,omitempty"`
	BboxOffice       string              `json:"bboxOffice,omitempty"`
	SellerEndpoint   string              `json:"sellerEndpoint,omitempty"` // BRC-104/105 fulfillment base URL
}

// EncodeFragmentListingMeta validates zero-Vault safety and marshals canonical JSON for `OfferAd.SaleOffer`.
func EncodeFragmentListingMeta(meta FragmentListingMeta) (json.RawMessage, error) {
	meta.Schema = "nektar-fragment-listing/v1"
	if meta.ProductKind == "" {
		meta.ProductKind = MarketProductMemoryPacket
	}
	if meta.ProductKind != MarketProductMemoryPacket && meta.ProductKind != MarketProductKeyRingPass {
		return nil, fmt.Errorf("bstack market: unknown productKind %q", meta.ProductKind)
	}
	if containsVaultMarker(meta.Title) || containsVaultMarker(meta.SellerEndpoint) {
		return nil, ErrVaultFragmentForbidden
	}
	for i := range meta.Fragments {
		f := &meta.Fragments[i]
		if containsVaultMarker(f.Title) || containsVaultMarker(f.Preview) {
			return nil, ErrVaultFragmentForbidden
		}
		if f.AccessLevel >= 80 && (meta.AccessTier != "vault_e2e" || strings.TrimSpace(f.Preview) != "") {
			return nil, ErrVaultFragmentForbidden
		}
		if f.Space == "" {
			f.Space = meta.Space
		}
		if f.Ref == "" && f.Space != "" && f.Seq > 0 {
			f.Ref = fmt.Sprintf("%s#%d", f.Space, f.Seq)
		}
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// VerifySignedOffer cryptographically verifies a SignedOffer's canonical CBOR signature against Offer.Pub.
func VerifySignedOffer(so SignedOffer) error {
	if strings.TrimSpace(so.Offer.OfferID) == "" {
		return errors.New("bstack market: offer missing offerId")
	}
	if strings.TrimSpace(so.Offer.Pub) == "" {
		return errors.New("bstack market: offer missing seller pubkey")
	}
	if strings.TrimSpace(so.Sig) == "" {
		return errors.New("bstack market: offer missing signature")
	}
	return VerifyArtifact(so.Offer.Pub, so.Sig, so.Offer)
}

// DeriveListingLeafHex returns a canonical 64-hex 32-byte commitment for `OfferAd.Leaf` (required by Hub
// `validateOfferFields`), preferring a single fragment's 64-hex HDP and otherwise hashing canonical SaleOffer JSON.
func DeriveListingLeafHex(meta FragmentListingMeta, encoded json.RawMessage) string {
	if len(meta.Fragments) == 1 {
		h := strings.ToLower(strings.TrimSpace(meta.Fragments[0].HDP))
		if raw, err := hex.DecodeString(h); err == nil && len(raw) == 32 {
			return h
		}
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// DecodeFragmentListingMeta extracts `FragmentListingMeta` from `OfferAd.SaleOffer`, synthesizing a clean
// fallback summary when reading legacy OfferAds that only populated `Shard`, `Leaf`, and `Description`.
func DecodeFragmentListingMeta(o OfferAd) FragmentListingMeta {
	var meta FragmentListingMeta
	if len(o.SaleOffer) > 0 && json.Unmarshal(o.SaleOffer, &meta) == nil && meta.Schema != "" {
		if meta.Space == "" {
			meta.Space = o.Shard
		}
		if meta.BboxOffice == "" {
			meta.BboxOffice = o.BboxOffice
		}
		return meta
	}
	kind := MarketProductMemoryPacket
	if strings.EqualFold(o.PricingMode, "subscription") || strings.EqualFold(o.PayloadFormat, "nektar-keyring") {
		kind = MarketProductKeyRingPass
	}
	meta = FragmentListingMeta{
		Schema:      "nektar-fragment-listing/v1",
		ProductKind: kind,
		Title:       strings.TrimSpace(o.Description),
		Space:       strings.TrimSpace(o.Shard),
		SharedCount: max(1, int(o.UnitCount)),
		BboxOffice:  strings.TrimSpace(o.BboxOffice),
	}
	if o.Shard != "" && o.Leaf != "" {
		ref := o.Shard + "#" + truncateHexLabel(o.Leaf, 8)
		meta.Fragments = []ListedFragmentRef{{
			Ref:   ref,
			Space: o.Shard,
			Title: firstNonEmptyStr(o.Description, ref),
			HDP:   o.Leaf,
		}}
	}
	return meta
}

func containsVaultMarker(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "[!lock]") || strings.Contains(low, "bsecret://")
}

func truncateHexLabel(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

// BboxPaymentSpec describes an unbroadcast BRC-29 payment embedded inside a `boxrec.Envelope` (`bbox` spec §10).
type BboxPaymentSpec struct {
	AtomicBEEF       []byte
	DerivationPrefix string
	Outputs          []boxrec.PaymentOutput
}

// SealBboxPaidEnvelopeInput parameterizes `SealNativeBboxPaidEnvelope`.
type SealBboxPaidEnvelopeInput struct {
	Office    string
	Box       string
	FromPub   string
	ToPub     string
	AAD       []byte
	Plaintext []byte
	Pay       *BboxPaymentSpec
	Created   uint64
	Expires   uint64
}

// OpenBboxPaidCarrierInput parameterizes `OpenNativeBboxPaidCarrier`.
type OpenBboxPaidCarrierInput struct {
	CarrierBEEF    []byte
	Office         string
	ToPub          string
	ExpectedDealID string
	ExpectedKind   string
	Headers        chaintracker.ChainTracker
	Now            time.Time
}

// OpenedBboxPaidCarrier holds the verified result of opening an incoming `tm_bbox_*` carrier via `lightwebinc/bbox/reader`.
type OpenedBboxPaidCarrier struct {
	CarrierTxID     string
	FromPubHex      string
	ToPubHex        string
	Office          string
	Box             string
	Created         uint64
	Expires         uint64
	Body            []byte
	PaidSats        uint64
	PaymentTxID     string
	PaymentInputs   []string
	InternalizeArgs *sdkwallet.InternalizeActionArgs
}

// SealNativeBboxPaidEnvelope seals an AAD-bound message AND an unbroadcast BRC-29 payment into a canonical
// `lightwebinc/bbox/boxrec.Envelope`, enforcing `expires - created >= boxrec.PaymentMinLife` (7200s) so
// `bbox/reader.Open` and `boxrec.CheckPayment` pass every spec §10 rule.
func SealNativeBboxPaidEnvelope(
	ctx context.Context,
	w boxrec.Sealer,
	in SealBboxPaidEnvelopeInput,
) (*boxrec.Envelope, []byte, error) {
	if w == nil {
		return nil, nil, errors.New("bbox market: sealer wallet required")
	}
	_, fromBytes, err := core.ParseStrictCompressedPubKey(in.FromPub)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox market: invalid sender pubkey: %w", err)
	}
	_, toBytes, err := core.ParseStrictCompressedPubKey(in.ToPub)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox market: invalid recipient pubkey: %w", err)
	}
	created := in.Created
	if created == 0 {
		created = uint64(max(time.Now().Unix(), 1)) // #nosec G115 -- unix seconds > 0
	}
	expires := max(in.Expires, created+boxrec.PaymentMinLife+600)
	wrapped, err := json.Marshal(nativeBboxPlainPayload{
		AADHex:     hex.EncodeToString(in.AAD),
		PayloadB64: base64.StdEncoding.EncodeToString(in.Plaintext),
	})
	if err != nil {
		return nil, nil, err
	}
	doc := &boxrec.Object{}
	doc.Set(boxrec.PlainBody, string(wrapped))
	if in.Pay != nil && len(in.Pay.AtomicBEEF) > 0 && len(in.Pay.Outputs) > 0 {
		doc.Set(boxrec.PlainPayment, buildBoxrecPaymentObject(in.Pay))
	}
	canonPlain, err := boxrec.EncodePlaintext(doc)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox market: encode plaintext: %w", err)
	}
	normOffice := NormalizeBboxOffice(in.Office)
	normBox := NormalizeBboxBox(in.Box)
	contentJSON, err := boxrec.SealEnvelope(ctx, w, Originator, fromBytes, toBytes, canonPlain, created)
	if err != nil {
		return nil, nil, fmt.Errorf("bbox market: seal envelope: %w", err)
	}
	env := &boxrec.Envelope{
		Office:  normOffice,
		To:      toBytes,
		Box:     normBox,
		From:    fromBytes,
		Created: created,
		Expires: expires,
		Content: contentJSON,
	}
	if _, err := boxrec.CheckContent(env); err != nil {
		return nil, nil, err
	}
	rawCBOR, err := env.Encode()
	if err != nil {
		return nil, nil, err
	}
	return env, rawCBOR, nil
}

func buildBoxrecPaymentObject(pay *BboxPaymentSpec) *boxrec.Object {
	outs := make([]any, 0, len(pay.Outputs))
	for _, o := range pay.Outputs {
		eo := &boxrec.Object{}
		eo.Set("outputIndex", boxrec.Int(o.OutputIndex))
		eo.Set("derivationSuffix", o.DerivationSuffix)
		eo.Set("satoshis", boxrec.Int(o.Satoshis)) // #nosec G115 -- bounded <= 2.1e15 max safe satoshis
		outs = append(outs, eo)
	}
	po := &boxrec.Object{}
	po.Set("beef", base64.StdEncoding.EncodeToString(pay.AtomicBEEF))
	po.Set("derivationPrefix", pay.DerivationPrefix)
	po.Set("outputs", outs)
	return po
}

// MintNativeBboxCarrier mints an unmineable `bbox` carrier transaction spending `(fundTx, vout)` via `bcommon/carrier.Mint`.
func MintNativeBboxCarrier(
	ctx context.Context,
	w sdkwallet.Interface,
	recordCBOR []byte,
	fundTx *transaction.Transaction,
	vout uint32,
) ([]byte, string, error) {
	carrierTx, err := carrier.Mint(ctx, w, Originator, boxrec.Params(), recordCBOR, fundTx, vout)
	if err != nil {
		return nil, "", fmt.Errorf("bbox market: carrier.Mint: %w", err)
	}
	if len(carrierTx.Inputs) > 0 && carrierTx.Inputs[0].SourceTransaction == nil {
		carrierTx.Inputs[0].SourceTransaction = fundTx
	}
	beef, err := carrierTx.AtomicBEEF(false)
	if err != nil {
		return nil, "", err
	}
	return beef, carrierTx.TxID().String(), nil
}

// OpenNativeBboxPaidCarrier runs upstream `lightwebinc/bbox/reader.Verify` + `reader.Open` + `Message.Internalize`
// (all 9 `bbox` §4.7 checks: carrier shape, funding SPV, BRC-169 signature, BRC-78 decrypt, payment window,
// BRC-29 output derivation, and payment SPV) plus Nektar's length-framed AAD check.
func OpenNativeBboxPaidCarrier(
	ctx context.Context,
	w bboxreader.Recipient,
	in OpenBboxPaidCarrierInput,
) (*OpenedBboxPaidCarrier, error) {
	_, toBytes, err := core.ParseStrictCompressedPubKey(in.ToPub)
	if err != nil {
		return nil, fmt.Errorf("bbox market: invalid recipient pubkey: %w", err)
	}
	normOffice := NormalizeBboxOffice(in.Office)
	item, err := bboxreader.Verify(ctx, in.CarrierBEEF, normOffice, bboxboxrec.TxEnvelope, toBytes, in.Headers)
	if err != nil {
		return nil, fmt.Errorf("bbox market: verify carrier: %w", err)
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	msg := bboxreader.Open(ctx, w, Originator, item, in.Headers, now)
	if msg.Err != nil {
		return nil, fmt.Errorf("bbox market: open envelope: %w", msg.Err)
	}
	if msg.PayErr != nil {
		return nil, fmt.Errorf("bbox market: verify payment: %w", msg.PayErr)
	}
	return buildOpenedBboxPaidCarrier(item, msg, normOffice, in.ExpectedDealID, in.ExpectedKind)
}

func buildOpenedBboxPaidCarrier(
	item *bboxreader.Item,
	msg *bboxreader.Message,
	normOffice, expectedDealID, expectedKind string,
) (*OpenedBboxPaidCarrier, error) {
	env := item.Envelope()
	if env == nil || msg.Plain == nil || msg.Plain.Body == nil {
		return nil, errors.New("bbox market: missing envelope body")
	}
	fromHex := hex.EncodeToString(env.From)
	toHex := hex.EncodeToString(env.To)
	var wrapped nativeBboxPlainPayload
	if err := json.Unmarshal([]byte(*msg.Plain.Body), &wrapped); err != nil {
		return nil, fmt.Errorf("bbox market: decode body: %w", err)
	}
	wantAAD := BboxAAD(normOffice, fromHex, toHex, expectedDealID, expectedKind)
	gotAAD, err := hex.DecodeString(wrapped.AADHex)
	if err != nil || !bytes.Equal(gotAAD, wantAAD) {
		return nil, errors.New("bbox market: AAD binding mismatch")
	}
	bodyBytes, err := base64.StdEncoding.DecodeString(wrapped.PayloadB64)
	if err != nil {
		return nil, err
	}
	out := &OpenedBboxPaidCarrier{
		CarrierTxID: item.Txid,
		FromPubHex:  fromHex,
		ToPubHex:    toHex,
		Office:      env.Office,
		Box:         env.Box,
		Created:     env.Created,
		Expires:     env.Expires,
		Body:        bodyBytes,
		PaidSats:    msg.Paid(),
	}
	if msg.Payment != nil {
		out.PaymentTxID = msg.Payment.TxID().String()
		for _, inp := range msg.Payment.Inputs {
			if inp != nil && inp.SourceTXID != nil {
				out.PaymentInputs = append(out.PaymentInputs, fmt.Sprintf("%s.%d", inp.SourceTXID.String(), inp.SourceTxOutIndex))
			}
		}
		iArgs, iErr := msg.Internalize("nektar market fragment order "+expectedDealID, []string{"nektar", "market"})
		if iErr != nil {
			return nil, iErr
		}
		out.InternalizeArgs = &iArgs
	}
	return out, nil
}

// BboxReplicaQuery parameterizes `QueryBboxHubReplicas`.
type BboxReplicaQuery struct {
	Hosts   []string
	Office  string
	ToPub   string
	Box     string
	Headers chaintracker.ChainTracker
	HTTP    *http.Client
}

// QueryBboxHubReplicas asks every connected Hub for `ls_bbox` open envelopes via upstream `bbox/reader.Client.List`,
// returning per-envelope Hub presence (`By`), replica agreement (`Agree()`), and missing/refused hosts.
func QueryBboxHubReplicas(ctx context.Context, q BboxReplicaQuery) (*bboxreader.Listing, error) {
	_, toBytes, err := core.ParseStrictCompressedPubKey(q.ToPub)
	if err != nil {
		return nil, err
	}
	rc := &bboxreader.Client{
		Hosts:   q.Hosts,
		Headers: q.Headers,
		Timeout: 6 * time.Second,
		HTTP:    q.HTTP,
	}
	boxQ := bboxreader.BoxQuery(NormalizeBboxOffice(q.Office), toBytes, NormalizeBboxBox(q.Box))
	return rc.List(ctx, boxQ, toBytes)
}

// HubReplicaHealth reports one Overlay Hub's live lookup health and latency during multi-Hub market discovery.
type HubReplicaHealth struct {
	HubURL    string `json:"hubUrl"`
	Reachable bool   `json:"reachable"`
	LatencyMs int64  `json:"latencyMs"`
	Offers    int    `json:"offers"`
	Wants     int    `json:"wants"`
	Error     string `json:"error,omitempty"`
}

// MarketReplicaReport aggregates verified `ls_nektar` OfferAds and WantAds across multiple Overlay Hubs,
// tracking exactly which Hubs carry each OfferID / WantID and whether all reachable Hubs agree.
type MarketReplicaReport struct {
	Offers       []SignedOffer       `json:"offers"`
	Wants        []SignedWant        `json:"wants"`
	OfferHubs    map[string][]string `json:"offerHubs"`
	OfferMissing map[string][]string `json:"offerMissing"`
	WantHubs     map[string][]string `json:"wantHubs"`
	HubHealth    []HubReplicaHealth  `json:"hubHealth"`
	AllAgree     bool                `json:"allAgree"`
}

type marketHostResult struct {
	health HubReplicaHealth
	offers map[string]SignedOffer
	wants  map[string]SignedWant
}

// QueryMarketListingReplicas queries `ls_nektar` across all `hosts` in parallel, verifies every returned
// carrier payload & signature via `DecodePayload` + `ValidateMarketPayload`, and computes exact per-item Hub replica presence.
func QueryMarketListingReplicas(
	ctx context.Context,
	hosts []string,
	netName string,
	q MarketQuery,
	hc *http.Client,
) (*MarketReplicaReport, error) {
	cleanHosts := dedupeCleanHosts(hosts)
	if len(cleanHosts) == 0 {
		return emptyMarketReplicaReport(0), nil
	}
	if hc == nil {
		hc = &http.Client{Timeout: 6 * time.Second}
	}
	now := time.Now()
	results := make([]marketHostResult, len(cleanHosts))
	var wg sync.WaitGroup
	for i, hURL := range cleanHosts {
		wg.Add(1)
		go func(idx int, host string) {
			defer wg.Done()
			results[idx] = querySingleMarketHost(ctx, hc, host, netName, q, now)
		}(i, hURL)
	}
	wg.Wait()
	return mergeMarketHostResults(results), nil
}

func emptyMarketReplicaReport(hostCount int) *MarketReplicaReport {
	return &MarketReplicaReport{
		OfferHubs:    make(map[string][]string),
		OfferMissing: make(map[string][]string),
		WantHubs:     make(map[string][]string),
		HubHealth:    make([]HubReplicaHealth, hostCount),
		AllAgree:     true,
	}
}

func querySingleMarketHost(
	ctx context.Context,
	hc *http.Client,
	host, netName string,
	q MarketQuery,
	now time.Time,
) marketHostResult {
	start := time.Now()
	hr := marketHostResult{
		health: HubReplicaHealth{HubURL: host},
		offers: make(map[string]SignedOffer),
		wants:  make(map[string]SignedWant),
	}
	outs, err := postMarketLookup(ctx, hc, host, q)
	hr.health.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		hr.health.Error = err.Error()
		return hr
	}
	hr.health.Reachable = true
	for _, o := range outs {
		recordVerifiedLookupOutput(&hr, o.Beef, netName, now)
	}
	hr.health.Offers = len(hr.offers)
	hr.health.Wants = len(hr.wants)
	return hr
}

func recordVerifiedLookupOutput(hr *marketHostResult, beef []byte, netName string, now time.Time) {
	_, tx, _, err := guard.ParseBEEF(beef, guard.DefaultBound)
	if err != nil || tx == nil {
		return
	}
	dec, err := carrier.Decode(tx, func(b []byte) (bool, error) {
		_, ok := ClaimsMarketMagic(b)
		return ok, nil
	})
	if err != nil || dec == nil {
		return
	}
	mp, err := DecodePayload(dec.Payload)
	if err != nil || ValidateMarketPayload(mp, netName, "", now) != nil {
		return
	}
	switch mp.Kind {
	case KindOffer:
		if so, sErr := DecodeOfferPayload(mp.Body); sErr == nil && so.Offer.OfferID != "" {
			hr.offers[so.Offer.OfferID] = so
		}
	case KindWant:
		if sw, wErr := DecodeWantPayload(mp.Body); wErr == nil && sw.Want.WantID != "" {
			hr.wants[sw.Want.WantID] = sw
		}
	}
}

func mergeMarketHostResults(results []marketHostResult) *MarketReplicaReport {
	rep := emptyMarketReplicaReport(len(results))
	offerByID := make(map[string]SignedOffer)
	wantByID := make(map[string]SignedWant)
	var reachable []string
	for i, r := range results {
		rep.HubHealth[i] = r.health
		if !r.health.Reachable {
			continue
		}
		reachable = append(reachable, r.health.HubURL)
		for id, so := range r.offers {
			offerByID[id] = so
			rep.OfferHubs[id] = append(rep.OfferHubs[id], r.health.HubURL)
		}
		for id, sw := range r.wants {
			wantByID[id] = sw
			rep.WantHubs[id] = append(rep.WantHubs[id], r.health.HubURL)
		}
	}
	for id, so := range offerByID {
		rep.Offers = append(rep.Offers, so)
		if missing := computeMissingHosts(reachable, rep.OfferHubs[id]); len(missing) > 0 {
			rep.OfferMissing[id] = missing
			rep.AllAgree = false
		}
	}
	for id, sw := range wantByID {
		rep.Wants = append(rep.Wants, sw)
		if len(rep.WantHubs[id]) < len(reachable) {
			rep.AllAgree = false
		}
	}
	return rep
}

func computeMissingHosts(reachable, present []string) []string {
	have := make(map[string]bool, len(present))
	for _, h := range present {
		have[h] = true
	}
	var missing []string
	for _, rh := range reachable {
		if !have[rh] {
			missing = append(missing, rh)
		}
	}
	return missing
}

func postMarketLookup(ctx context.Context, hc *http.Client, host string, q MarketQuery) ([]blookup.Output, error) {
	body, err := json.Marshal(blookup.Question{Service: LookupService, Query: q})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(host, "/")+"/lookup", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req) //nolint:gosec // G704: user-configured Overlay Hub lookup URL
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxPayload*32))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("lookup HTTP %d", resp.StatusCode)
	}
	var ans blookup.Answer
	if err := json.Unmarshal(raw, &ans); err != nil {
		return nil, err
	}
	if ans.Type != "" && ans.Type != blookup.TypeOutputList {
		return nil, blookup.ErrNotOutputList
	}
	return ans.Outputs, nil
}

func dedupeCleanHosts(hosts []string) []string {
	seen := make(map[string]bool, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		u := strings.TrimRight(strings.TrimSpace(h), "/")
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// CheckPayeeClaim delegates replay and double-spend input conflict detection directly to upstream `bcommon/payee.Claims`.
func CheckPayeeClaim(claims *payee.Claims, txid string, inputOutpoints []string) payee.Claim {
	if claims == nil {
		return payee.Accepted
	}
	return claims.Claim(txid, inputOutpoints)
}

// BountyRankPayouts computes rank-weighted BRC-29 bounty payouts (`sqrt(k - i + 1)`) and derivations via upstream `bcommon/race`.
func BountyRankPayouts(commitment [32]byte, totalSats uint64, maxRanks int) (payouts []uint64, prefix string, suffixes []string) {
	if maxRanks <= 0 {
		maxRanks = 1
	}
	payouts = race.Payouts(totalSats, maxRanks)
	prefix = race.DerivationPrefix(commitment)
	suffixes = make([]string, len(payouts))
	for i := range payouts {
		suffixes[i] = race.DerivationSuffix(i + 1)
	}
	return payouts, prefix, suffixes
}
