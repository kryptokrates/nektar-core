package bstack

import (
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

// DomainFeedUpdate is the canonical signature domain tag for Grade S encrypted multicast
// feed broadcast frames (`KindFeedUpdate`, RFC 6709 non-critical odd kind 9, DEV-08).
const DomainFeedUpdate = "nektar feed_update v1"

// KindNumFeedUpdate is the registered RFC 6709 non-critical odd kind number for KindFeedUpdate.
const KindNumFeedUpdate uint64 = 9

var feedUpdateDomainTag = []byte(DomainFeedUpdate)

// SignedFeedUpdate carries a seller-signed, epoch-key-encrypted Grade S shard update broadcast
// ONCE onto `tm_nektar_<net>_feed_<alpha16>` (1BSV Paper 006 §6, DEV-08).
type SignedFeedUpdate struct {
	Feed    FeedUpdateAd `json:"feed"`
	Sig     string       `json:"sig"`
	RawCBOR []byte       `json:"-"`
	Extra   []cbor.Pair  `json:"-"`
}

// FeedUpdateAd is the canonical CBOR payload of an encrypted Grade S feed broadcast frame.
// Ciphertext is AES-256-GCM encrypted under the shard's current epoch key (derived out-of-band
// via BRC-369 / subscription grant), keeping seller egress O(1) for arbitrary subscriber counts.
type FeedUpdateAd struct {
	Pub        string      `json:"pub"`
	Net        string      `json:"net"`
	Shard      string      `json:"shard"`
	Epoch      uint64      `json:"epoch"`
	Seq        int64       `json:"seq"`
	Event      string      `json:"event"` // fragment_distilled | fragment_superseded
	Ciphertext []byte      `json:"ciphertext"`
	Exp        int64       `json:"exp"` // unix ms
	Extra      []cbor.Pair `json:"-"`
}

var feedUpdateKnownKeys = core.KnownKeyRange(1, 8)

func (f FeedUpdateAd) DomainTag() []byte { return feedUpdateDomainTag }

func (f FeedUpdateAd) EncodeCanonicalCBOR() ([]byte, error) {
	m := cbor.Map{
		{Key: uint64(1), Val: f.Pub},
		{Key: uint64(2), Val: f.Net},
		{Key: uint64(3), Val: f.Shard},
		{Key: uint64(4), Val: f.Epoch},
		{Key: uint64(5), Val: f.Seq},
		{Key: uint64(6), Val: f.Event},
		{Key: uint64(7), Val: f.Ciphertext},
		{Key: uint64(8), Val: f.Exp},
	}
	var err error
	m, err = core.AppendExtraPairs(m, feedUpdateKnownKeys, f.Extra)
	if err != nil {
		return nil, err
	}
	m = core.MaybeAppendGrease(m, core.WireGreaseEnabled())
	return core.EncodeCBOR(m)
}

func decodeFeedUpdateCBOR(raw []byte) (FeedUpdateAd, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return FeedUpdateAd{}, fmt.Errorf("bstack: decode feed_update cbor: %w", err)
	}
	m, extra, err := core.SplitCBORMap(v, feedUpdateKnownKeys)
	if err != nil {
		return FeedUpdateAd{}, fmt.Errorf("bstack: feed_update map: %w", err)
	}
	var f FeedUpdateAd
	f.Extra = extra
	if f.Pub, err = core.CBORText(m, 1); err != nil {
		return FeedUpdateAd{}, err
	}
	if f.Net, err = core.CBORText(m, 2); err != nil {
		return FeedUpdateAd{}, err
	}
	if f.Shard, err = core.CBORText(m, 3); err != nil {
		return FeedUpdateAd{}, err
	}
	if f.Epoch, err = core.CBORUint(m, 4); err != nil {
		return FeedUpdateAd{}, err
	}
	if f.Seq, err = core.CBORInt(m, 5); err != nil {
		return FeedUpdateAd{}, err
	}
	if f.Event, err = core.CBORText(m, 6); err != nil {
		return FeedUpdateAd{}, err
	}
	if f.Ciphertext, err = core.CBORBytes(m, 7); err != nil {
		return FeedUpdateAd{}, err
	}
	if f.Exp, err = core.CBORInt(m, 8); err != nil {
		return FeedUpdateAd{}, err
	}
	return f, nil
}

// NewFeedUpdatePayload encodes a SignedFeedUpdate into a pure RFC 8949 CDE CBOR MarketPayload.
func NewFeedUpdatePayload(sf SignedFeedUpdate) (MarketPayload, error) {
	raw := sf.RawCBOR
	if len(raw) == 0 {
		var err error
		raw, err = sf.Feed.EncodeCanonicalCBOR()
		if err != nil {
			return MarketPayload{}, err
		}
	}
	body, err := encodeSignedEnvelope(raw, sf.Sig, sf.Extra)
	if err != nil {
		return MarketPayload{}, err
	}
	return MarketPayload{Kind: KindFeedUpdate, KindNum: KindNumFeedUpdate, Body: body}, nil
}

// DecodeFeedUpdatePayload decodes a pure CBOR SignedFeedUpdate body.
func DecodeFeedUpdatePayload(body []byte) (SignedFeedUpdate, error) {
	rawAd, sigHex, envExtra, err := decodeSignedEnvelope(body)
	if err != nil {
		return SignedFeedUpdate{}, err
	}
	f, err := decodeFeedUpdateCBOR(rawAd)
	if err != nil {
		return SignedFeedUpdate{}, err
	}
	return SignedFeedUpdate{Feed: f, Sig: sigHex, RawCBOR: rawAd, Extra: envExtra}, nil
}

func validateFeedUpdatePayload(body []byte, expectedNet, expectedTopic string, nowMs, maxExp int64) error {
	sf, err := DecodeFeedUpdatePayload(body)
	if err != nil {
		return fmt.Errorf("invalid feed_update CBOR: %w", err)
	}
	f := sf.Feed
	if strings.TrimSpace(f.Pub) == "" || strings.TrimSpace(f.Shard) == "" {
		return errors.New("feed_update missing pub or shard")
	}
	if len(f.Shard) > 128 {
		return errors.New("feed_update shard exceeds 128 bytes")
	}
	if !netsCompatible(expectedNet, f.Net) {
		return fmt.Errorf("feed_update net %q != %q", f.Net, expectedNet)
	}
	if f.Seq <= 0 {
		return errors.New("feed_update seq must be positive")
	}
	if f.Event != "fragment_distilled" && f.Event != "fragment_superseded" {
		return fmt.Errorf("feed_update invalid event %q", f.Event)
	}
	if len(f.Ciphertext) == 0 || len(f.Ciphertext) > MaxPayload-512 {
		return errors.New("feed_update ciphertext empty or exceeds payload cap")
	}
	if f.Exp <= 0 || f.Exp < nowMs || f.Exp > maxExp {
		return errors.New("feed_update missing exp, expired, or lifetime too long")
	}
	if err := VerifyArtifactRaw(f.Pub, sf.Sig, f.DomainTag(), sf.RawCBOR); err != nil {
		return err
	}
	if expectedTopic != "" && !isCustomHallTopic(expectedTopic) {
		wantTopic := FeedTopic(expectedNet, f.Pub, f.Shard)
		if wantTopic == "" || wantTopic != expectedTopic {
			return fmt.Errorf("feed_update topic %q does not match expected %q", expectedTopic, wantTopic)
		}
	}
	return nil
}
