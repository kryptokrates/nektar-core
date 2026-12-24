package bstack

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// DomainAnchorHead identifies SPV-anchored shard tip announcements on ls_nektar.
	DomainAnchorHead = "nektar anchor_head v1"

	// KindNumAnchorHead is the RFC 6709 non-critical odd kind number for KindAnchorHead.
	KindNumAnchorHead uint64 = 13

	// KindAnchorHead advertises a shard's monotonic NektarAnchor tip and SupersededSMTRoot.
	// Unlike publisher-signed ads, any watchtower or peer may submit a valid SPV-verified spend.
	KindAnchorHead ArtifactKind = "anchor_head"
)

var anchorHeadKnownKeys = core.KnownKeyRange(1, 13)

// AnchorHeadAd advertises a shard's singleton NektarAnchor head across tm_nektar_* / ls_nektar
// using a pseudonymous ShardTag (no private Space name leakage on public Hubs).
type AnchorHeadAd struct {
	ShardTag          string      `json:"shardTag"`
	Net               string      `json:"net"`
	BatchN            uint64      `json:"batchN"`
	AnchorTxID        string      `json:"anchorTxid"`
	AnchorVout        uint32      `json:"anchorVout,omitempty"`
	StateHash         string      `json:"stateHash"`
	MmrRoot           string      `json:"mmrRoot"`
	SupersededSMTRoot string      `json:"supersededSmtRoot,omitempty"`
	BlockHeight       uint64      `json:"blockHeight,omitempty"`
	BatchMetaHash     string      `json:"batchMetaHash,omitempty"`
	WitnessURL        string      `json:"witnessUrl,omitempty"`
	BstoreHashHex     string      `json:"bstoreHashHex,omitempty"`
	AnchorBEEF        []byte      `json:"anchorBeef,omitempty"`
	Exp               int64       `json:"exp,omitempty"`
	Extra             []cbor.Pair `json:"-"`
}

// EncodeAnchorHeadPayload encodes an AnchorHeadAd as a canonical MarketPayload (RFC 6709 odd kind 13).
func EncodeAnchorHeadPayload(ad AnchorHeadAd) (MarketPayload, error) {
	if err := validateAnchorHeadFields(ad); err != nil {
		return MarketPayload{}, err
	}
	m := cbor.Map{
		{Key: uint64(1), Val: strings.ToLower(strings.TrimSpace(ad.ShardTag))},
		{Key: uint64(2), Val: strings.ToLower(strings.TrimSpace(ad.Net))},
		{Key: uint64(3), Val: ad.BatchN},
		{Key: uint64(4), Val: strings.ToLower(strings.TrimSpace(ad.AnchorTxID))},
		{Key: uint64(5), Val: uint64(ad.AnchorVout)},
		{Key: uint64(6), Val: strings.ToLower(strings.TrimSpace(ad.StateHash))},
		{Key: uint64(7), Val: strings.ToLower(strings.TrimSpace(ad.MmrRoot))},
	}
	if ad.SupersededSMTRoot != "" {
		m = append(m, cbor.Pair{Key: uint64(8), Val: strings.ToLower(strings.TrimSpace(ad.SupersededSMTRoot))})
	}
	if ad.BlockHeight > 0 {
		m = append(m, cbor.Pair{Key: uint64(9), Val: ad.BlockHeight})
	}
	if ad.BatchMetaHash != "" {
		m = append(m, cbor.Pair{Key: uint64(10), Val: strings.ToLower(strings.TrimSpace(ad.BatchMetaHash))})
	}
	if ad.WitnessURL != "" {
		m = append(m, cbor.Pair{Key: uint64(11), Val: strings.TrimSpace(ad.WitnessURL)})
	}
	if ad.BstoreHashHex != "" {
		m = append(m, cbor.Pair{Key: uint64(12), Val: strings.ToLower(strings.TrimSpace(ad.BstoreHashHex))})
	}
	if len(ad.AnchorBEEF) > 0 {
		m = append(m, cbor.Pair{Key: uint64(13), Val: ad.AnchorBEEF})
	}
	var err error
	m, err = core.AppendExtraPairs(m, anchorHeadKnownKeys, ad.Extra)
	if err != nil {
		return MarketPayload{}, err
	}
	body, err := core.EncodeCBOR(m)
	if err != nil {
		return MarketPayload{}, err
	}
	return MarketPayload{Kind: KindAnchorHead, KindNum: KindNumAnchorHead, Body: body}, nil
}

// DecodeAnchorHeadPayload decodes and validates canonical CBOR for KindAnchorHead.
func DecodeAnchorHeadPayload(raw []byte) (AnchorHeadAd, error) {
	v, err := core.DecodeCBOR(raw)
	if err != nil {
		return AnchorHeadAd{}, fmt.Errorf("bstack: decode anchor_head cbor: %w", err)
	}
	m, extra, err := core.SplitCBORMap(v, anchorHeadKnownKeys)
	if err != nil {
		return AnchorHeadAd{}, fmt.Errorf("bstack: anchor_head map: %w", err)
	}
	var ad AnchorHeadAd
	ad.Extra = extra
	if ad.ShardTag, err = core.CBORText(m, 1); err != nil {
		return AnchorHeadAd{}, err
	}
	if ad.Net, err = core.CBORText(m, 2); err != nil {
		return AnchorHeadAd{}, err
	}
	if ad.BatchN, err = core.CBORUint(m, 3); err != nil {
		return AnchorHeadAd{}, err
	}
	if ad.AnchorTxID, err = core.CBORText(m, 4); err != nil {
		return AnchorHeadAd{}, err
	}
	vout, vErr := core.CBORUint(m, 5)
	if vErr != nil {
		return AnchorHeadAd{}, vErr
	}
	ad.AnchorVout = uint32(min(vout, uint64(^uint32(0))))
	if ad.StateHash, err = core.CBORText(m, 6); err != nil {
		return AnchorHeadAd{}, err
	}
	if ad.MmrRoot, err = core.CBORText(m, 7); err != nil {
		return AnchorHeadAd{}, err
	}
	if ad.SupersededSMTRoot, err = core.CBORText(m, 8); err != nil {
		return AnchorHeadAd{}, err
	}
	if ad.BlockHeight, err = core.CBORUint(m, 9); err != nil {
		return AnchorHeadAd{}, err
	}
	if ad.BatchMetaHash, err = core.CBORText(m, 10); err != nil {
		return AnchorHeadAd{}, err
	}
	if ad.WitnessURL, err = core.CBORText(m, 11); err != nil {
		return AnchorHeadAd{}, err
	}
	if ad.BstoreHashHex, err = core.CBORText(m, 12); err != nil {
		return AnchorHeadAd{}, err
	}
	rawBEEF, bErr := core.CBORBytes(m, 13)
	if bErr != nil {
		return AnchorHeadAd{}, bErr
	}
	ad.AnchorBEEF = rawBEEF
	if err := validateAnchorHeadFields(ad); err != nil {
		return AnchorHeadAd{}, err
	}
	return ad, nil
}

func isValidHex32(s string) bool {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	return err == nil && len(b) == 32
}

func validateAnchorHeadFields(ad AnchorHeadAd) error {
	if !isValidHex32(ad.ShardTag) {
		return errors.New("bstack: anchor_head requires 64-hex shardTag")
	}
	if strings.TrimSpace(ad.Net) == "" {
		return errors.New("bstack: anchor_head missing net")
	}
	if !isValidHex32(ad.AnchorTxID) || !isValidHex32(ad.StateHash) || !isValidHex32(ad.MmrRoot) {
		return errors.New("bstack: anchor_head requires 64-hex anchorTxid, stateHash, and mmrRoot")
	}
	if ad.SupersededSMTRoot != "" && !isValidHex32(ad.SupersededSMTRoot) {
		return errors.New("bstack: anchor_head invalid 64-hex supersededSmtRoot")
	}
	if ad.BatchMetaHash != "" && !isValidHex32(ad.BatchMetaHash) {
		return errors.New("bstack: anchor_head invalid 64-hex batchMetaHash")
	}
	if ad.BstoreHashHex != "" && !isValidHex32(ad.BstoreHashHex) {
		return errors.New("bstack: anchor_head invalid 64-hex bstoreHashHex")
	}
	if len(ad.AnchorBEEF) > MaxMarketBEEFBytes {
		return fmt.Errorf("bstack: anchor_head anchorBeef exceeds %d bytes", MaxMarketBEEFBytes)
	}
	if len(ad.WitnessURL) > 256 {
		return errors.New("bstack: anchor_head witnessUrl exceeds 256 bytes")
	}
	return nil
}
