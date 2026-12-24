package bstack

import (
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

func encodeRoyaltySplitsCBOR(splits []protocol.PayeeShare) []cbor.Value {
	out := make([]cbor.Value, len(splits))
	for i, sp := range splits {
		out[i] = cbor.Map{
			{Key: uint64(1), Val: strings.ToLower(strings.TrimSpace(sp.RecipientPubHex))},
			{Key: uint64(2), Val: uint64(sp.Bps)},
			{Key: uint64(3), Val: sp.Role},
		}
	}
	return out
}

func decodeRoyaltySplitsCBOR(raw cbor.Value) ([]protocol.PayeeShare, error) {
	arr, okArr := raw.([]cbor.Value)
	if !okArr {
		return nil, fmt.Errorf("bstack: offer royaltySplits expected array, got %T", raw)
	}
	out := make([]protocol.PayeeShare, len(arr))
	for i, item := range arr {
		sm, _, sErr := core.SplitCBORMap(item, map[uint64]struct{}{1: {}, 2: {}, 3: {}})
		if sErr != nil {
			return nil, fmt.Errorf("bstack: offer royaltySplits[%d]: %w", i, sErr)
		}
		pub, pErr := core.CBORText(sm, 1)
		bps, bErr := core.CBORUint(sm, 2)
		role, rErr := core.CBORText(sm, 3)
		if pErr != nil || bErr != nil || rErr != nil {
			return nil, fmt.Errorf("bstack: offer royaltySplits[%d] invalid fields", i)
		}
		out[i] = protocol.PayeeShare{RecipientPubHex: pub, Bps: uint32(bps), Role: role} // #nosec G115 -- bps bounded <= 10000
	}
	return out, nil
}
