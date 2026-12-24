package protocol

import (
	"encoding/json"

	"github.com/kryptokrates/nektar-core/core"
)

// recomputeLegacyMainnetV2BatchMetaHash provides frozen, read-only verification for pre-v0.4
// BSV Mainnet v2 anchors (e.g. block #977626, bought/mainnet-v1 anchor n=0) whose on-chain
// StateHash committed TagBatchMetaV2 over (treeHash, policyHash, ontologyHash, auxRoot, [headStepStateQ]).
// No new writers may use TagBatchMetaV2 (enforced by TestArchNoNewWritersToTagBatchMetaV2).
func recomputeLegacyMainnetV2BatchMetaHash(rawJSON, treeB, polB, ontB, stepQB []byte) ([]byte, bool) {
	var legacy struct {
		AuxRoot string `json:"zkRoot"`
	}
	if err := json.Unmarshal(rawJSON, &legacy); err != nil {
		return nil, false
	}
	auxB, okAux := decodeMetaHex32(legacy.AuxRoot)
	if !okAux {
		return nil, false
	}
	if len(stepQB) == 32 && !core.EqualBytes(stepQB, core.Zero32Bytes()) {
		return core.DSHA256(core.Concat(core.TagBatchMetaV2, core.Pad32(treeB), core.Pad32(polB), core.Pad32(ontB), core.Pad32(auxB), stepQB)), true
	}
	return core.DSHA256(core.Concat(core.TagBatchMetaV2, core.Pad32(treeB), core.Pad32(polB), core.Pad32(ontB), core.Pad32(auxB))), true
}
