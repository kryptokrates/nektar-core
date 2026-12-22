package core

import (
	"encoding/hex"
	"encoding/json"
	"strings"
)

// Anchor transition reasons recorded inside signed BatchAnchorMeta when a shard
// legitimately transitions across a non-spendable boundary onto a fresh v4 NektarAnchor UTXO.
const (
	ReanchorSponsoredUpgrade    = "sponsored_upgrade"
	ReanchorLegacyScriptUpgrade = "legacy_script_upgrade"
	ReanchorCustodyHandoff      = "custody_handoff"
	ReanchorEvidenceRenewal     = "evidence_renewal"
)

// BatchAnchorMeta records the exact preimage components hashed into ComputeBatchMetaHashWithState
// so verifiers can recompute NektarAnchor.StateHash and confirm policyHash, headStepStateQ,
// and revocationSmtRoot are consensus-committed on BSV L1.
type BatchAnchorMeta struct {
	Version           int             `json:"v"` // 1 = ComputeBatchMetaHash, 3 = ComputeBatchMetaHashWithState
	TreeHash          string          `json:"treeHash,omitempty"`
	PolicyHash        string          `json:"policyHash,omitempty"`
	OntologyHash      string          `json:"ontologyHash,omitempty"`
	HeadStepStateQ    string          `json:"headStepStateQ,omitempty"`
	RevocationSMTRoot string          `json:"revocationSmtRoot,omitempty"`
	IdentityRootHex   string          `json:"identityRootHex,omitempty"`
	PrevStateQ        string          `json:"prevStateQ,omitempty"`
	MmrRoot           string          `json:"mmrRoot,omitempty"`
	RootHex           string          `json:"rootHex,omitempty"`
	RpHex             string          `json:"rpHex,omitempty"`
	StateHash         string          `json:"stateHash,omitempty"`
	AnchorTxID        string          `json:"anchorTxid,omitempty"`
	BatchSize         int             `json:"batchSize,omitempty"`
	AuthorPubHex      string          `json:"authorPubHex,omitempty"`
	AuthorSigHex      string          `json:"authorSigHex,omitempty"`
	AuthorTimeUnix    int64           `json:"authorTimeUnix,omitempty"`
	BlockHeaderHex    string          `json:"blockHeaderHex,omitempty"`    // 80-byte (160-hex) BSV block header proving HeaderTimeUnix
	HeaderTimeUnix    int64           `json:"headerTimeUnix,omitempty"`    // real BSV block header Time (bytes [68:72] LE uint32)
	MedianTimePast    int64           `json:"medianTimePast,omitempty"`    // 11-block consensus MedianTimePast at blockHeight
	SponsoredEnvelope json.RawMessage `json:"sponsoredEnvelope,omitempty"` // optional Zero-Wallet Hub Sponsored Notarization proof envelope
	ReanchorReason    string          `json:"reanchorReason,omitempty"`    // optional boundary reason: sponsored_upgrade | legacy_script_upgrade | custody_handoff | evidence_renewal
	ReanchorFromTxID  string          `json:"reanchorFromTxid,omitempty"`  // txid of preceding batch n-1 across reanchor boundary
	RFC3161TokenB64   string          `json:"rfc3161TokenB64,omitempty"`   // reserved optional RFC 3161 TSA civil-time co-timestamp token (base64 DER)
}

func decodeMetaHex32(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, true
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	return b, true
}

// RecomputeBatchMetaHash deterministically reconstructs the 32-byte BatchMetaHash committed inside
// NektarAnchor.StateHash (Q_n) from persisted BatchAnchor.BatchMetaJSON.
func RecomputeBatchMetaHash(rawJSON []byte) ([]byte, bool) {
	if len(rawJSON) == 0 {
		return nil, false
	}
	var m BatchAnchorMeta
	if err := json.Unmarshal(rawJSON, &m); err != nil {
		return nil, false
	}
	treeB, ok1 := decodeMetaHex32(m.TreeHash)
	polB, ok2 := decodeMetaHex32(m.PolicyHash)
	ontB, ok3 := decodeMetaHex32(m.OntologyHash)
	stepQB, ok4 := decodeMetaHex32(m.HeadStepStateQ)
	smtB, ok5 := decodeMetaHex32(m.RevocationSMTRoot)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return nil, false
	}
	if m.Version == 1 && len(stepQB) == 0 && len(smtB) == 0 {
		return ComputeBatchMetaHash(treeB, polB, ontB), true
	}
	if m.Version == 2 && len(smtB) == 0 {
		// Read-only backward compatibility for pre-v0.4 BSV Mainnet v2 anchors
		// (e.g. block #977626) whose on-chain StateHash committed TagBatchMetaV2
		// over (treeHash, policyHash, ontologyHash, auxRoot, [headStepStateQ]).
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
		if len(stepQB) == 32 && !EqualBytes(stepQB, Zero32Bytes()) {
			return DSHA256(Concat(TagBatchMetaV2, pad32(treeB), pad32(polB), pad32(ontB), pad32(auxB), stepQB)), true
		}
		return DSHA256(Concat(TagBatchMetaV2, pad32(treeB), pad32(polB), pad32(ontB), pad32(auxB))), true
	}
	if m.Version == 3 {
		// Read-only backward compatibility for pre-03ecbc53 v3 anchors that included
		// a non-empty legacy auxRoot ("zkRoot") alongside headStepStateQ and revocationSmtRoot.
		var legacy struct {
			AuxRoot string `json:"zkRoot"`
		}
		if err := json.Unmarshal(rawJSON, &legacy); err == nil && strings.TrimSpace(legacy.AuxRoot) != "" {
			auxB, okAux := decodeMetaHex32(legacy.AuxRoot)
			if !okAux {
				return nil, false
			}
			if len(smtB) == 32 && !EqualBytes(smtB, Zero32Bytes()) {
				return DSHA256(Concat(TagBatchMetaV3, pad32(treeB), pad32(polB), pad32(ontB), pad32(auxB), pad32(stepQB), smtB)), true
			}
		}
	}
	return ComputeBatchMetaHashWithState(treeB, polB, ontB, stepQB, smtB), true
}

// RecomputeBatchMetaHashMust reconstructs the 32-byte BatchMetaHash from an already-decoded *BatchAnchorMeta.
func RecomputeBatchMetaHashMust(m *BatchAnchorMeta) ([]byte, bool) {
	if m == nil {
		return nil, false
	}
	raw, err := json.Marshal(*m)
	if err != nil {
		return nil, false
	}
	return RecomputeBatchMetaHash(raw)
}
