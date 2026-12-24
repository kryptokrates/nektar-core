package protocol

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

// Anchor transition reasons recorded inside signed BatchAnchorMeta when a shard
// legitimately transitions across a non-spendable boundary onto a fresh v4 NektarAnchor UTXO.
const (
	ReanchorSponsoredUpgrade    = "sponsored_upgrade"
	ReanchorLegacyScriptUpgrade = "legacy_script_upgrade"
	ReanchorCustodyHandoff      = "custody_handoff"
	ReanchorEvidenceRenewal     = "evidence_renewal"
)

// BatchAnchorMeta records the exact preimage components hashed into ComputeBatchMetaHashWithState / V4
// so verifiers can recompute NektarAnchor.StateHash and confirm policyHash, headStepStateQ,
// transitionMerkleRoot, adjudicationPostStateRoot, and revocationSmtRoot are consensus-committed on BSV L1.
type BatchAnchorMeta struct {
	Version                   int             `json:"v"` // 1..4 legacy/v4, 5 = v5 (+ blinded fragment invalidation SupersededSMTRoot)
	TreeHash                  string          `json:"treeHash,omitempty"`
	PolicyHash                string          `json:"policyHash,omitempty"`
	OntologyHash              string          `json:"ontologyHash,omitempty"`
	HeadStepStateQ            string          `json:"headStepStateQ,omitempty"`
	RevocationSMTRoot         string          `json:"revocationSmtRoot,omitempty"`
	TransitionMerkleRoot      string          `json:"transitionMerkleRoot,omitempty"`
	AdjudicationPostStateRoot string          `json:"adjudicationPostStateRoot,omitempty"`
	SupersededSMTRoot         string          `json:"supersededSmtRoot,omitempty"`
	IdentityRootHex           string          `json:"identityRootHex,omitempty"`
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
	trRootB, ok6 := decodeMetaHex32(m.TransitionMerkleRoot)
	adjRootB, ok7 := decodeMetaHex32(m.AdjudicationPostStateRoot)
	supSMTB, ok8 := decodeMetaHex32(m.SupersededSMTRoot)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 {
		return nil, false
	}
	if m.Version == 1 && len(stepQB) == 0 && len(smtB) == 0 {
		return core.ComputeBatchMetaHash(treeB, polB, ontB), true
	}
	if m.Version == 2 && len(smtB) == 0 {
		return recomputeLegacyMainnetV2BatchMetaHash(rawJSON, treeB, polB, ontB, stepQB)
	}
	if m.Version >= 5 || len(supSMTB) > 0 {
		return core.ComputeBatchMetaHashV5(core.BatchMetaV5Input{
			TreeHash: treeB, PolicyHash: polB, OntologyHash: ontB,
			HeadStepStateQ: stepQB, RevocationSMTRoot: smtB,
			TransitionMerkleRoot: trRootB, AdjudicationPostStateRoot: adjRootB,
			SupersededSMTRoot: supSMTB,
		}), true
	}
	if m.Version >= 4 || len(trRootB) > 0 || len(adjRootB) > 0 {
		return core.ComputeBatchMetaHashV4(core.BatchMetaV4Input{
			TreeHash: treeB, PolicyHash: polB, OntologyHash: ontB,
			HeadStepStateQ: stepQB, RevocationSMTRoot: smtB,
			TransitionMerkleRoot: trRootB, AdjudicationPostStateRoot: adjRootB,
		}), true
	}
	return core.ComputeBatchMetaHashWithState(treeB, polB, ontB, stepQB, smtB), true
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

// IsV4BatchMetaJSON reports whether rawJSON encodes a v4+ BatchAnchorMeta.
func IsV4BatchMetaJSON(rawJSON []byte) bool {
	if len(rawJSON) == 0 {
		return false
	}
	var m BatchAnchorMeta
	return json.Unmarshal(rawJSON, &m) == nil && m.Version >= 4
}

// VerifyV4BatchMetaTransitionRoot verifies a v4+ anchor meta's TransitionMerkleRoot against the
// prefix of records ending at HeadStepStateQ. Returns nil for legacy (<v4) or empty roots.
func VerifyV4BatchMetaTransitionRoot(rawJSON []byte, records []core.TransitionRecord) error {
	if len(rawJSON) == 0 {
		return nil
	}
	var m BatchAnchorMeta
	if err := json.Unmarshal(rawJSON, &m); err != nil || m.Version < 4 || m.TransitionMerkleRoot == "" {
		return nil //nolint:nilerr // malformed or legacy (<v4) metadata is validated by RecomputeBatchMetaHash
	}
	if err := merkle.VerifyTransitionPrefixMerkleRoot(records, m.HeadStepStateQ, m.TransitionMerkleRoot); err != nil {
		return fmt.Errorf("transitionMerkleRoot: %w", err)
	}
	return nil
}
