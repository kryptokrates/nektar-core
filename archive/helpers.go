package archive

import (
	"crypto/sha256"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// Reserved internal Memory-as-Law system shards anchored by NektarAnchor.
const (
	ReceiptsShard    = "__receipts__"
	DealsShard       = "__deals__"
	PoliciesShard    = "__policies__"
	OntologyShard    = "__ontology__"
	RevocationsShard = "__revocations__"
	IdentityShard    = "__identity__"
	AccessLogShard   = "__access__"
	DecisionsShard   = "__decisions__"
)

// IsSystemShard reports whether shard is a reserved internal Memory-as-Law shard anchored by NektarAnchor.
func IsSystemShard(shard string) bool {
	switch strings.TrimSpace(shard) {
	case ReceiptsShard, DealsShard, PoliciesShard, OntologyShard, RevocationsShard, IdentityShard, AccessLogShard, DecisionsShard:
		return true
	default:
		return false
	}
}

// InstanceLineageEdge describes one verified AORG refinement/premise edge in an InstanceDAGBundle (§17).
type InstanceLineageEdge struct {
	FromShard       string              `json:"fromShard"`
	FromSeq         int64               `json:"fromSeq"`
	SourceClaim     *int                `json:"sourceClaim,omitempty"`
	ToShard         string              `json:"toShard"`
	ToSeq           int64               `json:"toSeq"`
	TargetClaim     *int                `json:"targetClaim,omitempty"`
	Kind            core.RefinementKind `json:"kind"`
	Reason          string              `json:"reason,omitempty"`
	TargetHDP       string              `json:"targetHdp"`
	TargetLeaf      string              `json:"targetLeaf,omitempty"`
	TargetClaimHash string              `json:"targetClaimHash,omitempty"`
	Verified        bool                `json:"verified"`
}

// DisclosedClaimOpening reveals one atomic claim plus its blinding token for MPE selective disclosure.
type DisclosedClaimOpening struct {
	Claim            core.AtomicClaim `json:"claim"`
	BlindingTokenHex string           `json:"blindingTokenHex,omitempty"`
}

// DisclosedAssertionOpening reveals one canonical assertion plus its blinding token.
type DisclosedAssertionOpening struct {
	Assertion        core.CanonicalAssertion `json:"assertion"`
	BlindingTokenHex string                  `json:"blindingTokenHex,omitempty"`
}

// verifiedFactInfo carries the offline-verified text and HDP of a cited fact.
type verifiedFactInfo struct {
	text string
	hdp  string
}

// RevocationKeyDigest maps a signing key ID to its 256-bit Sparse Merkle revocation key.
func RevocationKeyDigest(keyID string) [32]byte {
	clean := strings.ToLower(strings.TrimSpace(keyID))
	return sha256.Sum256([]byte("nektar:smt:key:v1:" + clean))
}

var tagJointPolicyCommitV1 = []byte("nektar:policy-joint:v1")

// ComputeJointPolicyHash binds a legacy policy hash and a PolicyDAG root into one committed value.
func ComputeJointPolicyHash(policyHash, dagRootHex string) string {
	ph := strings.ToLower(strings.TrimSpace(policyHash))
	dr := strings.ToLower(strings.TrimSpace(dagRootHex))
	if ph == "" || strings.EqualFold(ph, dr) {
		return dr
	}
	if dr == "" {
		return ph
	}
	return core.ToHex(core.DSHA256(core.Concat(
		tagJointPolicyCommitV1,
		core.Field([]byte(ph)),
		core.Field([]byte(dr)),
	)))
}
