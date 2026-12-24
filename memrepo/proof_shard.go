package memrepo

import (
	"github.com/kryptokrates/nektar-core/merkle"
)

// ProofShardLevel splits batch Merkle trees at level 6 (64-leaf proof shards).
const ProofShardLevel = merkle.ProofShardLevel

// ShardedLeafProof aliases core.ShardedLeafProof so memrepo and verifycore share one canonical type.
type ShardedLeafProof = merkle.ShardedLeafProof

// SubsetDisclosureProof aliases core.SubsetDisclosureProof.
type SubsetDisclosureProof = merkle.SubsetDisclosureProof

// BuildSubsetProof constructs a proof-sharded subset disclosure proof for indices in a batch tree.
func BuildSubsetProof(leaves [][]byte, indices []int) (*SubsetDisclosureProof, error) {
	return merkle.BuildSubsetProof(leaves, indices)
}

// VerifySubsetProof verifies a proof-sharded SubsetDisclosureProof offline.
func VerifySubsetProof(expectedRootHex string, expectedBatchSize int, proof *SubsetDisclosureProof) error {
	return merkle.VerifySubsetProof(expectedRootHex, expectedBatchSize, proof)
}
