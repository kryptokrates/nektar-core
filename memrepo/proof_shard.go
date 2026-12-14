package memrepo

import "github.com/kryptokrates/nektar-core/core"

// ProofShardLevel splits batch Merkle trees at level 6 (64-leaf proof shards).
const ProofShardLevel = core.ProofShardLevel

// ShardedLeafProof aliases core.ShardedLeafProof so memrepo and verifycore share one canonical type.
type ShardedLeafProof = core.ShardedLeafProof

// SubsetDisclosureProof aliases core.SubsetDisclosureProof.
type SubsetDisclosureProof = core.SubsetDisclosureProof

// BuildSubsetProof constructs a proof-sharded subset disclosure proof for indices in a batch tree.
func BuildSubsetProof(leaves [][]byte, indices []int) (*SubsetDisclosureProof, error) {
	return core.BuildSubsetProof(leaves, indices)
}

// VerifySubsetProof verifies a proof-sharded SubsetDisclosureProof offline.
func VerifySubsetProof(expectedRootHex string, expectedBatchSize int, proof *SubsetDisclosureProof) error {
	return core.VerifySubsetProof(expectedRootHex, expectedBatchSize, proof)
}
