package core

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"

	bsvhash "github.com/bsv-blockchain/go-sdk/primitives/hash"
)

// Domain-separation tags — every hash in Nektar is domain-tagged so digests
// never collide across layers or protocols.
// Convention: Merkle nodes, receipts, signatures, transitions, and anchors use DSHA256;
// single SHA256 is used for BRC-167 CHIRP chunk addressing, raw contentSha256 digests, and
// existing v1/v2 leaf/HDP commitments (ComputeHDPV2, ComputeLeaf).
var (
	TagLeaf                  = []byte("nektar:leaf:v1")
	TagLeafNoteV2            = []byte("nektar:leaf:note:v2\x01")
	TagLeafTraceV2           = []byte("nektar:leaf:trace:v2\x02")
	TagHubNotarizeLeafV1     = []byte("nektar:hub-notarize:leaf:v1\x03")
	TagSponsoredSpaceBatchV1 = []byte("nektar:sponsored-space-batch:v1")
	TagTraceTransitionV1     = []byte("nektar:trace-transition:v1")
	TagTraceSigV1            = []byte("nektar:trace-sig:v1")
	TagLogicalLeaf           = []byte("nektar:leaf:logical:v1")
	TagAnchorAuthV1          = []byte("nektar:anchor:auth:v1")
	TagSuperBatchV1          = []byte("nektar:super-batch:v1")
	TagRFC9162Checkpoint     = []byte("nektar:rfc9162:checkpoint:v1")
	TagRotationCertV2        = []byte("nektar:rotcert:v2")
	TagCommitV1              = []byte("nektar:commit:v1")
	TagTreeV1                = []byte("nektar:tree:v1")
	TagTreeV2                = []byte("nektar:tree:v2")
	TagTreeV3                = []byte("nektar:tree:v3")
	TagBlobV1                = []byte("nektar:blob:v1")
	TagTombstoneV1           = []byte("nektar:tombstone:v1")
	TagRPrime                = []byte("nektar:rprime:v1")
	TagBatchMeta             = []byte("nektar:batch-meta:v1")
	TagBatchMetaV2           = []byte("nektar:batch-meta:v2")
	TagBatchMetaV3           = []byte("nektar:batch-meta:v3")
	TagBatchMetaV4           = []byte("nektar:batch-meta:v4")
	TagBatchMetaV5           = []byte("nektar:batch-meta:v5")
	TagStateQ                = []byte("nektar:state-q:v1")
	TagTransitionV1          = []byte("nektar:transition:v1")
	TagAutomatonDelta        = []byte("nektar:automaton:delta:v1")
	TagAutomatonFinal        = []byte("nektar:automaton:final:v1")
	TagAutomatonEvent        = []byte("nektar:automaton:event:v1")
	TagRevocationSMTLeaf     = []byte("nektar:smt:leaf:v1")
	TagRevocationSMTNode     = []byte("nektar:smt:node:v1")
	TagSupersessionSMTLeaf   = []byte("nektar:superseded-smt:leaf:v1")
	TagSupersessionSMTNode   = []byte("nektar:superseded-smt:node:v1")
	TagSupersessionKey       = []byte("nektar:superseded-key:v1")
	TagSupersessionVal       = []byte("nektar:superseded-val:v1")
	TagAnchorShardTag        = []byte("nektar:anchor-tag:v1")
	TagRotationCertV1        = []byte("nektar:rotcert:v1")
	TagAuditBundleV1         = []byte("nektar:audit-bundle:v1")
	TagDerivationV1          = []byte("nektar:derivation:v1")
	TagRulesDAGTopV1         = []byte("nektar:rulesdag:top:v1")
	TagRulesDAGTierV1        = []byte("nektar:rulesdag:tier:v1")
	TagRulesDAGRuleV1        = []byte("nektar:rulesdag:rule:v1")
	TagPolicyDAGRootV2       = []byte("nektar:policydag:root:v2")
	TagABoxTopV1             = []byte("nektar:abox:top:v1")
	TagABoxTierV1            = []byte("nektar:abox:tier:v1")
	TagABoxTierV2            = []byte("nektar:abox:tier:v2")
	TagABoxLeafV1            = []byte("nektar:abox:leaf:v1")
	TagABoxPredMapV1         = []byte("nektar:abox:predmap:v1")
	TagABoxPartLeafV1        = []byte("nektar:abox:partleaf:v1")
	TagABoxEntityKeyV1       = []byte("nektar:abox:entitykey:v1")
	TagABoxEntityMapV1       = []byte("nektar:abox:entitymap:v1")
	TagClearanceKeyRing      = []byte("nektar:clearance:keyring")
	TagAdjudicationV2        = []byte("nektar:adjudication:v2")
	TagRenderTemplateV1      = []byte("nektar:render:template:v1")
	TagMMRNode               = []byte("nektar:mmr:node:v1")
	TagMMRBag                = []byte("nektar:mmr:bag:v1")
	TagTripleV1              = []byte("nektar:triple:v1")
	TagOntologyV1            = []byte("nektar:ontology:v1")
	TagOntologyManifestV1    = []byte("nektar:ont-manifest:v1")
	TagRepAttestV1           = []byte("nektar:rep-attest:v1")
	TagRepAttestV2           = []byte("nektar:rep-attest:v2")
	TagRepFaultV2            = []byte("nektar:rep-fault:v2")
	TagRepCounterV2          = []byte("nektar:rep-counter:v2")
	TagBboxSendV1            = []byte("nektar:bbox:send:v1")
	TagMarketPurchaseV1      = []byte("nektar:market:purchase:v1")
	TagSaleOfferV2           = []byte("nektar:sale-offer:v2")
	TagSaleOfferV3           = []byte("nektar:sale-offer:v3")
	TagDealReceiptV1         = []byte("nektar:deal-receipt:v1")
	TagDealReceiptV2         = []byte("nektar:deal-receipt:v2")
	TagCapsuleTrailerV1      = []byte("nektar:capsule:trailer:v1")
	TagCapsuleAEADV1         = []byte("nektar:capsule:aead:v1")
	TagArchiveManifestV2     = []byte("nektar:archive:manifest:v2")
	TagArchiveVaultV2        = []byte("nektar:archive:vault:v2")
	TagArchiveRenewalV1      = []byte("nektar:archive:renewal:v1")
	TagLatticeDown           = []byte("nektar:lattice:down:v1")
	TagProvV2                = []byte("nektar:prov:v2")
	TagProvSig               = []byte("nektar:provsig:v1")
	TagReceiptSig            = []byte("nektar:rcptsig:v1")
	TagDelegationV2          = []byte("nektar:delegation:v2")
	TagDelegationV3          = []byte("nektar:delegation:v3")
	TagDelegationMapV1       = []byte("nektar:delegation-map:v1")
	TagCausalLinksV1         = []byte("nektar:causal-links:v1")

	// MetaFlag is the 4-byte Metanet prefix ("META") pushed at the start of NektarAnchor state.
	MetaFlag = []byte{0x4d, 0x45, 0x54, 0x41}
)

// Zero32Bytes returns a freshly allocated 32-byte zero slice for genesis R'_-1.
func Zero32Bytes() []byte {
	return make([]byte, 32)
}

// SHA256 computes single SHA-256.
func SHA256(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// DSHA256 computes double SHA-256 (SHA256(SHA256(b))).
func DSHA256(b []byte) []byte {
	first := sha256.Sum256(b)
	second := sha256.Sum256(first[:])
	return second[:]
}

// Hash160 computes RIPEMD160(SHA256(b)).
func Hash160(b []byte) []byte {
	return bsvhash.Hash160(b)
}

// ShardIDFromPubkey derives the canonical 20-byte hex shard ID = hex(hash160(pubKeyBytes)).
func ShardIDFromPubkey(pubKeyBytes []byte) string {
	return hex.EncodeToString(Hash160(pubKeyBytes))
}

// Concat joins byte slices into a freshly allocated buffer.
func Concat(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// U32LE encodes n as 4 little-endian bytes.
func U32LE(n uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], n)
	return b[:]
}

// U64LE encodes n as 8 little-endian bytes.
func U64LE(n uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], n)
	return b[:]
}

// EqualBytes compares two byte slices for exact equality.
func EqualBytes(a, b []byte) bool {
	return slices.Equal(a, b)
}

// ToHex encodes bytes as lowercase hex.
func ToHex(b []byte) string {
	return hex.EncodeToString(b)
}

// ChainRpWithTag computes R'_n = DSHA256(tag || prevRp || R || u64le(size)).
func ChainRpWithTag(tag, prevRp, r []byte, size uint64) []byte {
	return DSHA256(Concat(tag, prevRp, r, U64LE(size)))
}

// ChainRp computes R'_n = DSHA256(TagRPrime || prevRp || R || u64le(size)).
func ChainRp(prevRp, r []byte, size uint64) []byte {
	return ChainRpWithTag(TagRPrime, prevRp, r, size)
}

// Pad32 returns a 32-byte copy of b when len(b)==32, or 32 zero bytes otherwise.
func Pad32(b []byte) []byte { return pad32(b) }

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	if len(b) == 32 {
		copy(out, b)
	}
	return out
}

// ComputeBatchMetaHash computes the domain-separated 32-byte commitment over the Git tree head,
// active PolicyDAG commitment, and active ontology shard head at anchor time.
func ComputeBatchMetaHash(treeHash, policyHash, ontologyHash []byte) []byte {
	return DSHA256(Concat(TagBatchMeta, pad32(treeHash), pad32(policyHash), pad32(ontologyHash)))
}

// ComputeBatchMetaHashWithState extends ComputeBatchMetaHash with the per-commit Merkle Automaton
// TransitionRecord head Q and the 256-bit §19 Sparse Merkle Tree revocation registry root.
func ComputeBatchMetaHashWithState(treeHash, policyHash, ontologyHash, headStepStateQ, revocationSMTRoot []byte) []byte {
	return DSHA256(Concat(
		TagBatchMetaV3,
		pad32(treeHash),
		pad32(policyHash),
		pad32(ontologyHash),
		pad32(headStepStateQ),
		pad32(revocationSMTRoot),
	))
}

// BatchMetaV4Input holds the named 32-byte commitments hashed into TagBatchMetaV4 (Paper §3).
type BatchMetaV4Input struct {
	TreeHash                  []byte
	PolicyHash                []byte
	OntologyHash              []byte
	HeadStepStateQ            []byte
	RevocationSMTRoot         []byte
	TransitionMerkleRoot      []byte
	AdjudicationPostStateRoot []byte
}

// ComputeBatchMetaHashV4 separates the pure TransitionRecord chain head Q from the adjudication
// post-state root and commits the Merkle root over {h_1, ..., h_n} (Paper §3).
func ComputeBatchMetaHashV4(in BatchMetaV4Input) []byte {
	return DSHA256(Concat(
		TagBatchMetaV4,
		pad32(in.TreeHash),
		pad32(in.PolicyHash),
		pad32(in.OntologyHash),
		pad32(in.HeadStepStateQ),
		pad32(in.RevocationSMTRoot),
		pad32(in.TransitionMerkleRoot),
		pad32(in.AdjudicationPostStateRoot),
	))
}

// BatchMetaV5Input extends BatchMetaV4Input with the blinded 256-bit fragment invalidation SMT root.
type BatchMetaV5Input struct {
	TreeHash                  []byte
	PolicyHash                []byte
	OntologyHash              []byte
	HeadStepStateQ            []byte
	RevocationSMTRoot         []byte
	TransitionMerkleRoot      []byte
	AdjudicationPostStateRoot []byte
	SupersededSMTRoot         []byte
}

// ComputeBatchMetaHashV5 commits SupersededSMTRoot alongside all v4 commitments inside
// NektarAnchor.StateHash (Q_n) with zero Rúnar covenant script change.
func ComputeBatchMetaHashV5(in BatchMetaV5Input) []byte {
	return DSHA256(Concat(
		TagBatchMetaV5,
		pad32(in.TreeHash),
		pad32(in.PolicyHash),
		pad32(in.OntologyHash),
		pad32(in.HeadStepStateQ),
		pad32(in.RevocationSMTRoot),
		pad32(in.TransitionMerkleRoot),
		pad32(in.AdjudicationPostStateRoot),
		pad32(in.SupersededSMTRoot),
	))
}

// ComputeAnchorShardTag derives the pseudonymous public overlay tag for a shard from its genesis
// NektarAnchor txid so private Space names never leak on public ls_nektar hubs.
func ComputeAnchorShardTag(genesisAnchorTxID []byte) string {
	return ToHex(DSHA256(Concat(TagAnchorShardTag, pad32(genesisAnchorTxID))))
}

// ComputeSupersessionKey blinds a fragment's 32-byte Leaf digest into its 256-bit invalidation SMT key.
func ComputeSupersessionKey(fragmentLeaf []byte) [32]byte {
	raw := DSHA256(Concat(TagSupersessionKey, pad32(fragmentLeaf)))
	var out [32]byte
	copy(out[:], raw)
	return out
}

// ComputeSupersessionValue encodes a monotonic status bitmask (byte 0) and blinded replacement leaf
// commitment (bytes 1..31) into a 32-byte invalidation SMT value. Zero status returns the empty value.
func ComputeSupersessionValue(status uint8, replacementLeaf []byte) [32]byte {
	if status == 0 {
		return [32]byte{}
	}
	var out [32]byte
	out[0] = status
	if len(replacementLeaf) == 32 {
		sum := DSHA256(Concat(TagSupersessionVal, []byte{status}, replacementLeaf))
		copy(out[1:], sum[:31])
	}
	return out
}

// ChainStateQ computes the consensus-enforced NektarAnchor Merkle Automaton state hash:
// Q_n = DSHA256(prevQ32 || newR32 || batchMetaHash32 || newMmrRoot32).
// Matches NektarAnchor.Append() on-chain byte-for-byte.
func ChainStateQ(prevQ, newR, batchMetaHash, newMmrRoot []byte) []byte {
	return DSHA256(Concat(pad32(prevQ), pad32(newR), pad32(batchMetaHash), pad32(newMmrRoot)))
}
