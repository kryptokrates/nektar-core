package merkle

import (
	"encoding/hex"
	"errors"
	"sync"

	"github.com/kryptokrates/nektar-core/core"
)

// Monotonic bitmask flags stored in byte 0 of a fragment's 32-byte invalidation SMT value.
const (
	SupersessionStatusSuperseded   uint8 = 1 << 0
	SupersessionStatusContradicted uint8 = 1 << 1
	SupersessionStatusForgotten    uint8 = 1 << 2
)

var (
	supersededSMTEmptyOnce sync.Once
	supersededSMTEmpty     [SMTDepth + 1][32]byte
	revocationDomain       = smtDomain{nodeTag: core.TagRevocationSMTNode, leafTag: core.TagRevocationSMTLeaf, emptyFn: revocationEmptyTable}
	supersessionDomain     = smtDomain{nodeTag: core.TagSupersessionSMTNode, leafTag: core.TagSupersessionSMTLeaf, emptyFn: supersessionEmptyTable}
)

func revocationEmptyTable() *[SMTDepth + 1][32]byte {
	return &smtEmpty
}

func supersessionEmptyTable() *[SMTDepth + 1][32]byte {
	supersededSMTEmptyOnce.Do(func() {
		d := smtDomain{nodeTag: core.TagSupersessionSMTNode, leafTag: core.TagSupersessionSMTLeaf}
		for h := 1; h <= SMTDepth; h++ {
			supersededSMTEmpty[h] = hashSMTPairWithDomain(d, supersededSMTEmpty[h-1], supersededSMTEmpty[h-1])
		}
	})
	return &supersededSMTEmpty
}

type smtDomain struct {
	nodeTag []byte
	leafTag []byte
	emptyFn func() *[SMTDepth + 1][32]byte
}

func (d smtDomain) emptyTable() *[SMTDepth + 1][32]byte {
	return d.emptyFn()
}

func hashSMTPairWithDomain(d smtDomain, left, right [32]byte) [32]byte {
	raw := core.DSHA256(core.Concat(d.nodeTag, left[:], right[:]))
	var out [32]byte
	copy(out[:], raw)
	return out
}

func hashSMTLeafWithDomain(d smtDomain, key, val [32]byte) [32]byte {
	if val == ([32]byte{}) {
		return [32]byte{}
	}
	raw := core.DSHA256(core.Concat(d.leafTag, key[:], val[:]))
	var out [32]byte
	copy(out[:], raw)
	return out
}

// NewSupersessionSparseMerkleTree constructs an empty 256-bit invalidation SMT domain-separated
// from the §19 key-revocation SMT so proofs can never cross-replay across trees.
func NewSupersessionSparseMerkleTree() *SparseMerkleTree {
	return &SparseMerkleTree{
		entries: make(map[[32]byte][32]byte),
		domain:  &supersessionDomain,
	}
}

// DefaultEmptySupersessionSMTRootHex returns the canonical 64-hex root of an empty invalidation SMT.
func DefaultEmptySupersessionSMTRootHex() string {
	tbl := supersessionEmptyTable()
	return hex.EncodeToString(tbl[SMTDepth][:])
}

// VerifySupersessionSMTProof verifies an inclusion or non-inclusion proof strictly under the
// fragment-invalidation SMT domain tags.
func VerifySupersessionSMTProof(proof *SMTProof, expectedRootHex string) error {
	return verifySMTProofWithDomain(proof, expectedRootHex, supersessionDomain)
}

// DecodeSupersessionStatus extracts the status bitmask (byte 0) and blinded replacement digest
// (bytes 1..31) from an included invalidation SMT proof.
func DecodeSupersessionStatus(proof *SMTProof) (status uint8, replacementTag [31]byte, err error) {
	if proof == nil || !proof.Included {
		return 0, replacementTag, errors.New("smt: proof is not an inclusion proof")
	}
	raw, dErr := hex.DecodeString(proof.ValueHex)
	if dErr != nil || len(raw) != 32 {
		return 0, replacementTag, errors.New("smt: invalid 32-byte supersession valueHex")
	}
	status = raw[0]
	copy(replacementTag[:], raw[1:32])
	return status, replacementTag, nil
}
