package merkle

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/kryptokrates/nektar-core/core"
)

// SMTDepth is the fixed bit-height of the §19 key-revocation Sparse Merkle Tree (256-bit key space).
const SMTDepth = 256

var smtEmpty [SMTDepth + 1][32]byte

func init() {
	// smtEmpty[0] = 32 zero bytes (absent / unrevoked leaf).
	for h := 1; h <= SMTDepth; h++ {
		smtEmpty[h] = hashSMTPair(smtEmpty[h-1], smtEmpty[h-1])
	}
}

func hashSMTPair(left, right [32]byte) [32]byte {
	raw := core.DSHA256(core.Concat(core.TagRevocationSMTNode, left[:], right[:]))
	var out [32]byte
	copy(out[:], raw)
	return out
}

// HashSMTLeaf computes the domain-separated leaf digest for a revoked key entry in the §19 SMT.
func HashSMTLeaf(key, val [32]byte) [32]byte {
	if val == ([32]byte{}) {
		return [32]byte{}
	}
	raw := core.DSHA256(core.Concat(core.TagRevocationSMTLeaf, key[:], val[:]))
	var out [32]byte
	copy(out[:], raw)
	return out
}

// DefaultEmptySMTRootHex returns the canonical 64-hex root of an empty 256-level Sparse Merkle Tree.
func DefaultEmptySMTRootHex() string {
	return hex.EncodeToString(smtEmpty[SMTDepth][:])
}

func smtBitAtHeight(key [32]byte, height int) uint8 {
	// height 0 = LSB (bit 0 of key[31]), height 255 = MSB (bit 7 of key[0]).
	byteIdx := 31 - (height / 8)
	bitIdx := uint(height % 8)
	return (key[byteIdx] >> bitIdx) & 1
}

// SMTProof is a compact O(log K)-non-default-siblings inclusion or non-inclusion proof
// in the 256-level Sparse Merkle Tree (§19).
type SMTProof struct {
	KeyHex             string   `json:"keyHex"`
	Included           bool     `json:"included"`
	ValueHex           string   `json:"valueHex,omitempty"`
	NonDefaultLevels   []int    `json:"nonDefaultLevels,omitempty"`
	NonDefaultSiblings []string `json:"nonDefaultSiblings,omitempty"`
}

// SparseMerkleTree is an exact 256-bit Sparse Merkle Tree mapping 32-byte key digests
// (e.g. SHA256(pubKey)) to 32-byte revocation metadata digests (§19).
type SparseMerkleTree struct {
	entries map[[32]byte][32]byte
	domain  *smtDomain
}

func (t *SparseMerkleTree) effDomain() smtDomain {
	if t != nil && t.domain != nil {
		return *t.domain
	}
	return revocationDomain
}

// NewSparseMerkleTree constructs an empty 256-bit Sparse Merkle Tree.
func NewSparseMerkleTree() *SparseMerkleTree {
	return &SparseMerkleTree{entries: make(map[[32]byte][32]byte)}
}

// Len returns the number of active non-zero revoked entries in the tree.
func (t *SparseMerkleTree) Len() int {
	if t == nil {
		return 0
	}
	return len(t.entries)
}

// Get returns (value, true) if key is present (revoked), or (zero, false) if absent.
func (t *SparseMerkleTree) Get(key [32]byte) ([32]byte, bool) {
	if t == nil {
		return [32]byte{}, false
	}
	v, ok := t.entries[key]
	return v, ok && v != ([32]byte{})
}

// Update sets key -> val in the Sparse Merkle Tree (or clears key if val is all-zero).
func (t *SparseMerkleTree) Update(key, val [32]byte) {
	if t.entries == nil {
		t.entries = make(map[[32]byte][32]byte)
	}
	if val == ([32]byte{}) {
		delete(t.entries, key)
		return
	}
	t.entries[key] = val
}

type smtEntry struct {
	key [32]byte
	val [32]byte
}

// subTreeHash recursively folds non-empty entries sharing prefix bits [height..255];
// empty subtrees return smtEmpty[height] in O(1) without traversing 2^256 virtual leaves!
func smtSubTreeHash(items []smtEntry, height int, d smtDomain) [32]byte {
	if len(items) == 0 {
		return d.emptyTable()[height]
	}
	if height == 0 {
		return hashSMTLeafWithDomain(d, items[0].key, items[0].val)
	}
	var left, right []smtEntry
	for _, it := range items {
		if smtBitAtHeight(it.key, height-1) == 0 {
			left = append(left, it)
		} else {
			right = append(right, it)
		}
	}
	lHash := smtSubTreeHash(left, height-1, d)
	rHash := smtSubTreeHash(right, height-1, d)
	return hashSMTPairWithDomain(d, lHash, rHash)
}

func (t *SparseMerkleTree) collectEntries() []smtEntry {
	if t == nil || len(t.entries) == 0 {
		return nil
	}
	out := make([]smtEntry, 0, len(t.entries))
	for k, v := range t.entries {
		if v != ([32]byte{}) {
			out = append(out, smtEntry{key: k, val: v})
		}
	}
	return out
}

// Root computes the exact 32-byte Sparse Merkle Root over all 256 levels.
func (t *SparseMerkleTree) Root() [32]byte {
	return smtSubTreeHash(t.collectEntries(), SMTDepth, t.effDomain())
}

// RootHex returns the 64-hex Sparse Merkle Root.
func (t *SparseMerkleTree) RootHex() string {
	r := t.Root()
	return hex.EncodeToString(r[:])
}

// Prove constructs an inclusion proof (if key is revoked) or a cryptographic non-inclusion proof
// (if key is unrevoked / absent) against t.Root() (§19).
func (t *SparseMerkleTree) Prove(key [32]byte) *SMTProof {
	d := t.effDomain()
	val, included := t.Get(key)
	items := t.collectEntries()

	var siblings [SMTDepth][32]byte
	cur := items
	for h := SMTDepth; h >= 1; h-- {
		var left, right []smtEntry
		for _, it := range cur {
			if smtBitAtHeight(it.key, h-1) == 0 {
				left = append(left, it)
			} else {
				right = append(right, it)
			}
		}
		if smtBitAtHeight(key, h-1) == 0 {
			siblings[h-1] = smtSubTreeHash(right, h-1, d)
			cur = left
		} else {
			siblings[h-1] = smtSubTreeHash(left, h-1, d)
			cur = right
		}
	}

	var levels []int
	var sibHexes []string
	emptyTbl := d.emptyTable()
	for h := range SMTDepth {
		if siblings[h] != emptyTbl[h] {
			levels = append(levels, h)
			sibHexes = append(sibHexes, hex.EncodeToString(siblings[h][:]))
		}
	}
	out := &SMTProof{
		KeyHex:             hex.EncodeToString(key[:]),
		Included:           included,
		NonDefaultLevels:   levels,
		NonDefaultSiblings: sibHexes,
	}
	if included {
		out.ValueHex = hex.EncodeToString(val[:])
	}
	return out
}

// VerifySMTProof verifies an inclusion (`proof.Included == true`) or non-inclusion (`proof.Included == false`)
// Sparse Merkle proof against expectedRootHex across all 256 levels (§19).
func VerifySMTProof(proof *SMTProof, expectedRootHex string) error {
	return verifySMTProofWithDomain(proof, expectedRootHex, revocationDomain)
}

func verifySMTProofWithDomain(proof *SMTProof, expectedRootHex string, d smtDomain) error {
	if proof == nil {
		return errors.New("smt: nil proof")
	}
	keyBytes, err := hex.DecodeString(proof.KeyHex)
	if err != nil || len(keyBytes) != 32 {
		return errors.New("smt: invalid 32-byte keyHex")
	}
	wantRootBytes, err := hex.DecodeString(expectedRootHex)
	if err != nil || len(wantRootBytes) != 32 {
		return errors.New("smt: invalid 32-byte expectedRootHex")
	}
	if len(proof.NonDefaultLevels) != len(proof.NonDefaultSiblings) || len(proof.NonDefaultLevels) > SMTDepth {
		return errors.New("smt: malformed non-default sibling arrays")
	}
	var key, wantRoot [32]byte
	copy(key[:], keyBytes)
	copy(wantRoot[:], wantRootBytes)

	emptyTbl := d.emptyTable()
	var cur [32]byte
	if proof.Included {
		valBytes, vErr := hex.DecodeString(proof.ValueHex)
		if vErr != nil || len(valBytes) != 32 {
			return errors.New("smt: inclusion proof requires 32-byte non-zero valueHex")
		}
		var val [32]byte
		copy(val[:], valBytes)
		if val == ([32]byte{}) {
			return errors.New("smt: inclusion proof valueHex cannot be all-zero")
		}
		cur = hashSMTLeafWithDomain(d, key, val)
	} else {
		if proof.ValueHex != "" {
			return errors.New("smt: non-inclusion proof must have empty valueHex")
		}
		cur = emptyTbl[0]
	}

	sibMap := make(map[int][32]byte, len(proof.NonDefaultLevels))
	prevLvl := -1
	for i, lvl := range proof.NonDefaultLevels {
		if lvl < 0 || lvl >= SMTDepth || lvl <= prevLvl {
			return fmt.Errorf("smt: invalid or unsorted level %d", lvl)
		}
		prevLvl = lvl
		sb, dErr := hex.DecodeString(proof.NonDefaultSiblings[i])
		if dErr != nil || len(sb) != 32 {
			return fmt.Errorf("smt: invalid sibling hex at level %d", lvl)
		}
		var arr [32]byte
		copy(arr[:], sb)
		sibMap[lvl] = arr
	}

	for h := range SMTDepth {
		sib, ok := sibMap[h]
		if !ok {
			sib = emptyTbl[h]
		}
		if smtBitAtHeight(key, h) == 0 {
			cur = hashSMTPairWithDomain(d, cur, sib)
		} else {
			cur = hashSMTPairWithDomain(d, sib, cur)
		}
	}
	if cur != wantRoot {
		return errors.New("smt: reconstructed root mismatches expectedRootHex")
	}
	return nil
}
