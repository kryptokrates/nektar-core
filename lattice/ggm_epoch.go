package lattice

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	// GGMTreeDepth is the bit-width of the GGM binary HKDF interval tree over uint64 epochs.
	GGMTreeDepth = 64
	// SchemeV4GGM identifies legacy CLKA GGM v4 envelopes (read-only compatibility).
	SchemeV4GGM = "clka-ggm-brc369-v4"
	// SchemeV5GGM identifies CLKA GGM v5 envelopes whose shardMaster is domain-separated via
	// HKDF-SHA256("nektar:ggm:shard-master:v2") so epoch=0 never collides with CLKA v3 epoch=1 roots.
	SchemeV5GGM = "clka-ggm-brc369-v5"
)

// IsGGMScheme reports whether scheme is a supported GGM binary-HKDF envelope scheme (v4 or v5).
func IsGGMScheme(scheme string) bool {
	return scheme == SchemeV5GGM || scheme == SchemeV4GGM
}

// GGMSubtreeSeed is one internal or leaf node of a depth-64 GGM binary HKDF tree covering all
// uint64 epochs matching the top `Depth` bits of `Prefix`.
type GGMSubtreeSeed struct {
	Depth   uint8  `json:"depth"`   // 0..64 (0 = entire uint64 space; 64 = single epoch leaf)
	Prefix  uint64 `json:"prefix"`  // top `Depth` bits aligned to the LSBs (i.e. epoch >> (64-Depth))
	SeedHex string `json:"seedHex"` // 32-byte HKDF seed hex at this node
}

// Covers reports whether epoch falls within the dyadic interval represented by s.
func (s GGMSubtreeSeed) Covers(epoch uint64) bool {
	if s.Depth == 0 {
		return true
	}
	if s.Depth >= GGMTreeDepth {
		return epoch == s.Prefix
	}
	return (epoch >> (GGMTreeDepth - s.Depth)) == s.Prefix
}

// DeriveGGMShardTierMaster derives the isolated root seed for one `(shard, tier)` GGM epoch tree.
// Because each tier has an independent HKDF master seed, holding any epoch cover for tier L25
// reveals zero bits of tier L80 (and vice versa).
func DeriveGGMShardTierMaster(shardRoot [32]byte, shard string, tier int) ([32]byte, error) {
	if tier < 0 || tier > MaxLevel {
		return [32]byte{}, fmt.Errorf("%w: got %d", ErrInvalidLevel, tier)
	}
	salt := core.DSHA256(core.Concat([]byte("nektar:ggm:tier-master:v1"), core.Field([]byte(shard))))
	info := core.Concat([]byte("nektar:ggm:tier:"), core.U32LE(uint32(tier)))
	return hkdf32(shardRoot[:], salt, info)
}

// DeriveGGMShardDomainMaster derives the isolated root seed for one `(shard, domain)` GGM epoch tree.
func DeriveGGMShardDomainMaster(shardRoot [32]byte, shard, domain string) ([32]byte, error) {
	salt := core.DSHA256(core.Concat([]byte("nektar:ggm:domain-master:v1"), core.Field([]byte(shard))))
	info := core.Concat([]byte("nektar:ggm:domain:"), core.Field([]byte(normDomain(domain))))
	return hkdf32(shardRoot[:], salt, info)
}

func hkdf32(ikm, salt, info []byte) ([32]byte, error) {
	derived, err := hkdf.Key(sha256.New, ikm, salt, string(info), 32)
	if err != nil {
		return [32]byte{}, fmt.Errorf("lattice: ggm hkdf: %w", err)
	}
	var out [32]byte
	copy(out[:], derived)
	clear(derived)
	return out, nil
}

func ggmChildSeed(parent [32]byte, nextDepth uint8, nextPrefix uint64, bit uint8) ([32]byte, error) {
	var salt []byte
	if bit == 0 {
		salt = []byte("nektar:ggm:left:v1")
	} else {
		salt = []byte("nektar:ggm:right:v1")
	}
	var info [9]byte
	info[0] = nextDepth
	binary.BigEndian.PutUint64(info[1:], nextPrefix)
	return hkdf32(parent[:], salt, info[:])
}

func ggmWalkToNode(rootSeed [32]byte, targetDepth uint8, targetPrefix uint64) ([32]byte, error) {
	cur := rootSeed
	var curPrefix uint64
	for d := uint8(1); d <= targetDepth; d++ {
		shift := targetDepth - d
		bit := uint8((targetPrefix >> shift) & 1)
		curPrefix = (curPrefix << 1) | uint64(bit)
		next, err := ggmChildSeed(cur, d, curPrefix, bit)
		core.Zero32Array(&cur)
		if err != nil {
			core.Zero32Array(&next)
			return [32]byte{}, err
		}
		cur = next
		core.Zero32Array(&next)
	}
	return cur, nil
}

func ggmFinalizeLeafKey(leafSeed [32]byte, shard string, epoch uint64) ([32]byte, error) {
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], epoch)
	salt := core.DSHA256(core.Concat([]byte("nektar:ggm:leaf:v1"), core.Field([]byte(shard)), ep[:]))
	return hkdf32(leafSeed[:], salt, []byte("nektar:ggm:epoch-key:v1"))
}

// DeriveGGMEpochKey derives the exact 32-byte epoch key at `epoch` from a `(shard, tier)` or `(shard, domain)` master seed.
func DeriveGGMEpochKey(masterSeed [32]byte, shard string, epoch uint64) ([32]byte, error) {
	leafSeed, err := ggmWalkToNode(masterSeed, GGMTreeDepth, epoch)
	if err != nil {
		core.Zero32Array(&leafSeed)
		return [32]byte{}, err
	}
	defer core.Zero32Array(&leafSeed)
	return ggmFinalizeLeafKey(leafSeed, shard, epoch)
}

// CoverGGMEpochInterval computes the minimal exact dyadic GGM subtree cover for `[minEpoch, maxEpoch]`.
// Covering any interval over 64-bit epochs requires O(log(maxEpoch - minEpoch)) seeds (typically 6..16)
// and mathematically prevents deriving keys for any epoch < minEpoch OR > maxEpoch.
func CoverGGMEpochInterval(masterSeed [32]byte, minEpoch, maxEpoch uint64) ([]GGMSubtreeSeed, error) {
	if minEpoch > maxEpoch {
		return nil, fmt.Errorf("lattice: invalid epoch interval [%d, %d]", minEpoch, maxEpoch)
	}
	var out []GGMSubtreeSeed
	lo := minEpoch
	for {
		// Find largest power-of-2 block size 2^k aligned at lo and fitting within [lo, maxEpoch].
		maxAlignK := GGMTreeDepth
		if lo != 0 {
			maxAlignK = bits.TrailingZeros64(lo)
		}
		rem := maxEpoch - lo
		k := 0
		for nextK := 1; nextK <= maxAlignK; nextK++ {
			if nextK == GGMTreeDepth {
				if lo == 0 && maxEpoch == ^uint64(0) {
					k = GGMTreeDepth
				}
				break
			}
			blockSpan := (uint64(1) << nextK) - 1
			if blockSpan > rem {
				break
			}
			k = nextK
		}
		depth := uint8(GGMTreeDepth - k)
		var prefix uint64
		if depth > 0 {
			prefix = lo >> k
		}
		seed, err := ggmWalkToNode(masterSeed, depth, prefix)
		if err != nil {
			core.Zero32Array(&seed)
			return nil, err
		}
		out = append(out, GGMSubtreeSeed{
			Depth:   depth,
			Prefix:  prefix,
			SeedHex: hex.EncodeToString(seed[:]),
		})
		core.Zero32Array(&seed)
		if k == GGMTreeDepth {
			break
		}
		end := lo + ((uint64(1) << k) - 1)
		if end == maxEpoch {
			break
		}
		lo = end + 1
	}
	return out, nil
}

// DeriveFromGGMCover derives the 32-byte key for `epoch` strictly from the provisioned GGM subtree cover.
// Returns (zero, false, nil) if `epoch` is outside the covered interval (before MinEpoch or after MaxEpoch).
func DeriveFromGGMCover(cover []GGMSubtreeSeed, shard string, epoch uint64) ([32]byte, bool, error) {
	for _, node := range cover {
		if !node.Covers(epoch) {
			continue
		}
		raw, err := hex.DecodeString(strings.TrimSpace(node.SeedHex))
		if err != nil || len(raw) != 32 {
			clear(raw)
			return [32]byte{}, false, errors.New("lattice: invalid GGM subtree seed hex")
		}
		var cur [32]byte
		copy(cur[:], raw)
		clear(raw)
		curPrefix := node.Prefix
		for d := node.Depth + 1; d <= GGMTreeDepth; d++ {
			shift := GGMTreeDepth - d
			bit := uint8((epoch >> shift) & 1)
			curPrefix = (curPrefix << 1) | uint64(bit)
			next, stepErr := ggmChildSeed(cur, d, curPrefix, bit)
			core.Zero32Array(&cur)
			if stepErr != nil {
				core.Zero32Array(&next)
				return [32]byte{}, false, stepErr
			}
			cur = next
			core.Zero32Array(&next)
		}
		k, err := ggmFinalizeLeafKey(cur, shard, epoch)
		core.Zero32Array(&cur)
		if err != nil {
			return [32]byte{}, false, err
		}
		return k, true, nil
	}
	return [32]byte{}, false, nil
}
