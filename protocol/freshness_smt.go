package protocol

import (
	"encoding/hex"
	"errors"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

// SupersessionFragInput is the minimal immutable fragment tuple needed to rebuild a shard's
// blinded 256-bit invalidation SMT strictly from append-only history (zero mutable sidecars).
type SupersessionFragInput struct {
	Shard      string
	Seq        int64
	BatchN     int64
	Leaf       string
	Supersedes int64
	Forgotten  bool
	Provenance []byte
}

// FragmentFreshnessWitness packages a blinded 256-bit invalidation SMT proof anchored under
// a shard's latest BatchAnchorMeta v5 SupersededSMTRoot.
type FragmentFreshnessWitness struct {
	ShardTag          string           `json:"shardTag,omitempty"`
	BatchN            int64            `json:"batchN"`
	AnchorTxID        string           `json:"anchorTxid,omitempty"`
	BlockHeight       int64            `json:"blockHeight,omitempty"`
	SupersededSMTRoot string           `json:"supersededSmtRoot"`
	KeyHex            string           `json:"keyHex"`
	SMTProof          *merkle.SMTProof `json:"smtProof"`
	Status            uint8            `json:"status"`
	ReplacementSeq    int64            `json:"replacementSeq,omitempty"`
	ReplacementLeaf   string           `json:"replacementLeaf,omitempty"`
}

type supersessionState struct {
	status          uint8
	replacementSeq  int64
	replacementLeaf string
}

func applySupersessionEdges(shard string, f SupersessionFragInput, bySeq map[int64]SupersessionFragInput, mark func(SupersessionFragInput, uint8, SupersessionFragInput)) {
	if f.Forgotten {
		mark(f, merkle.SupersessionStatusForgotten, SupersessionFragInput{})
	}
	if f.Supersedes > 0 {
		if tgt, ok := bySeq[f.Supersedes]; ok {
			mark(tgt, merkle.SupersessionStatusSuperseded, f)
		}
	}
	if len(f.Provenance) == 0 {
		return
	}
	prov, pErr := core.ParseProvenance(f.Provenance)
	if pErr != nil {
		return
	}
	for _, e := range prov.Refines {
		if tShard := strings.TrimSpace(e.TargetShard); tShard != "" && tShard != shard {
			continue
		}
		tgt, ok := bySeq[e.TargetSeq]
		if !ok {
			continue
		}
		switch e.Kind {
		case core.RefinementSupersedes:
			mark(tgt, merkle.SupersessionStatusSuperseded, f)
		case core.RefinementContradicts:
			mark(tgt, merkle.SupersessionStatusContradicted, f)
		}
	}
}

// BuildSupersessionSMT deterministically constructs a shard's blinded 256-bit invalidation SMT.
// When maxBatchN >= 0, only fragments anchored in batches 0..maxBatchN are folded in.
func BuildSupersessionSMT(shard string, frags []SupersessionFragInput, maxBatchN int64) (*merkle.SparseMerkleTree, map[string]supersessionState) {
	tree := merkle.NewSupersessionSparseMerkleTree()
	states := make(map[string]supersessionState)
	bySeq := make(map[int64]SupersessionFragInput, len(frags))
	for _, f := range frags {
		bySeq[f.Seq] = f
	}
	mark := func(target SupersessionFragInput, bit uint8, rep SupersessionFragInput) {
		leafBytes, dErr := hex.DecodeString(strings.TrimSpace(target.Leaf))
		if dErr != nil || len(leafBytes) != 32 {
			return
		}
		key := core.ComputeSupersessionKey(leafBytes)
		kHex := hex.EncodeToString(key[:])
		st := states[kHex]
		st.status |= bit
		if rep.Leaf != "" && (bit == merkle.SupersessionStatusSuperseded || st.replacementLeaf == "") {
			st.replacementSeq = rep.Seq
			st.replacementLeaf = strings.ToLower(strings.TrimSpace(rep.Leaf))
		}
		states[kHex] = st
		var repBytes []byte
		if st.replacementLeaf != "" && bit != merkle.SupersessionStatusForgotten {
			repBytes, _ = hex.DecodeString(st.replacementLeaf)
		}
		tree.Update(key, core.ComputeSupersessionValue(st.status, repBytes))
	}
	for _, f := range frags {
		if maxBatchN >= 0 && (f.BatchN < 0 || f.BatchN > maxBatchN) {
			continue
		}
		applySupersessionEdges(shard, f, bySeq, mark)
	}
	return tree, states
}

// ProveSupersessionWitness generates a blinded inclusion or non-inclusion SMT proof for targetLeafHex.
func ProveSupersessionWitness(
	shard string,
	frags []SupersessionFragInput,
	maxBatchN int64,
	targetLeafHex string,
	discloseReplacement bool,
) (*FragmentFreshnessWitness, error) {
	leafBytes, err := hex.DecodeString(strings.TrimSpace(targetLeafHex))
	if err != nil || len(leafBytes) != 32 {
		return nil, errors.New("protocol: invalid 32-byte targetLeafHex")
	}
	tree, states := BuildSupersessionSMT(shard, frags, maxBatchN)
	key := core.ComputeSupersessionKey(leafBytes)
	kHex := hex.EncodeToString(key[:])
	out := &FragmentFreshnessWitness{
		BatchN:            maxBatchN,
		SupersededSMTRoot: tree.RootHex(),
		KeyHex:            kHex,
		SMTProof:          tree.Prove(key),
	}
	if st, ok := states[kHex]; ok {
		out.Status = st.status
		if discloseReplacement {
			out.ReplacementSeq = st.replacementSeq
			out.ReplacementLeaf = st.replacementLeaf
		}
	}
	return out, nil
}
