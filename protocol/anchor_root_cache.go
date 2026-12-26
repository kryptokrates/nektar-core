package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"sync"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

type cachedShardAnchorRoots struct {
	lastTransitionQ string
	transitionRoot  string

	supTree       *merkle.SparseMerkleTree
	supStates     map[string]supersessionState
	supBySeq      map[int64]SupersessionFragInput
	supAppliedLen int
	supPrefixSum  [32]byte
	supRootHex    string
}

// AnchorRootMemo memoizes per-shard TransitionMerkleRoot and incrementally updates
// each shard's 256-level Supersession SparseMerkleTree across AnchorShard batches,
// eliminating O(N) full-shard tree and transition rebuilds on every anchor cycle.
type AnchorRootMemo struct {
	mu     sync.Mutex
	shards map[string]*cachedShardAnchorRoots
}

func (m *AnchorRootMemo) entryLocked(shard string) *cachedShardAnchorRoots {
	if m.shards == nil {
		m.shards = make(map[string]*cachedShardAnchorRoots, 16)
	}
	if len(m.shards) >= 64 {
		clear(m.shards)
	}
	e, ok := m.shards[shard]
	if !ok {
		e = &cachedShardAnchorRoots{}
		m.shards[shard] = e
	}
	return e
}

// ResolveTransitionRoot returns the cached TransitionMerkleRoot in O(1) whenever
// latestNextQ matches the shard's previously anchored automaton state hash.
func (m *AnchorRootMemo) ResolveTransitionRoot(shard, latestNextQ string, loadAll func() []core.TransitionRecord) string {
	cleanQ := strings.ToLower(strings.TrimSpace(latestNextQ))
	if cleanQ == "" {
		return ""
	}
	m.mu.Lock()
	e := m.entryLocked(shard)
	if e.lastTransitionQ == cleanQ && e.transitionRoot != "" {
		out := e.transitionRoot
		m.mu.Unlock()
		return out
	}
	m.mu.Unlock()

	recs := loadAll()
	if len(recs) == 0 {
		return ""
	}
	root, err := merkle.ComputeTransitionMerkleRoot(recs)
	if err != nil {
		return ""
	}
	rootHex := core.ToHex(root)

	m.mu.Lock()
	e = m.entryLocked(shard)
	e.lastTransitionQ = cleanQ
	e.transitionRoot = rootHex
	m.mu.Unlock()
	return rootHex
}

func hashSupersessionPrefix(frags []SupersessionFragInput) [32]byte {
	h := sha256.New()
	var buf [17]byte
	for i := range frags {
		f := &frags[i]
		binary.LittleEndian.PutUint64(buf[0:8], uint64(f.Seq))        //nolint:gosec // deterministic hash framing
		binary.LittleEndian.PutUint64(buf[8:16], uint64(f.Supersedes)) //nolint:gosec // deterministic hash framing
		if f.Forgotten {
			buf[16] = 1
		} else {
			buf[16] = 0
		}
		_, _ = h.Write(buf[:])
		_, _ = h.Write([]byte(f.Leaf))
		_, _ = h.Write(f.Provenance)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ResolveSupersessionRoot incrementally applies newly appended fragments onto the shard's
// cached Supersession SparseMerkleTree in O(delta) and transparently rebuilds if any historical
// fragment was mutated (e.g. Forgotten tombstoned).
func (m *AnchorRootMemo) ResolveSupersessionRoot(shard string, frags []SupersessionFragInput) string {
	if len(frags) == 0 {
		return merkle.DefaultEmptySupersessionSMTRootHex()
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	e := m.entryLocked(shard)
	if e.supTree != nil && len(frags) >= e.supAppliedLen && e.supAppliedLen > 0 {
		if hashSupersessionPrefix(frags[:e.supAppliedLen]) == e.supPrefixSum {
			if len(frags) == e.supAppliedLen && e.supRootHex != "" {
				return e.supRootHex
			}
			for i := e.supAppliedLen; i < len(frags); i++ {
				e.supBySeq[frags[i].Seq] = frags[i]
			}
			mark := makeSupersessionMarker(e.supTree, e.supStates)
			for i := e.supAppliedLen; i < len(frags); i++ {
				applySupersessionEdges(shard, frags[i], e.supBySeq, mark)
			}
			e.supAppliedLen = len(frags)
			e.supPrefixSum = hashSupersessionPrefix(frags)
			e.supRootHex = e.supTree.RootHex()
			return e.supRootHex
		}
	}

	tree, states := BuildSupersessionSMT(shard, frags, -1)
	bySeq := make(map[int64]SupersessionFragInput, len(frags))
	for _, f := range frags {
		bySeq[f.Seq] = f
	}
	e.supTree = tree
	e.supStates = states
	e.supBySeq = bySeq
	e.supAppliedLen = len(frags)
	e.supPrefixSum = hashSupersessionPrefix(frags)
	e.supRootHex = tree.RootHex()
	return e.supRootHex
}

func makeSupersessionMarker(tree *merkle.SparseMerkleTree, states map[string]supersessionState) func(SupersessionFragInput, uint8, SupersessionFragInput) {
	return func(target SupersessionFragInput, bit uint8, rep SupersessionFragInput) {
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
}
