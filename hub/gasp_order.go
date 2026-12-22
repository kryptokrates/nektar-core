package hub

import (
	"math"
	"sort"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/kryptokrates/nektar-core/bstack"
)

const maxGASPSkipEntries = 65536

// gaspSkipTracker records permanently rejected `(topic, txid)` pairs in memory with bounded
// O(1) LRU eviction so BRC-88 GASP never enters an infinite 60s re-fetch loop on expired offers
// or permanently invalid records still sitting on a remote peer.
type gaspSkipTracker struct {
	cache *lru.Cache[string, struct{}]
}

func newGASPSkipTracker() *gaspSkipTracker {
	c, _ := lru.New[string, struct{}](maxGASPSkipEntries)
	return &gaspSkipTracker{cache: c}
}

func gaspSkipKey(topic string, txid chainhash.Hash) string {
	return topic + ":" + txid.String()
}

func (t *gaspSkipTracker) Has(topic string, txid chainhash.Hash) bool {
	if t == nil || t.cache == nil {
		return false
	}
	return t.cache.Contains(gaspSkipKey(topic, txid))
}

func (t *gaspSkipTracker) Mark(topic string, txid chainhash.Hash) {
	if t == nil || t.cache == nil {
		return
	}
	t.cache.Add(gaspSkipKey(topic, txid), struct{}{})
}

// nextAfterScore returns the smallest float64 strictly greater than score so durable GASP
// `Since` cursors advance past handled/tombstoned items even when a remote store uses `>=`.
func nextAfterScore(score float64) float64 {
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return score
	}
	if score < 0 {
		return 0
	}
	// On UnixMicro integer scores (~1.79e15), IEEE-754 float64 ULP is 0.25, which truncates
	// back to the same integer under int64(since) on Windows SQLite overlay stores.
	if score >= 1e12 && math.Trunc(score) == score {
		return score + 1
	}
	return math.Nextafter(score, math.Inf(1))
}

type gaspBatchEntry struct {
	txid    chainhash.Hash
	score   float64
	rawBEEF []byte
	tx      *transaction.Transaction
	seq     uint64 // non-zero for bfinger carrier records
	origIdx int
}

// orderGASPFingerBatch topologically orders a GASP batch of `tm_finger` transactions so that:
//  1. Parent transactions (spent by inputs of another tx in the batch) are submitted before children.
//  2. Earlier `bfr\x01` carrier records (referenced via `rec.Prev == parentCarrierC`) are submitted
//     before their successors, with ties broken by ascending `(seq, score, origIdx)`.
//
// This eliminates `ls_finger join refused {"reason":"bad-prev"}` when rapid seq=1..N updates
// arrive in the same GASP catch-up window.
func orderGASPFingerBatch(entries []gaspBatchEntry) []gaspBatchEntry {
	if len(entries) <= 1 {
		return entries
	}
	adj, indeg := buildGASPFingerGraph(entries)
	return topoSortGASPBatch(entries, adj, indeg)
}

func buildGASPFingerGraph(entries []gaspBatchEntry) ([][]int, []int) {
	n := len(entries)
	txIdx := make(map[chainhash.Hash]int, n)
	carrierByC := make(map[[32]byte]int, n)
	prevOf := make(map[int][32]byte, n)

	for i := range entries {
		entries[i].origIdx = i
		txIdx[entries[i].txid] = i
		indexBfingerCarrierMeta(i, &entries[i], carrierByC, prevOf)
	}

	adj := make([][]int, n)
	indeg := make([]int, n)
	edgeAdded := make(map[[2]int]bool, n*2)
	addEdge := func(parent, child int) {
		if parent == child || parent < 0 || child < 0 {
			return
		}
		k := [2]int{parent, child}
		if edgeAdded[k] {
			return
		}
		edgeAdded[k] = true
		adj[parent] = append(adj[parent], child)
		indeg[child]++
	}

	for i := range entries {
		addInputParentEdges(i, entries[i].tx, txIdx, addEdge)
		if prevC, ok := prevOf[i]; ok {
			if pIdx, found := carrierByC[prevC]; found {
				addEdge(pIdx, i)
			}
		}
	}
	return adj, indeg
}

func indexBfingerCarrierMeta(idx int, entry *gaspBatchEntry, carrierByC map[[32]byte]int, prevOf map[int][32]byte) {
	if entry.tx == nil {
		return
	}
	rec, carrierC, err := bstack.DecodeBfingerCarrierTx(entry.tx)
	if err != nil || rec == nil {
		return
	}
	entry.seq = rec.Seq
	carrierByC[carrierC] = idx
	var zero32 [32]byte
	if rec.Prev != zero32 {
		prevOf[idx] = rec.Prev
	}
}

func addInputParentEdges(childIdx int, tx *transaction.Transaction, txIdx map[chainhash.Hash]int, addEdge func(int, int)) {
	if tx == nil {
		return
	}
	for _, in := range tx.Inputs {
		if in == nil || in.SourceTXID == nil {
			continue
		}
		if pIdx, ok := txIdx[*in.SourceTXID]; ok {
			addEdge(pIdx, childIdx)
		}
	}
}

func gaspEntryLess(entries []gaspBatchEntry, a, b int) bool {
	ea, eb := entries[a], entries[b]
	if ea.seq > 0 && eb.seq > 0 && ea.seq != eb.seq {
		return ea.seq < eb.seq
	}
	if ea.score != eb.score {
		return ea.score < eb.score
	}
	return ea.origIdx < eb.origIdx
}

func topoSortGASPBatch(entries []gaspBatchEntry, adj [][]int, indeg []int) []gaspBatchEntry {
	n := len(entries)
	sortReady := func(ids []int) {
		sort.Slice(ids, func(i, j int) bool { return gaspEntryLess(entries, ids[i], ids[j]) })
	}
	ready := make([]int, 0, n)
	for i := range n {
		if indeg[i] == 0 {
			ready = append(ready, i)
		}
	}
	sortReady(ready)

	out := make([]gaspBatchEntry, 0, n)
	emitted := make([]bool, n)
	for len(ready) > 0 {
		cur := ready[0]
		ready = ready[1:]
		emitted[cur] = true
		out = append(out, entries[cur])
		for _, nxt := range adj[cur] {
			indeg[nxt]--
			if indeg[nxt] == 0 {
				ready = append(ready, nxt)
				sortReady(ready)
			}
		}
	}
	if len(out) < n {
		var rem []int
		for i := range n {
			if !emitted[i] {
				rem = append(rem, i)
			}
		}
		sortReady(rem)
		for _, idx := range rem {
			out = append(out, entries[idx])
		}
	}
	return out
}
