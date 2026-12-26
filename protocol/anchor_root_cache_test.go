package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func syntheticLeafHex(tag string) string {
	sum := sha256.Sum256([]byte(tag))
	return hex.EncodeToString(sum[:])
}

func TestAnchorRootMemoIncrementalSupersessionParity(t *testing.T) {
	var memo AnchorRootMemo
	frags := []SupersessionFragInput{
		{Shard: "notes", Seq: 1, Leaf: syntheticLeafHex("leaf-1")},
		{Shard: "notes", Seq: 2, Leaf: syntheticLeafHex("leaf-2"), Supersedes: 1},
	}
	got1 := memo.ResolveSupersessionRoot("notes", frags)
	tree1, _ := BuildSupersessionSMT("notes", frags, -1)
	if got1 != tree1.RootHex() {
		t.Fatalf("initial root mismatch: got %s want %s", got1, tree1.RootHex())
	}

	// Incremental delta append (Seq 3 superseding Seq 2, Seq 4 standalone).
	frags = append(frags,
		SupersessionFragInput{Shard: "notes", Seq: 3, Leaf: syntheticLeafHex("leaf-3"), Supersedes: 2},
		SupersessionFragInput{Shard: "notes", Seq: 4, Leaf: syntheticLeafHex("leaf-4")},
	)
	got2 := memo.ResolveSupersessionRoot("notes", frags)
	tree2, _ := BuildSupersessionSMT("notes", frags, -1)
	if got2 != tree2.RootHex() {
		t.Fatalf("incremental append root mismatch: got %s want %s", got2, tree2.RootHex())
	}

	// Retroactive Forgotten mutation on historical Seq 4 MUST invalidate prefix and rebuild cleanly!
	frags[3].Forgotten = true
	got3 := memo.ResolveSupersessionRoot("notes", frags)
	tree3, _ := BuildSupersessionSMT("notes", frags, -1)
	if got3 != tree3.RootHex() {
		t.Fatalf("retroactive forgotten root mismatch: got %s want %s", got3, tree3.RootHex())
	}
}
