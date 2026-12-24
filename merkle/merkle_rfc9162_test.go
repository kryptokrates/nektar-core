package merkle

import (
	"encoding/hex"
	"fmt"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"
)

func TestRFC9162InclusionConsistencyHashAgilityAndCheckpoints(t *testing.T) {
	privA, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey A: %v", err)
	}
	privB, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey B: %v", err)
	}
	pubAHex := hex.EncodeToString(privA.PubKey().Compressed())
	pubBHex := hex.EncodeToString(privB.PubKey().Compressed())
	signA := func(d []byte) ([]byte, error) {
		s, sErr := privA.Sign(d)
		if sErr != nil {
			return nil, sErr
		}
		return s.Serialize(), nil
	}
	signB := func(d []byte) ([]byte, error) {
		s, sErr := privB.Sign(d)
		if sErr != nil {
			return nil, sErr
		}
		return s.Serialize(), nil
	}

	const maxSize = 19
	entries := make([][]byte, maxSize)
	for i := range maxSize {
		entries[i] = []byte(fmt.Sprintf("nektar-rfc9162-entry-%02d", i))
	}

	for _, alg := range []RFC9162HashAlg{RFC9162SHA256, RFC9162SHA384, RFC9162SHA512} {
		t.Run(string(alg), func(t *testing.T) {
			fullTree, bErr := BuildRFC9162TreeWithAlg(alg, entries)
			if bErr != nil {
				t.Fatalf("BuildRFC9162TreeWithAlg(%s): %v", alg, bErr)
			}

			// 1. Odd-leaf duplication immunity (CVE-2012-2459):
			t3, _ := BuildRFC9162TreeWithAlg(alg, [][]byte{entries[0], entries[1], entries[2]})
			t4Dup, _ := BuildRFC9162TreeWithAlg(alg, [][]byte{entries[0], entries[1], entries[2], entries[2]})
			if t3.RootHex() == t4Dup.RootHex() {
				t.Fatalf("CVE-2012-2459 regression under %s: 3-leaf root collided with duplicated 4-leaf root", alg)
			}

			// 2. Signed checkpoint + inclusion verification (Merklon pattern, incl. key rotation across epochs!).
			cpFull, cErr := fullTree.Checkpoint("nektar:main:shard-01", 1730000500, pubBHex, 1, signB)
			if cErr != nil {
				t.Fatalf("Checkpoint(full): %v", cErr)
			}
			for idx := range maxSize {
				ip, pErr := fullTree.ProveInclusion(uint64(idx))
				if pErr != nil {
					t.Fatalf("ProveInclusion(%d): %v", idx, pErr)
				}
				if vErr := VerifyInclusionAgainstCheckpoint(ip, *cpFull); vErr != nil {
					t.Fatalf("VerifyInclusionAgainstCheckpoint(%d): %v", idx, vErr)
				}
				forgedHash, _ := HashRFC9162LeafWithAlg(alg, []byte("forged"))
				bad := *ip
				bad.LeafHashHex = hex.EncodeToString(forgedHash)
				if VerifyInclusionAgainstCheckpoint(&bad, *cpFull) == nil {
					t.Fatalf("accepted forged leaf at idx=%d", idx)
				}
			}

			// 3. Consistency proofs across signed checkpoints (even after §19 key rotation from pubA epoch 0 -> pubB epoch 1
			// because RFC 9162 decouples LogID from the signing public key hash!).
			prefixTree, _ := BuildRFC9162TreeWithAlg(alg, entries[:7])
			cpOld, oErr := prefixTree.Checkpoint("nektar:main:shard-01", 1730000100, pubAHex, 0, signA)
			if oErr != nil {
				t.Fatalf("Checkpoint(old): %v", oErr)
			}
			cons, pErr := fullTree.ProveConsistency(7, maxSize)
			if pErr != nil {
				t.Fatalf("ProveConsistency(7 -> %d): %v", maxSize, pErr)
			}
			if vErr := VerifyConsistencyBetweenCheckpoints(cons, *cpOld, *cpFull); vErr != nil {
				t.Fatalf("VerifyConsistencyBetweenCheckpoints: %v", vErr)
			}

			// Tampered checkpoint signature or mismatched LogID MUST fail closed.
			badCP := *cpFull
			badCP.LogID = "nektar:main:other-log"
			if VerifyRFC9162Checkpoint(badCP) == nil {
				t.Fatal("VerifyRFC9162Checkpoint accepted tampered LogID")
			}
			otherCP, _ := fullTree.Checkpoint("nektar:main:other-log", 1730000500, pubBHex, 1, signB)
			if VerifyConsistencyBetweenCheckpoints(cons, *cpOld, *otherCP) == nil {
				t.Fatal("VerifyConsistencyBetweenCheckpoints accepted cross-log checkpoints")
			}
		})
	}
}

func TestBuildSuperMerkleBatchRFC9162(t *testing.T) {
	batch, err := BuildSuperMerkleBatch([]SuperBatchEntry{
		{Shard: "__receipts__", BatchN: 0, RootHex: hex.EncodeToString(core.SHA256([]byte("rcp0")))},
		{Shard: "default", BatchN: 2, RootHex: hex.EncodeToString(core.SHA256([]byte("def2")))},
		{Shard: "__policies__", BatchN: 1, RootHex: hex.EncodeToString(core.SHA256([]byte("pol1")))},
	})
	if err != nil {
		t.Fatalf("BuildSuperMerkleBatch: %v", err)
	}
	if batch.HashAlg != RFC9162SHA256 || len(batch.Entries) != 3 || batch.Entries[0].Shard != "__policies__" {
		t.Fatalf("unexpected super-batch: %+v", batch)
	}
	for k, p := range batch.Proofs {
		pCopy := p
		if err := VerifyRFC9162Inclusion(&pCopy); err != nil {
			t.Fatalf("super-batch inclusion proof %s failed: %v", k, err)
		}
	}
}
