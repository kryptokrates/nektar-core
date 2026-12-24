package abox

import (
	"bytes"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
)

func TestPerTierABoxIndexNonMembershipEpochRangeAndZeroCrossTierLeakage(t *testing.T) {
	// Populate L0 (public/safety prohibitions), L25 (standard), and L80 (restricted secret).
	l0Entries := []ABoxEntry{
		{
			Predicate: "revoked",
			OrderKey:  BuildABoxOrderKey("revoked", `"agent-bad"`),
			Atom:      `revoked("agent-bad")`,
			FactHDP:   core.ToHex(core.DSHA256([]byte("hdp-rev-bad"))),
		},
		{
			Predicate: "asserted_fact",
			OrderKey:  BuildRevisionOrderKey("asserted_fact", "tx_limit:eur", 9, "5000"),
			Atom:      `asserted_fact("tx_limit:eur", 5000, 9)`,
			FactHDP:   core.ToHex(core.DSHA256([]byte("hdp-lim-9"))),
		},
		{
			Predicate: "asserted_fact",
			OrderKey:  BuildRevisionOrderKey("asserted_fact", "tx_limit:eur", 10, "2000"),
			Atom:      `asserted_fact("tx_limit:eur", 2000, 10)`,
			FactHDP:   core.ToHex(core.DSHA256([]byte("hdp-lim-10"))),
		},
	}
	l25Entries := []ABoxEntry{
		{
			Predicate: "entity_role",
			OrderKey:  BuildABoxOrderKey("entity_role", `"alice"`, `"approver"`),
			Atom:      `entity_role("alice", "approver")`,
			FactHDP:   core.ToHex(core.DSHA256([]byte("hdp-role-alice"))),
		},
	}
	l80Entries := []ABoxEntry{
		{
			Predicate: "secret_override",
			OrderKey:  BuildABoxOrderKey("secret_override", `"top-secret-key"`),
			Atom:      `secret_override("top-secret-key")`,
			FactHDP:   core.ToHex(core.DSHA256([]byte("hdp-secret-80"))),
		},
	}

	shardIdx, err := BuildShardABoxIndex(map[int][]ABoxEntry{
		0:  l0Entries,
		25: l25Entries,
		80: l80Entries,
	})
	if err != nil {
		t.Fatalf("BuildShardABoxIndex: %v", err)
	}
	topRoot := shardIdx.TopRootHex()

	// 1. L0 and L25 tier inclusion proofs verify against TopRoot with ZERO L80 exposure.
	for _, tier := range []int{0, 25} {
		tip, tErr := shardIdx.ProveTierInclusion(tier)
		if tErr != nil {
			t.Fatalf("ProveTierInclusion(%d): %v", tier, tErr)
		}
		if vErr := VerifyABoxTierInclusion(tip, topRoot); vErr != nil {
			t.Fatalf("VerifyABoxTierInclusion(%d): %v", tier, vErr)
		}
	}

	// 2. Numeric big-endian Epoch ordering: epoch 9 MUST sort before epoch 10 (never ASCII "10" < "9")!
	l0 := shardIdx.Tiers[0]
	k9 := BuildRevisionOrderKey("asserted_fact", "tx_limit:eur", 9, "5000")
	k10 := BuildRevisionOrderKey("asserted_fact", "tx_limit:eur", 10, "2000")
	if bytes.Compare(k9, k10) >= 0 {
		t.Fatalf("expected big-endian epoch 9 < epoch 10")
	}

	// 3. ProveNoNewerEpoch MUST FAIL for epoch=9 (because epoch=10 exists!) and SUCCEED for epoch=10!
	if _, err := l0.ProveNoNewerEpoch("asserted_fact", "tx_limit:eur", 9, true); err == nil {
		t.Fatal("SECURITY FAILURE: ProveNoNewerEpoch succeeded for superseded epoch 9!")
	}
	ep10Proof, err := l0.ProveNoNewerEpoch("asserted_fact", "tx_limit:eur", 10, true)
	if err != nil {
		t.Fatalf("ProveNoNewerEpoch(10): %v", err)
	}
	if err := VerifyNoNewerEpochProof(ep10Proof, l0.Commitment().TierRootHex); err != nil {
		t.Fatalf("VerifyNoNewerEpochProof(10) failed: %v", err)
	}
	// Adversarial forge: attempt to reuse epoch=10 proof claiming epoch=9 has no newer revision!
	forgedEp9 := *ep10Proof
	forgedEp9.Epoch = 9
	forgedEp9.MinForbiddenEpoch = 10
	if err := VerifyNoNewerEpochProof(&forgedEp9, l0.Commitment().TierRootHex); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyNoNewerEpochProof accepted forged proof for superseded epoch 9!")
	}

	// 4. Non-membership proof for !revoked("agent-1") succeeds and NEVER leaks L80 entries.
	nonMem, err := l0.ProveNonMembership(BuildABoxOrderKey("revoked", `"agent-1"`))
	if err != nil {
		t.Fatalf("ProveNonMembership(agent-1): %v", err)
	}
	if err := VerifyABoxNonMembershipProof(nonMem, l0.Commitment().TierRootHex); err != nil {
		t.Fatalf("VerifyABoxNonMembershipProof(agent-1): %v", err)
	}
	if (nonMem.Left != nil && nonMem.Left.Entry.Tier == 80) || (nonMem.Right != nil && nonMem.Right.Entry.Tier == 80) {
		t.Fatal("PRIVACY FAILURE: L80 neighbor leaked into L0 non-membership proof!")
	}
	// Adversarial forge: cannot prove non-membership for present revoked("agent-bad")!
	if _, err := l0.ProveNonMembership(BuildABoxOrderKey("revoked", `"agent-bad"`)); err == nil {
		t.Fatal("SECURITY FAILURE: ProveNonMembership succeeded for present revoked agent!")
	}
	forgedNonMem := *nonMem
	forgedNonMem.TargetOrderKey = BuildABoxOrderKey("revoked", `"agent-bad"`)
	if err := VerifyABoxNonMembershipProof(&forgedNonMem, l0.Commitment().TierRootHex); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyABoxNonMembershipProof accepted forged target for present revoked agent!")
	}

	// 5. Predicate-partition completeness proof prevents omitting ANY revoked/1 fact!
	partProof, err := l0.ProvePredicatePartition("revoked")
	if err != nil {
		t.Fatalf("ProvePredicatePartition(revoked): %v", err)
	}
	if err := VerifyPredicatePartitionProof(partProof, l0.Commitment().TierRootHex); err != nil {
		t.Fatalf("VerifyPredicatePartitionProof(revoked): %v", err)
	}
	// Adversarial omission: dishonest prover drops revoked("agent-bad") from Entries!
	omittedPart := *partProof
	omittedPart.Entries = nil
	if err := VerifyPredicatePartitionProof(&omittedPart, l0.Commitment().TierRootHex); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyPredicatePartitionProof accepted omitted revoked/1 fact!")
	}
	// Absent predicate proof ("retracted_key" has 0 entries in L0) verifies cleanly!
	absProof, err := l0.ProvePredicatePartition("retracted_key")
	if err != nil || !absProof.Absent {
		t.Fatalf("ProvePredicatePartition(retracted_key): err=%v proof=%+v", err, absProof)
	}
	if err := VerifyPredicatePartitionProof(absProof, l0.Commitment().TierRootHex); err != nil {
		t.Fatalf("VerifyPredicatePartitionProof(retracted_key): %v", err)
	}
}
