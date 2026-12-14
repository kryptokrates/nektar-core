package core_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kryptokrates/nektar-core/core"
)

func TestABoxPrefixSliceProof_5000RowsZeroCrossEntityLeakageAndAntiForgery(t *testing.T) {
	// Build a 5,000-row operational ABox across 100 agents ("agent-000" .. "agent-099"), 50 events each.
	const numAgents = 100
	const eventsPerAgent = 50
	entries := make([]core.ABoxEntry, 0, numAgents*eventsPerAgent)
	for a := range numAgents {
		agentArg := fmt.Sprintf(`"agent-%03d"`, a)
		for e := range eventsPerAgent {
			curr := `"eur"`
			if e >= 30 {
				curr = `"usd"`
			}
			amt := fmt.Sprintf("%d", (e+1)*100)
			atom := fmt.Sprintf(`spend_event(%s, %s, %s)`, agentArg, curr, amt)
			entries = append(entries, core.ABoxEntry{
				Tier:      25,
				Predicate: "spend_event",
				OrderKey:  core.BuildABoxOrderKey("spend_event", agentArg, curr, amt),
				Atom:      atom,
			})
		}
	}

	shardIdx, err := core.BuildShardABoxIndex(map[int][]core.ABoxEntry{
		0:  {},
		25: entries,
	})
	require.NoError(t, err)
	topRoot := shardIdx.TopRootHex()

	// 1. Prove full entity slice for "agent-042" across all tiers.
	proofs, err := shardIdx.ProveAllTiersPrefixSlice("spend_event", `"agent-042"`)
	require.NoError(t, err)
	require.Len(t, proofs, 2)

	// Tier 0 is empty -> EntityAbsent; Tier 25 has exact 50 entries for agent-042.
	require.True(t, proofs[0].EntityAbsent)
	require.False(t, proofs[1].EntityAbsent)
	require.Len(t, proofs[1].Entries, eventsPerAgent)

	for i := range proofs {
		require.NoError(t, core.VerifyABoxPrefixSliceProof(&proofs[i], topRoot))
	}

	// Verify ZERO cross-entity leakage: serialized JSON must contain ZERO other agent identifiers!
	rawJSON, err := json.Marshal(proofs)
	require.NoError(t, err)
	jsonStr := string(rawJSON)
	for a := range numAgents {
		if a == 42 {
			continue
		}
		otherID := fmt.Sprintf("agent-%03d", a)
		require.False(t, strings.Contains(jsonStr, otherID), "cross-entity leakage of %s in ABoxPrefixSliceProof!", otherID)
	}

	// 2. Prove absent entity ("agent-999") -> O(log M) size & zero entity ID leakage!
	absentProofs, err := shardIdx.ProveAllTiersPrefixSlice("spend_event", `"agent-999"`)
	require.NoError(t, err)
	for i := range absentProofs {
		require.True(t, absentProofs[i].EntityAbsent)
		require.Empty(t, absentProofs[i].Entries)
		require.NoError(t, core.VerifyABoxPrefixSliceProof(&absentProofs[i], topRoot))
	}
	absentJSON, err := json.Marshal(absentProofs)
	require.NoError(t, err)
	for a := range numAgents {
		require.False(t, strings.Contains(string(absentJSON), fmt.Sprintf("agent-%03d", a)))
	}

	// 3. Prove multi-arg sub-prefix ("spend_event", "agent-042", "eur") -> exact 30 EUR rows (and 0 CHF rows).
	eurProofs, err := shardIdx.ProveAllTiersPrefixSlice("spend_event", `"agent-042"`, `"eur"`)
	require.NoError(t, err)
	require.Len(t, eurProofs[1].Entries, 30)
	for i := range eurProofs {
		require.NoError(t, core.VerifyABoxPrefixSliceProof(&eurProofs[i], topRoot))
	}

	chfProofs, err := shardIdx.ProveAllTiersPrefixSlice("spend_event", `"agent-042"`, `"chf"`)
	require.NoError(t, err)
	require.False(t, chfProofs[1].EntityAbsent)
	require.Empty(t, chfProofs[1].Entries)
	for i := range chfProofs {
		require.NoError(t, core.VerifyABoxPrefixSliceProof(&chfProofs[i], topRoot))
	}

	// 4. Adversarial Forgery Checks:
	// (a) Omitting 1 row from full entity slice MUST fail!
	forgedOmit := proofs[1]
	forgedOmit.Entries = append([]core.ABoxLeafOpening(nil), proofs[1].Entries[:49]...)
	require.Error(t, core.VerifyABoxPrefixSliceProof(&forgedOmit, topRoot))

	// (b) Omitting 1 row from multi-arg sub-prefix slice (shrinking EndIdx) MUST fail rightBoundary check!
	forgedSub := eurProofs[1]
	forgedSub.Entries = append([]core.ABoxLeafOpening(nil), eurProofs[1].Entries[:29]...)
	forgedSub.EndIdx = forgedSub.StartIdx + 28
	require.Error(t, core.VerifyABoxPrefixSliceProof(&forgedSub, topRoot))

	// (c) Claiming BoundArg0 = "agent-007" with "agent-042" opening MUST fail!
	forgedArg := proofs[1]
	forgedArg.BoundArg0 = `"agent-007"`
	require.Error(t, core.VerifyABoxPrefixSliceProof(&forgedArg, topRoot))
}
