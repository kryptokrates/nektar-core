package protocol

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
)

// TagDecisionV1 domain-separates unified Decision Merkle Chain tuples T_i (Paper §13).
var TagDecisionV1 = []byte("nektar:decision:v1")

// CausalRole classifies the role r_j of an antecedent tuple or record in C(d_k) = {(T_j, r_j)}.
type CausalRole string

const (
	CausalRolePremise           CausalRole = "premise"
	CausalRoleInferenceStep     CausalRole = "inference_step"
	CausalRoleConditionalBranch CausalRole = "conditional_branch"
	CausalRoleRefines           CausalRole = "refines"
	CausalRoleDelegation        CausalRole = "delegation"
	CausalRolePolicy            CausalRole = "policy"
	CausalRoleOntology          CausalRole = "ontology"
	CausalRoleBoxExec           CausalRole = "box_exec"
	CausalRoleMarketDeal        CausalRole = "market_deal"
	CausalRolePriorDecision     CausalRole = "prior_decision"
)

// CausalLink binds an antecedent decision hash or anchored memory coordinate with its causal role (Paper §16).
type CausalLink struct {
	DecisionHash  string     `json:"decisionHash,omitempty"`
	TransitionID  string     `json:"transitionId,omitempty"`
	Ref           string     `json:"ref,omitempty"`
	Delegator     string     `json:"delegator,omitempty"`
	Role          CausalRole `json:"role"`
	ConsensusTime int64      `json:"consensusTime,omitempty"`
}

// ComputeCausalLinksDigest computes a canonical 64-hex commitment over C(d_k) = {(T_j, r_j)}
// for cryptographic binding inside AdjudicationTransition (Paper §16). Returns "" when links is empty.
func ComputeCausalLinksDigest(links []CausalLink) (string, error) {
	if len(links) == 0 {
		return "", nil
	}
	for i, cl := range links {
		if strings.TrimSpace(string(cl.Role)) == "" {
			return "", fmt.Errorf("causal link[%d]: role is required", i)
		}
	}
	raw, err := core.CanonicalJSON(links)
	if err != nil {
		return "", err
	}
	return core.ToHex(core.DSHA256(core.Concat(core.TagCausalLinksV1, raw))), nil
}

// DecisionTuple represents one verifiable agent decision T_i = (d_i, H(s_i), H(I_i), H(G_i), tau_i)
// chained into the agent's unified Decision Merkle Chain with causal role bindings C(d_i) (Paper §13).
type DecisionTuple struct {
	Seq              int64        `json:"seq"`
	Action           string       `json:"action"`                     // d_i: ground | authorize | box | market | tool
	StateHash        string       `json:"stateHash"`                  // H(s_i): 32B hex automaton/shard StateQ commitment
	InputHash        string       `json:"inputHash"`                  // H(I_i): 32B hex canonical input digest
	GraphHash        string       `json:"graphHash"`                  // H(G_i): 32B hex policy + ontology + graph commitment
	ConsensusTime    int64        `json:"consensusTime,omitempty"`    // tau_i: consensus block timestamp (0 when unmined)
	Timestamp        int64        `json:"timestamp"`                  // local issuance unix timestamp
	CausalLinks      []CausalLink `json:"causalLinks,omitempty"`      // C(d_i) = {(T_j, r_j)}
	PrevDecisionHash string       `json:"prevDecisionHash,omitempty"` // 32B hex link to T_{i-1} (64 zeros at Seq=1)
	DecisionHash     string       `json:"decisionHash"`               // 32B hex DSHA256(TagDecisionV1 || CanonicalJSON(T_i))
}

// ComputeDecisionHash computes the canonical 64-hex double-SHA-256 digest of t (ignoring t.DecisionHash).
func ComputeDecisionHash(t DecisionTuple) (string, error) {
	if strings.TrimSpace(t.Action) == "" {
		return "", errors.New("decision: action d_i is required")
	}
	if t.Seq <= 0 {
		return "", fmt.Errorf("decision: seq must be >= 1, got %d", t.Seq)
	}
	for name, val := range map[string]string{
		"stateHash": t.StateHash,
		"inputHash": t.InputHash,
		"graphHash": t.GraphHash,
	} {
		if b, err := hex.DecodeString(strings.TrimSpace(val)); err != nil || len(b) != 32 {
			return "", fmt.Errorf("decision: %s must be 64-char hex (32 bytes)", name)
		}
	}
	cp := t
	cp.DecisionHash = ""
	if cp.PrevDecisionHash == "" {
		cp.PrevDecisionHash = strings.Repeat("0", 64)
	}
	raw, err := core.CanonicalJSON(cp)
	if err != nil {
		return "", err
	}
	return core.ToHex(core.DSHA256(core.Concat(TagDecisionV1, raw))), nil
}

// FinalizeDecisionTuple normalizes PrevDecisionHash and populates DecisionHash.
func FinalizeDecisionTuple(t DecisionTuple) (DecisionTuple, error) {
	if t.PrevDecisionHash == "" {
		t.PrevDecisionHash = strings.Repeat("0", 64)
	}
	h, err := ComputeDecisionHash(t)
	if err != nil {
		return DecisionTuple{}, err
	}
	t.DecisionHash = h
	return t, nil
}

// VerifyDecisionChain verifies sequence continuity, PrevDecisionHash linkage, DecisionHash integrity,
// and causal temporal closure (antecedent ConsensusTime <= decision ConsensusTime when both > 0),
// returning the RFC 6962 Merkle root hex over all DecisionHashes.
func VerifyDecisionChain(tuples []DecisionTuple) (string, error) {
	if len(tuples) == 0 {
		return core.ToHex(core.Zero32Bytes()), nil
	}
	expectedPrev := strings.Repeat("0", 64)
	byHash := make(map[string]DecisionTuple, len(tuples))
	rawHashes := make([][]byte, 0, len(tuples))

	for i, t := range tuples {
		wantSeq := int64(i + 1)
		if t.Seq != wantSeq {
			return "", fmt.Errorf("decision[%d]: sequence gap (got %d want %d)", i, t.Seq, wantSeq)
		}
		if !strings.EqualFold(t.PrevDecisionHash, expectedPrev) {
			return "", fmt.Errorf("decision[%d] seq=%d: prevDecisionHash broken", i, t.Seq)
		}
		wantHash, err := ComputeDecisionHash(t)
		if err != nil {
			return "", fmt.Errorf("decision[%d] seq=%d: %w", i, t.Seq, err)
		}
		if !strings.EqualFold(t.DecisionHash, wantHash) {
			return "", fmt.Errorf("decision[%d] seq=%d: decisionHash mismatch", i, t.Seq)
		}
		if err := verifyDecisionCausalLinks(t, byHash); err != nil {
			return "", fmt.Errorf("decision[%d] seq=%d: %w", i, t.Seq, err)
		}
		normH := strings.ToLower(wantHash)
		byHash[normH] = t
		hb, _ := hex.DecodeString(normH)
		rawHashes = append(rawHashes, hb)
		expectedPrev = normH
	}
	tr, err := merkle.BuildRFC9162Tree(rawHashes)
	if err != nil {
		return "", err
	}
	return tr.RootHex(), nil
}

func verifyDecisionCausalLinks(t DecisionTuple, prior map[string]DecisionTuple) error {
	for _, cl := range t.CausalLinks {
		if cl.Role == "" {
			return errors.New("causal link missing role")
		}
		if t.ConsensusTime > 0 && cl.ConsensusTime > 0 && cl.ConsensusTime > t.ConsensusTime {
			return fmt.Errorf("causal closure violated on %s: antecedent tau=%d > decision tau=%d", cl.Role, cl.ConsensusTime, t.ConsensusTime)
		}
		if cl.DecisionHash != "" {
			ant, ok := prior[strings.ToLower(strings.TrimSpace(cl.DecisionHash))]
			if !ok {
				return fmt.Errorf("causal link references unknown or future decisionHash %s", cl.DecisionHash)
			}
			if t.ConsensusTime > 0 && ant.ConsensusTime > 0 && ant.ConsensusTime > t.ConsensusTime {
				return fmt.Errorf("causal closure violated: prior decision tau=%d > decision tau=%d", ant.ConsensusTime, t.ConsensusTime)
			}
		}
	}
	return nil
}
