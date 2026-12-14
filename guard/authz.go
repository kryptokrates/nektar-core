package guard

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
)

// Principal identifies an agent or operator requesting access to a Memory resource.
type Principal struct {
	Type  string `json:"type"` // Agent | User | Operator
	ID    string `json:"id"`
	Level int64  `json:"level"`
}

// Resource identifies a Memory fragment or shard subject to authorization.
type Resource struct {
	Type      string `json:"type"` // Fragment
	ID        string `json:"id"`
	Level     int64  `json:"level"`
	Shard     string `json:"shard"`
	Class     string `json:"class"`
	Distilled bool   `json:"distilled,omitempty"`
}

// PolicyCommitment commits canonically sorted policy rules under their hash.
type PolicyCommitment struct {
	Name string `json:"name"`
	Text string `json:"text"`
	Hash string `json:"hash"`
}

// Decision reports the fail-closed outcome of authorization.
type Decision struct {
	Allow   bool     `json:"allow"`
	Reasons []string `json:"reasons,omitempty"`
}

// DecisionReceipt binds an authorization decision to a LightBSV `bcommon/authz` `azr\x01` signature.
type DecisionReceipt struct {
	Request        string `json:"request"`
	PrincipalType  string `json:"principalType,omitempty"`
	PrincipalID    string `json:"principalId,omitempty"`
	Action         string `json:"action,omitempty"`
	ResourceType   string `json:"resourceType,omitempty"`
	ResourceShard  string `json:"resourceShard,omitempty"`
	ResourceID     string `json:"resourceId,omitempty"`
	PolicySetHash  string `json:"policySetHash"`
	Decision       string `json:"decision"` // Allow | Deny
	Time           int64  `json:"time"`
	IssuerPub      string `json:"issuerPub,omitempty"`
	Signature      string `json:"signature,omitempty"`
	AuthzRecordHex string `json:"authzRecordHex,omitempty"` // canonical LightBSV bcommon/authz `azr\x01` CBOR
}

// ParsePolicyDAGText splits newline-delimited Horn clauses (ignoring blank lines and # / // comments).
func ParsePolicyDAGText(text string) ([]string, error) {
	var rules []string
	for line := range strings.SplitSeq(text, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") {
			continue
		}
		rules = append(rules, s)
	}
	if len(rules) == 0 {
		return nil, errors.New("policy: PolicyDAG text contains no Mangle rules")
	}
	return rules, nil
}

// MakeReceipt binds an authorization decision to an anchored PolicyCommitment with
// unambiguous structured principal/action/resource fields.
func MakeReceipt(principal Principal, action string, resource Resource, pc *PolicyCommitment, allow bool) DecisionReceipt {
	dec := "Deny"
	if allow {
		dec = "Allow"
	}
	pType := principal.Type
	if pType == "" {
		pType = "Agent"
	}
	rType := resource.Type
	if rType == "" {
		rType = "Fragment"
	}
	hash := ""
	if pc != nil {
		hash = pc.Hash
	}
	return DecisionReceipt{
		Request:       fmt.Sprintf(`%s::"%s"::%s::"%s/%s"`, pType, principal.ID, action, resource.Shard, resource.ID),
		PrincipalType: pType,
		PrincipalID:   principal.ID,
		Action:        action,
		ResourceType:  rType,
		ResourceShard: resource.Shard,
		ResourceID:    resource.ID,
		PolicySetHash: hash,
		Decision:      dec,
		Time:          time.Now().Unix(),
	}
}

// DecisionReceiptDigest computes the domain-separated, length-framed digest over a DecisionReceipt's structured fields.
func DecisionReceiptDigest(dr DecisionReceipt) []byte {
	return core.DSHA256(core.Concat(
		[]byte("nektar:policy-decision:v2"),
		core.Field([]byte(dr.PrincipalType)),
		core.Field([]byte(dr.PrincipalID)),
		core.Field([]byte(dr.Action)),
		core.Field([]byte(dr.ResourceType)),
		core.Field([]byte(dr.ResourceShard)),
		core.Field([]byte(dr.ResourceID)),
		core.Field([]byte(dr.PolicySetHash)),
		core.Field([]byte(dr.Decision)),
		core.U64LE(uint64(max(dr.Time, 0))), //nolint:gosec // G115: clamped non-negative unix timestamp
	))
}
