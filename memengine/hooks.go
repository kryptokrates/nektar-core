package memengine

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
)

// ComputeJointPolicyHash aliases archive.ComputeJointPolicyHash.
var ComputeJointPolicyHash = verifycore.ComputeJointPolicyHash

// ErrHolderMismatch indicates a sealed KeyRing or proof credential was bound to a different holder pubkey.
var ErrHolderMismatch = errors.New("ERR_HOLDER_MISMATCH: BRC-104 caller identity does not match KeyRing.Scope.PrincipalPubHex")

// ClassAdjudicationCheckpoint marks an adjudication checkpoint record stored inside a shard.
const ClassAdjudicationCheckpoint = "adjudication_checkpoint"

// CombinedPolicyCommitmentHash returns the active combined policy commitment hash.
func (s *Service) CombinedPolicyCommitmentHash() string {
	return s.combinedPolicyCommitmentHash()
}

// AuthorizeSell evaluates Action="sell" enforcing resource.Distilled == true and blocking private
// code-*/repo-* shards unless explicit operator allowRawOverride is supplied.
func (s *Service) AuthorizeSell(principal policy.Principal, resource policy.Resource, allowRawOverride bool) (policy.Decision, error) {
	if !allowRawOverride {
		sh := strings.ToLower(strings.TrimSpace(resource.Shard))
		if strings.HasPrefix(sh, "code-") || strings.HasPrefix(sh, "repo-") {
			return policy.Decision{Allow: false, Reasons: []string{"private-code-shard-sell-forbidden"}}, nil
		}
		if !resource.Distilled {
			return policy.Decision{Allow: false, Reasons: []string{"undistilled-fragment-sell-forbidden"}}, nil
		}
	}
	ctxAttrs := map[string]string{"allowRawOverride": strconv.FormatBool(allowRawOverride)}
	return s.AuthorizeActionWithContext(principal, "sell", resource, ctxAttrs)
}

func (s *Service) matchesCommittedPolicyHash(committedHash, candidateHash string) bool {
	if h := s.currentHooks(); h.MatchesCommittedPolicyHash != nil {
		return h.MatchesCommittedPolicyHash(committedHash, candidateHash)
	}
	c1 := strings.ToLower(strings.TrimSpace(committedHash))
	c2 := strings.ToLower(strings.TrimSpace(candidateHash))
	if c1 == "" || c2 == "" {
		return false
	}
	if c1 == c2 {
		return true
	}
	if strings.EqualFold(s.combinedPolicyCommitmentHash(), c2) {
		return true
	}
	return false
}

func defaultExtractRuleHashesFromData(_ reasoning.FragmentRef, data []byte) (map[string]bool, string) {
	hset := make(map[string]bool)
	var ax struct {
		CompiledRule  string   `json:"compiledRule"`
		CompiledRules []string `json:"compiledRules"`
		RuleText      string   `json:"ruleText"`
	}
	if json.Unmarshal(data, &ax) != nil {
		return hset, ""
	}
	for _, rt := range append(ax.CompiledRules, ax.CompiledRule, ax.RuleText) {
		if strings.TrimSpace(rt) != "" {
			hset[reasoning.ComputeRuleHash(rt)] = true
		}
	}
	return hset, ""
}

// VerifiedFactInfo holds the verified plaintext and HDP of a cited fragment during grounding/verification.
type VerifiedFactInfo struct {
	Text string
	HDP  string
}

// Hooks allows downstream hosts (nektar Robot Judge or nektar-memory) to extend memengine
// with domain-specific authorization, formal Datalog entailment, secondary indexing, or
// anchor holds without duplicating core storage, encryption, Git-DAG, or BSV SPV code.
type Hooks struct {
	Authorize                func(principal policy.Principal, action string, resource policy.Resource, contextAttrs map[string]string) (policy.Decision, error)
	PolicyCommitmentHash     func() string
	PolicyDAGRoot            func() string
	CommittedRules           func() []reasoning.CommittedRule
	CheckRememberConsistency func(ctx context.Context, in RememberInput, resolvedRefines []core.RefinementEdge) error
	AfterRemember            func(ctx context.Context, rec store.FragmentRecord, plaintext []byte)
	SanitizeForEntailment    func(raw string, quarantineLogicalFacts bool) string
	AppendConsensusTime      func(ref reasoning.FragmentRef, blockHeight, consensusUnix int64, text string) string
	Entail                   reasoning.EntailFunc
	CheckCitationConsistency func(refs []reasoning.FragmentRef, fetchedTexts map[reasoning.FragmentRef]string, rules []reasoning.CommittedRule) error
	VerifyDerivations          func(ctx context.Context, rcp *reasoning.Receipt, facts map[reasoning.FragmentRef]VerifiedFactInfo, ruleHashes map[reasoning.FragmentRef]map[string]bool, maxBlockHeight int64, principal policy.Principal) (int, error)
	ExtractRuleHashes          func(ref reasoning.FragmentRef, data []byte) (map[string]bool, string)
	MatchesCommittedPolicyHash func(committedHash, candidateHash string) bool
	RecordGroundedDecision     func(ctx context.Context, rcp *reasoning.Receipt, refs []reasoning.FragmentRef, autoAnchor bool) string
}

// SetHooks installs optional host extension hooks on Service.
func (s *Service) SetHooks(h Hooks) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.hooks = h
	s.mu.Unlock()
}

func (s *Service) currentHooks() Hooks {
	if s == nil {
		return Hooks{}
	}
	s.mu.RLock()
	h := s.hooks
	s.mu.RUnlock()
	return h
}

// DefaultAuthorizeAction performs clearance-level and owner authorization using guard.Principal
// when no custom PolicyDAG authorizer hook is installed.
func DefaultAuthorizeAction(principal policy.Principal, action string, resource policy.Resource) (policy.Decision, error) {
	if principal.Level >= 100 && (strings.EqualFold(principal.ID, "owner") || strings.EqualFold(principal.Type, "Operator")) {
		return policy.Decision{Allow: true}, nil
	}
	if principal.Level < resource.Level {
		return policy.Decision{Allow: false, Reasons: []string{"insufficient_clearance"}}, nil
	}
	return policy.Decision{Allow: true}, nil
}
