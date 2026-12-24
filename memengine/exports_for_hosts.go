package memengine

import (
	"context"
	"encoding/hex"
	"strings"

	"github.com/bsv-blockchain/go-sdk/transaction"

	verifycore "github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/contracts"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memrepo"
	reasoning "github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
)

// LockShard acquires the per-shard mutex and returns its unlock function.
func (s *Service) LockShard(shard string) func() { return s.lockShard(shard) }

// SetPolicyMetadata updates the cached policy commitment metadata and __policies__ fragment ref.
func (s *Service) SetPolicyMetadata(text string, pc *policy.PolicyCommitment, ref *reasoning.FragmentRef) {
	s.mu.Lock()
	s.policyText = text
	s.policyCommit = pc
	s.policyRef = ref
	s.mu.Unlock()
}

// SetOntologyMetadata updates the cached committed rules and OntologyHead digest.
func (s *Service) SetOntologyMetadata(committed []reasoning.CommittedRule, head string) {
	s.mu.Lock()
	s.committedRules = append([]reasoning.CommittedRule(nil), committed...)
	rules := make([]string, 0, len(committed))
	for _, cr := range committed {
		rules = append(rules, cr.RuleText)
	}
	s.rules = rules
	s.ontologyHead = head
	s.mu.Unlock()
}

// VerifyBaseURL returns the configured receipt verification portal base URL.
func (s *Service) VerifyBaseURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.verifyBaseURL
}

// ModelIdentity returns the configured declared ModelIdentity.
func (s *Service) ModelIdentity() reasoning.ModelIdentity {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.modelID
}

// UnattendedMode reports whether unattended fail-closed mode is active.
func (s *Service) UnattendedMode() bool {
	if s == nil {
		return false
	}
	return s.unattendedMode
}

// OwnerPrincipal returns the local node operator principal (Level 100).
func OwnerPrincipal() policy.Principal { return ownerPrincipal() }

// IsOperatorPrincipal reports whether p holds full local operator clearance.
func IsOperatorPrincipal(p policy.Principal) bool { return isOperatorPrincipal(p) }

// OpenPlaintextOpts configures authorized local fragment decryption for host extensions.
type OpenPlaintextOpts struct {
	Principal       policy.Principal
	CallerPub       string
	Clearance       *lattice.Clearance
	KeyRing         *lattice.KeyRing
	DisallowBorg    bool
	DisallowPrivate bool
}

// OpenFragmentPlaintext decrypts/opens a stored fragment record under opts.
func (s *Service) OpenFragmentPlaintext(ctx context.Context, r store.FragmentRecord, opts OpenPlaintextOpts) ([]byte, bool) {
	return s.openFragmentPlaintext(ctx, r, openPlaintextOpts{
		principal:       opts.Principal,
		callerPub:       opts.CallerPub,
		clearance:       opts.Clearance,
		keyRing:         opts.KeyRing,
		disallowBorg:    opts.DisallowBorg,
		disallowPrivate: opts.DisallowPrivate,
	})
}

// OpenBlobPlaintext decrypts/opens a Git BlobObject under opts (respecting CLKA/Borg clearance).
func (s *Service) OpenBlobPlaintext(ctx context.Context, b memrepo.BlobObject, opts OpenPlaintextOpts) ([]byte, bool) {
	return s.openBlobPlaintext(ctx, b, openPlaintextOpts{
		principal:       opts.Principal,
		callerPub:       opts.CallerPub,
		clearance:       opts.Clearance,
		keyRing:         opts.KeyRing,
		disallowBorg:    opts.DisallowBorg,
		disallowPrivate: opts.DisallowPrivate,
	})
}

// LoadFragmentRefines returns the persisted Knowledge DAG refinement edges for (shard, seq).
func (s *Service) LoadFragmentRefines(shard string, seq int64) []core.RefinementEdge {
	refines, err := s.loadFragmentRefines(shard, seq)
	if err != nil {
		return nil
	}
	return refines
}

// AuthorizeRecallRecord evaluates read authorization for a recalled fragment.
func (s *Service) AuthorizeRecallRecord(polText string, principal policy.Principal, action string, r store.FragmentRecord) bool {
	return s.authorizeRecallRecord(polText, principal, action, r)
}

// VerifyRecallRecordSPV verifies SPV settlement on a recalled fragment record.
func (s *Service) VerifyRecallRecordSPV(ctx context.Context, r store.FragmentRecord, allowUnanchored bool) bool {
	if r.BatchN < 0 {
		return allowUnanchored
	}
	_, vr, _, err := s.proveWithMemo(ctx, r.Shard, r.Seq, ownerPrincipal(), nil)
	if err != nil || vr == nil {
		return false
	}
	if vr.OK && vr.Settled {
		return true
	}
	return allowUnanchored && vr.Reason == "Unsettled"
}

// ProveWithMemo builds and verifies a ProofBundle reusing an optional AnchorBatchMemo.
func (s *Service) ProveWithMemo(ctx context.Context, shard string, seq int64, principal policy.Principal, memo *contracts.AnchorBatchMemo) (*contracts.ProofBundle, *contracts.VerifyResult, *contracts.AnchorBatchMemo, error) {
	return s.proveWithMemo(ctx, shard, seq, principal, memo)
}

// BuildSponsoredCompositeProofForFragment builds a CompositeNotarizationProof if rec was anchored via sponsored Hub.
func (s *Service) BuildSponsoredCompositeProofForFragment(rec store.FragmentRecord) (*verifycore.CompositeNotarizationProof, bool) {
	return s.buildSponsoredCompositeProofForFragment(rec)
}

// VerifyCompositeProofLocal verifies a CompositeNotarizationProof against the local chain port.
func (s *Service) VerifyCompositeProofLocal(ctx context.Context, cnp *verifycore.CompositeNotarizationProof) (string, error) {
	return s.verifyCompositeProofLocal(ctx, cnp)
}

// ResolveFragmentConsensusTime returns (blockHeight, consensusUnix) for an anchored batch.
func (s *Service) ResolveFragmentConsensusTime(shard string, batchN int64) (int64, int64) {
	return s.resolveFragmentConsensusTime(shard, batchN)
}

// ResolveAnchorOwnerPKH returns the 20-byte owner public key hash for on-chain NektarAnchor UTXOs.
func (s *Service) ResolveAnchorOwnerPKH(ctx context.Context) []byte {
	return s.resolveAnchorOwnerPKH(ctx)
}

// FinalizeAnchorBEEF completes SPV enrichment on a broadcast anchor transaction.
func (s *Service) FinalizeAnchorBEEF(ctx context.Context, txid string, rawBeef []byte, tx *transaction.Transaction) ([]byte, bool, int64, error) {
	return s.finalizeAnchorBEEF(ctx, txid, rawBeef, tx)
}

// SignAndCommitReceipt signs rcp with the node wallet and commits it into __receipts__.
func (s *Service) SignAndCommitReceipt(ctx context.Context, rcp *reasoning.Receipt, refs []reasoning.FragmentRef, autoAnchor bool, quorumSign func(signDigest []byte) (*core.QuorumAttestation, error)) (string, string, string, error) {
	return s.signAndCommitReceipt(ctx, rcp, refs, autoAnchor, quorumSign)
}

// LogAccessEvent records a local access event to the __access__ audit log when enabled.
func (s *Service) LogAccessEvent(ctx context.Context, op, shard string, seq int64, principal policy.Principal, allowed bool) {
	s.logAccessEvent(ctx, op, shard, seq, principal, allowed)
}

// PublishWalletEvent publishes a wallet/vault event onto the EventBus.
func (s *Service) PublishWalletEvent(kind string, payload map[string]any) {
	if s == nil {
		return
	}
	if b := s.EventBus(); b != nil {
		b.Publish("wallet", kind, payload)
	}
}

// VerifyStoredFragmentLeaf verifies the stored Dual-Class leaf hash for fragment f.
func VerifyStoredFragmentLeaf(f store.FragmentRecord) bool {
	return verifyStoredFragmentLeaf(f)
}

// StrictStoredFragmentHDPValid checks HDP preimage integrity on a plaintext stored fragment.
func StrictStoredFragmentHDPValid(f store.FragmentRecord) bool {
	return strictStoredFragmentHDPValid(f)
}

// FormatVerifyURL formats the fragment-preserving verification link for a nektarr1.* receipt token.
func FormatVerifyURL(baseURL, token string) string {
	return formatVerifyURL(baseURL, token)
}

// PreparedRemember wraps a prepared Remember transaction for atomic host-extended commits (e.g. LawBook).
type PreparedRemember = preparedRememberItem

// RememberTxOutcome wraps the persisted outcome of a Remember transaction.
type RememberTxOutcome = rememberTxOutcome

// PrepareRememberItem prepares encryption, HDP, MPE, and Git blob metadata prior to shard-locked persistence.
func (s *Service) PrepareRememberItem(ctx context.Context, in RememberInput) (*PreparedRemember, error) {
	return s.prepareRememberItem(ctx, in)
}

// PersistRememberTx executes the atomic SQLite + Git-DAG transaction for prep inside rtx (caller must hold LockShard).
func (s *Service) PersistRememberTx(ctx context.Context, rtx *store.RepoTx, prep *PreparedRemember) (RememberTxOutcome, error) {
	return s.persistRememberTx(ctx, rtx, prep.txParams)
}

// FinalizeRememberOutcome fires notifications, hooks, and optional anchoring after PersistRememberTx.
func (s *Service) FinalizeRememberOutcome(ctx context.Context, prep *PreparedRemember, out RememberTxOutcome, skipAnchor bool) (*RememberResult, error) {
	return s.finalizeRememberOutcome(ctx, prep, out, skipAnchor, false)
}

// DecodeHex32 decodes a 64-hex string to 32 bytes (or nil if invalid).
func DecodeHex32(s string) []byte {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return nil
	}
	return b
}

// LoadAndCheckReceiptEnvelope resolves a nektarr1.* token or 64-hex receipt hash and verifies its signature & envelope.
func (s *Service) LoadAndCheckReceiptEnvelope(tokenOrHash string) (*store.ReceiptRecord, *reasoning.Receipt, *ReceiptVerification) {
	return s.loadAndCheckReceiptEnvelope(tokenOrHash)
}

// CollectDerivationRuleRefs recursively collects distinct rule FragmentRefs referenced by a DerivationStep.
func CollectDerivationRuleRefs(step *reasoning.DerivationStep, seen map[reasoning.FragmentRef]bool, out *[]reasoning.FragmentRef) {
	collectDerivationRuleRefs(step, seen, out)
}

// IsInsufficientFundsAnchorErr reports whether err indicates an unfunded wallet during anchor/deploy funding.
func IsInsufficientFundsAnchorErr(err error) bool {
	return isInsufficientFundsAnchorErr(err)
}
