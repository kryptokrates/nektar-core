package protocol

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/core"
)

// AdjudicationVerdict enumerates the 3 strict epistemic outcomes of the Rules.
type AdjudicationVerdict string

const (
	VerdictProven     AdjudicationVerdict = "PROVEN"
	VerdictDenied     AdjudicationVerdict = "DENIED"
	VerdictUnprovable AdjudicationVerdict = "UNPROVABLE"
)

// ValidAdjudicationVerdict reports whether v is one of PROVEN, DENIED, or UNPROVABLE.
func ValidAdjudicationVerdict(v AdjudicationVerdict) bool {
	return v == VerdictProven || v == VerdictDenied || v == VerdictUnprovable
}

// AdjudicationTransition is the unified v2 Merkle Automaton ledger record replacing the legacy
// disconnected transition chains. Every step cryptographically commits:
//
//	q_i = DSHA256(TagAdjudicationV2 || q_{i-1} || sigma_i || ABoxRoot || Psi || pi || K || H(Pi_i) || out_i || verdict)
//
// and is ECDSA-signed by the Rules node key and bound to NektarAnchor.StateHash.
type AdjudicationTransition struct {
	Version           uint64              `json:"v"`
	ID                string              `json:"id"`                          // RFC 9562 UUIDv7
	Shard             string              `json:"shard"`                       // Rules shard
	Seq               uint64              `json:"seq"`                         // strictly monotonic 1..N per shard
	QueryAtom         string              `json:"queryAtom"`                   // canonical ground Mangle query
	AtAnchor          int64               `json:"atAnchor,omitempty"`          // -1 or 0 = latest; >=0 historical anchor N
	PreStateRoot      string              `json:"preStateRoot"`                // 64-hex q_{i-1} (64 zeros at Seq=1)
	InputDigest       string              `json:"inputDigest"`                 // 64-hex sigma_i = H(query || atAnchor || ctxAttrs)
	ABoxRoot          string              `json:"aboxRoot"`                    // 64-hex per-tier ABoxIndex top root
	RulesRoot         string              `json:"rulesRoot"`                   // 64-hex Psi = TieredRulesDAG top root
	PolicyRoot        string              `json:"policyRoot"`                  // 64-hex pi = PolicyDAG v2 root
	ClearanceRoot     string              `json:"clearanceRoot"`               // 64-hex K = KeyRing scope root
	ActorPubHex       string              `json:"actorPubHex,omitempty"`       // 33-byte compressed pubkey of delegated agent (committed inside ClearanceRoot K)
	RevocationSMTRoot string              `json:"revocationSmtRoot,omitempty"` // 64-hex §19 SMT root pinned at transition time
	DerivedTier       int                 `json:"derivedTier,omitempty"`       // max(cited fact tiers, fired rule tiers)
	Verdict           AdjudicationVerdict `json:"verdict"`                     // PROVEN | DENIED | UNPROVABLE
	DerivationDigest  string              `json:"derivationDigest"`            // 64-hex H(Pi_i) (64 zeros iff UNPROVABLE)
	OutputDigest      string              `json:"outputDigest"`                // 64-hex H(verdictPayload)
	PostStateRoot     string              `json:"postStateRoot"`               // 64-hex deterministic q_i
	TimestampMS       int64               `json:"timestampMs"`                 // unix epoch milliseconds
	SignerPub         string              `json:"signerPub,omitempty"`         // 33-byte compressed secp256k1 pubkey hex
	SignatureHex      string              `json:"signatureHex,omitempty"`      // low-S DER ECDSA signature over UnsignedDigest
	AnchorBatchN      int64               `json:"anchorBatchN,omitempty"`      // post-anchor BSV batch N (>=0 when anchored)
	AnchorTxID        string              `json:"anchorTxid,omitempty"`        // post-anchor BSV NektarAnchor txid
	Detached          bool                `json:"detached,omitempty"`          // true for stateless zero-retention paid verdicts (Seq=0, PreStateRoot=64x0, never chained)
	IssuerSeq         uint64              `json:"issuerSeq,omitempty"`         // strictly monotonic 1..M node-global issuance counter across all shards
	IssuerLogRoot     string              `json:"issuerLogRoot,omitempty"`     // 64-hex rolling transparency commitment R_k preventing Stock-Scam cherry-picking
	CausalLinksDigest string              `json:"causalLinksDigest,omitempty"` // 64-hex §16 commitment over structured CausalLinks C(d_k)
	DelegationsDigest string              `json:"delegationsDigest,omitempty"` // 64-hex §16 commitment over signed multi-agent Delegation map Delta_i
}

// ComputeAdjudicationInputDigest computes deterministic sigma_i = DSHA256("nektar:adj-input:v2" || query || atAnchor || ctxAttrs).
// Nil and empty map[string]string{} normalize identically to nil ("null") so empty-context fixtures
// and JSON round-trips hash deterministically.
func ComputeAdjudicationInputDigest(queryAtom string, atAnchor int64, ctxAttrs map[string]string) (string, error) {
	return ComputeAdjudicationInputDigestWithFacts(queryAtom, atAnchor, ctxAttrs, nil)
}

// ComputeAdjudicationInputDigestWithFacts computes deterministic sigma_i = H(I_i) (Paper §16),
// preserving bit-identical output with ComputeAdjudicationInputDigest when queryFacts is empty
// and canonically committing ephemeral input_*/req_*/case_* queryFacts when non-empty.
func ComputeAdjudicationInputDigestWithFacts(queryAtom string, atAnchor int64, ctxAttrs map[string]string, queryFacts []string) (string, error) {
	if len(ctxAttrs) == 0 {
		ctxAttrs = nil
	}
	ctxRaw, err := core.CanonicalJSON(ctxAttrs)
	if err != nil {
		return "", err
	}
	var anchorBytes [8]byte
	// Encode signed int64 deterministically as two's complement uint64 little-endian.
	uAnchor := uint64(atAnchor) // #nosec G115 -- deterministic wire representation of signed int64
	copy(anchorBytes[:], core.U64LE(uAnchor))
	parts := [][]byte{
		[]byte("nektar:adj-input:v2"),
		core.Field([]byte(strings.TrimSpace(queryAtom))),
		anchorBytes[:],
		core.Field(ctxRaw),
	}
	if len(queryFacts) > 0 {
		norm := make([]string, 0, len(queryFacts))
		for _, f := range queryFacts {
			if s := strings.TrimSpace(f); s != "" {
				norm = append(norm, s)
			}
		}
		if len(norm) > 0 {
			factsRaw, fErr := core.CanonicalJSON(norm)
			if fErr != nil {
				return "", fErr
			}
			parts = append(parts, []byte("query_facts:v1"), core.Field(factsRaw))
		}
	}
	return core.ToHex(core.DSHA256(core.Concat(parts...))), nil
}

// ComputeAdjudicationPostStateRoot deterministically computes q_i from the transition's committed roots and digests.
func ComputeAdjudicationPostStateRoot(t AdjudicationTransition) (string, error) {
	fields := []struct {
		name string
		val  string
	}{
		{"preStateRoot", t.PreStateRoot},
		{"inputDigest", t.InputDigest},
		{"aboxRoot", t.ABoxRoot},
		{"rulesRoot", t.RulesRoot},
		{"policyRoot", t.PolicyRoot},
		{"clearanceRoot", t.ClearanceRoot},
		{"derivationDigest", t.DerivationDigest},
		{"outputDigest", t.OutputDigest},
	}
	parts := make([][]byte, 0, len(fields)+5)
	parts = append(parts, core.TagAdjudicationV2, core.Field([]byte(strings.TrimSpace(t.Shard))), core.U64LE(t.Seq))
	for _, f := range fields {
		if err := validateHex32Lower(f.name, f.val); err != nil {
			return "", err
		}
		raw, _ := hex.DecodeString(f.val)
		parts = append(parts, raw)
	}
	parts = append(parts, core.Field([]byte(t.Verdict)))
	if revRoot := strings.TrimSpace(t.RevocationSMTRoot); revRoot != "" {
		if err := validateHex32Lower("revocationSmtRoot", revRoot); err != nil {
			return "", err
		}
		rawRev, _ := hex.DecodeString(revRoot)
		parts = append(parts, rawRev)
	}
	if t.DerivedTier > 0 {
		parts = append(parts, core.U32LE(uint32(t.DerivedTier))) // #nosec G115 -- tier bounded [0..100]
	}
	if t.Detached {
		// Bind detached zero-retention verdicts uniquely to their RFC 9562 UUIDv7 ID so two
		// identical paid queries never collide in single-use proofgate ReplayGuards while
		// preserving bit-identical PostStateRoot hashes for all stateful transitions.
		parts = append(parts, []byte("detached:v1"), core.Field([]byte(strings.TrimSpace(t.ID))))
	}
	if causalDig := strings.TrimSpace(t.CausalLinksDigest); causalDig != "" {
		if err := validateHex32Lower("causalLinksDigest", causalDig); err != nil {
			return "", err
		}
		rawCausal, _ := hex.DecodeString(causalDig)
		parts = append(parts, []byte("causal:v1"), rawCausal)
	}
	if delDig := strings.TrimSpace(t.DelegationsDigest); delDig != "" {
		if err := validateHex32Lower("delegationsDigest", delDig); err != nil {
			return "", err
		}
		rawDel, _ := hex.DecodeString(delDig)
		parts = append(parts, []byte("delegations:v1"), rawDel)
	}
	return core.ToHex(core.DSHA256(core.Concat(parts...))), nil
}

// EncodeUnsignedAdjudicationCBOR produces canonical RFC 8949 CBOR bytes over all fields except SignatureHex
// and post-anchor pointers (AnchorBatchN, AnchorTxID).
func EncodeUnsignedAdjudicationCBOR(t AdjudicationTransition) ([]byte, error) {
	ts := uint64(max(t.TimestampMS, 0))
	m := cbor.Map{
		{Key: uint64(0), Val: t.Version},
		{Key: uint64(1), Val: t.ID},
		{Key: uint64(2), Val: t.Shard},
		{Key: uint64(3), Val: t.Seq},
		{Key: uint64(4), Val: t.QueryAtom},
		{Key: uint64(5), Val: t.AtAnchor},
		{Key: uint64(6), Val: t.PreStateRoot},
		{Key: uint64(7), Val: t.InputDigest},
		{Key: uint64(8), Val: t.ABoxRoot},
		{Key: uint64(9), Val: t.RulesRoot},
		{Key: uint64(10), Val: t.PolicyRoot},
		{Key: uint64(11), Val: t.ClearanceRoot},
		{Key: uint64(12), Val: string(t.Verdict)},
		{Key: uint64(13), Val: t.DerivationDigest},
		{Key: uint64(14), Val: t.OutputDigest},
		{Key: uint64(15), Val: t.PostStateRoot},
		{Key: uint64(16), Val: ts},
		{Key: uint64(17), Val: strings.ToLower(strings.TrimSpace(t.SignerPub))},
	}
	if revRoot := strings.ToLower(strings.TrimSpace(t.RevocationSMTRoot)); revRoot != "" {
		m = append(m, cbor.Map{{Key: uint64(18), Val: revRoot}}...)
	}
	if t.DerivedTier > 0 {
		m = append(m, cbor.Map{{Key: uint64(19), Val: uint64(t.DerivedTier)}}...)
	}
	if t.Detached {
		m = append(m, cbor.Map{{Key: uint64(20), Val: true}}...)
	}
	if t.IssuerSeq > 0 {
		m = append(m, cbor.Map{{Key: uint64(21), Val: t.IssuerSeq}}...)
	}
	if logRoot := strings.ToLower(strings.TrimSpace(t.IssuerLogRoot)); logRoot != "" {
		m = append(m, cbor.Map{{Key: uint64(22), Val: logRoot}}...)
	}
	if causalDig := strings.ToLower(strings.TrimSpace(t.CausalLinksDigest)); causalDig != "" {
		m = append(m, cbor.Map{{Key: uint64(23), Val: causalDig}}...)
	}
	if delDig := strings.ToLower(strings.TrimSpace(t.DelegationsDigest)); delDig != "" {
		m = append(m, cbor.Map{{Key: uint64(24), Val: delDig}}...)
	}
	return cbor.Encode(m)
}

// ComputeAdjudicationSigningDigest computes the 32-byte signing digest over the unsigned CBOR transition.
func ComputeAdjudicationSigningDigest(t AdjudicationTransition) ([]byte, error) {
	raw, err := EncodeUnsignedAdjudicationCBOR(t)
	if err != nil {
		return nil, err
	}
	return core.DSHA256(core.Concat(core.TagAdjudicationV2, raw)), nil
}

// FinalizeAdjudicationTransition fills defaults (Version=2, ID, zero-hex empty roots, PostStateRoot)
// and signs the transition with signDigest when non-nil.
func FinalizeAdjudicationTransition(
	t AdjudicationTransition,
	signerPubHex string,
	signDigest func(digest32 []byte) ([]byte, error),
) (AdjudicationTransition, error) {
	t.IssuerLogRoot = strings.ToLower(strings.TrimSpace(t.IssuerLogRoot))
	t.CausalLinksDigest = strings.ToLower(strings.TrimSpace(t.CausalLinksDigest))
	t.DelegationsDigest = strings.ToLower(strings.TrimSpace(t.DelegationsDigest))
	if _, err := PrepareAdjudicationForIssuerLog(&t); err != nil {
		return AdjudicationTransition{}, err
	}
	if strings.TrimSpace(signerPubHex) != "" {
		t.SignerPub = strings.ToLower(strings.TrimSpace(signerPubHex))
	}
	if signDigest != nil {
		dig, dErr := ComputeAdjudicationSigningDigest(t)
		if dErr != nil {
			return AdjudicationTransition{}, dErr
		}
		sig, sErr := signDigest(dig)
		if sErr != nil {
			return AdjudicationTransition{}, sErr
		}
		t.SignatureHex = hex.EncodeToString(sig)
	}
	if err := verifyAdjudicationTransition(t, "", signDigest != nil); err != nil {
		return AdjudicationTransition{}, err
	}
	return t, nil
}

// VerifyAdjudicationTransition verifies structural invariants, PostStateRoot determinism,
// DerivationDigest/Verdict consistency, and mandatory ECDSA signature (failing closed on empty signatureHex).
func VerifyAdjudicationTransition(t AdjudicationTransition, expectedPubHex string) error {
	return verifyAdjudicationTransition(t, expectedPubHex, true)
}

func validateTransitionDetachedSeq(t AdjudicationTransition, zero64 string) error {
	if t.Detached {
		if t.Seq != 0 {
			return errors.New("adjudication: detached zero-retention transition requires seq=0")
		}
		if t.PreStateRoot != zero64 {
			return errors.New("adjudication: detached zero-retention transition requires 64-zero preStateRoot")
		}
		return nil
	}
	if t.Seq == 0 {
		return errors.New("adjudication: seq must be >= 1")
	}
	if t.Seq == 1 && t.PreStateRoot != zero64 {
		return errors.New("adjudication: seq=1 requires 64-zero preStateRoot")
	}
	return nil
}

func verifyAdjudicationTransition(t AdjudicationTransition, expectedPubHex string, requireSig bool) error {
	if t.Version != 2 {
		return fmt.Errorf("adjudication: unsupported version %d (require 2)", t.Version)
	}
	if err := ValidateUUIDv7(t.ID); err != nil {
		return err
	}
	if strings.TrimSpace(t.Shard) == "" || strings.TrimSpace(t.QueryAtom) == "" {
		return errors.New("adjudication: shard and queryAtom are required")
	}
	zero64 := strings.Repeat("0", 64)
	if err := validateTransitionDetachedSeq(t, zero64); err != nil {
		return err
	}
	if t.IssuerSeq > 0 || strings.TrimSpace(t.IssuerLogRoot) != "" {
		if t.IssuerSeq == 0 {
			return errors.New("adjudication: issuerLogRoot requires non-zero issuerSeq")
		}
		if err := validateHex32Lower("issuerLogRoot", strings.ToLower(strings.TrimSpace(t.IssuerLogRoot))); err != nil {
			return err
		}
	}
	if !ValidAdjudicationVerdict(t.Verdict) {
		return fmt.Errorf("adjudication: invalid verdict %q", t.Verdict)
	}
	if t.Verdict == VerdictUnprovable && t.DerivationDigest != zero64 {
		return errors.New("adjudication: UNPROVABLE verdict must carry 64-zero derivationDigest")
	}
	if (t.Verdict == VerdictProven || t.Verdict == VerdictDenied) && t.DerivationDigest == zero64 {
		return fmt.Errorf("adjudication: %s verdict cannot carry 64-zero derivationDigest", t.Verdict)
	}
	wantPost, err := ComputeAdjudicationPostStateRoot(t)
	if err != nil {
		return err
	}
	if !strings.EqualFold(wantPost, strings.TrimSpace(t.PostStateRoot)) {
		return fmt.Errorf("adjudication: postStateRoot mismatch (got %s, want %s)", t.PostStateRoot, wantPost)
	}
	return verifyAdjudicationTransitionSig(t, expectedPubHex, requireSig)
}

func verifyAdjudicationTransitionSig(t AdjudicationTransition, expectedPubHex string, requireSig bool) error {
	if strings.TrimSpace(expectedPubHex) != "" {
		if !strings.EqualFold(strings.TrimSpace(t.SignerPub), strings.TrimSpace(expectedPubHex)) {
			return errors.New("adjudication: signerPub mismatch")
		}
	}
	if strings.TrimSpace(t.SignatureHex) == "" {
		if requireSig || strings.TrimSpace(expectedPubHex) != "" {
			return errors.New("adjudication: expected signed transition but signatureHex is empty")
		}
		return nil
	}
	sigBytes, sErr := hex.DecodeString(strings.TrimSpace(t.SignatureHex))
	if sErr != nil {
		return fmt.Errorf("adjudication: invalid signatureHex: %w", sErr)
	}
	dig, dErr := ComputeAdjudicationSigningDigest(t)
	if dErr != nil {
		return dErr
	}
	if err := core.FastVerifyStrictBytes(t.SignerPub, sigBytes, dig); err != nil {
		return fmt.Errorf("adjudication: ECDSA signature verification failed: %w", err)
	}
	return nil
}

// VerifyAdjudicationChain verifies sequential PreStateRoot -> PostStateRoot chaining across a shard's transitions.
func VerifyAdjudicationChain(chain []AdjudicationTransition, expectedPubHex string) (string, error) {
	if len(chain) == 0 {
		return strings.Repeat("0", 64), nil
	}
	prevQ := strings.Repeat("0", 64)
	for i, t := range chain {
		if t.Detached {
			return "", fmt.Errorf("adjudication chain[%d]: detached zero-retention transition cannot appear in stateful chain", i)
		}
		if err := VerifyAdjudicationTransition(t, expectedPubHex); err != nil {
			return "", fmt.Errorf("adjudication chain[%d]: %w", i, err)
		}
		if t.Seq != uint64(i+1) {
			return "", fmt.Errorf("adjudication chain[%d]: expected seq %d, got %d", i, i+1, t.Seq)
		}
		if !strings.EqualFold(t.PreStateRoot, prevQ) {
			return "", fmt.Errorf("adjudication chain[%d]: preStateRoot %s != previous postStateRoot %s", i, t.PreStateRoot, prevQ)
		}
		prevQ = t.PostStateRoot
	}
	return prevQ, nil
}

// VerifyTraceRecordPayload verifies the inner payload of a `record_class = 'trace'` fragment against
// its 32-byte committed transitionHash. It supports both:
//  1. Signed JSON v2 AdjudicationTransition checkpoints (`class == "adjudication_checkpoint"` or JSON object),
//     verifying full deterministic PostStateRoot + ECDSA signature and matching PostStateRoot == expectedTransHash.
//  2. Canonical CBOR Merkle Automaton CanonicalTransition payloads, verifying signature + hash == expectedTransHash.
func VerifyTraceRecordPayload(data []byte, class string, expectedTransHash []byte) error {
	if len(expectedTransHash) != 32 {
		return errors.New("trace payload: expected 32-byte transitionHash")
	}
	if len(data) == 0 {
		return nil
	}
	trimmed := bytes.TrimSpace(data)
	isAdjCheckpoint := strings.EqualFold(strings.TrimSpace(class), "adjudication_checkpoint") ||
		(len(trimmed) > 0 && trimmed[0] == '{')
	if isAdjCheckpoint {
		var tr AdjudicationTransition
		if err := json.Unmarshal(trimmed, &tr); err != nil {
			return fmt.Errorf("invalid AdjudicationTransition JSON: %w", err)
		}
		if strings.TrimSpace(tr.SignerPub) == "" || strings.TrimSpace(tr.SignatureHex) == "" {
			return errors.New("invalid AdjudicationTransition: missing signerPub or signatureHex")
		}
		if err := VerifyAdjudicationTransition(tr, tr.SignerPub); err != nil {
			return fmt.Errorf("invalid AdjudicationTransition: %w", err)
		}
		if !strings.EqualFold(strings.TrimSpace(tr.PostStateRoot), hex.EncodeToString(expectedTransHash)) {
			return errors.New("adjudication checkpoint transitionHash tamper detected")
		}
		return nil
	}
	ct, dErr := DecodeCanonicalTransitionCBOR(data)
	if dErr != nil || VerifyCanonicalTransition(ct) != nil {
		return errors.New("invalid CanonicalTransition")
	}
	_, gotTH, hErr := ComputeCanonicalTransitionHash(ct)
	if hErr != nil || !core.EqualBytes(gotTH, expectedTransHash) {
		return errors.New("trace transitionHash tamper detected")
	}
	return nil
}
