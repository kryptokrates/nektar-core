package protocol

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	FraudKindIssuerSeqEquivocation = "issuer_seq_equivocation"
	FraudKindOfferRootViolation    = "offer_root_violation"
)

var (
	tagIssuerEntryV1        = []byte("nektar:issuer-entry:v1")
	tagIssuerLogV1          = []byte("nektar:issuer-log:v1")
	tagRulebookOfferCheckV1 = []byte("nektar:rulebook-service-offer:v1")
)

// ComputeIssuerLogBlindEntry computes a zero-PII 32-byte hex commitment for one transition step.
func ComputeIssuerLogBlindEntry(id, shard, postStateRoot, verdict string, timestampMS int64) (string, error) {
	if strings.TrimSpace(id) == "" {
		return "", errors.New("issuer transparency: transition id is required")
	}
	post := strings.ToLower(strings.TrimSpace(postStateRoot))
	if err := validateHex32Lower("postStateRoot", post); err != nil {
		return "", err
	}
	rawPost, _ := hex.DecodeString(post)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(max(timestampMS, 0))) // #nosec G115 -- clamped non-negative timestamp
	return core.ToHex(core.DSHA256(core.Concat(
		tagIssuerEntryV1,
		core.Field([]byte(strings.TrimSpace(id))),
		core.Field([]byte(strings.TrimSpace(shard))),
		rawPost,
		core.Field([]byte(strings.TrimSpace(verdict))),
		tsBuf[:],
	))), nil
}

// AdvanceIssuerLogRoot chains R_k = DSHA256("nektar:issuer-log:v1" || R_{k-1} || uint64BE(k) || blindEntry_k).
func AdvanceIssuerLogRoot(prevRootHex string, issuerSeq uint64, blindEntryHex string) (string, error) {
	if issuerSeq == 0 {
		return "", errors.New("issuer transparency: issuerSeq must be >= 1")
	}
	prev := strings.ToLower(strings.TrimSpace(prevRootHex))
	if prev == "" && issuerSeq == 1 {
		prev = strings.Repeat("0", 64)
	}
	if err := validateHex32Lower("prevIssuerLogRoot", prev); err != nil {
		return "", err
	}
	entry := strings.ToLower(strings.TrimSpace(blindEntryHex))
	if err := validateHex32Lower("blindEntryHex", entry); err != nil {
		return "", err
	}
	rawPrev, _ := hex.DecodeString(prev)
	rawEntry, _ := hex.DecodeString(entry)
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], issuerSeq)
	return core.ToHex(core.DSHA256(core.Concat(tagIssuerLogV1, rawPrev, seqBuf[:], rawEntry))), nil
}

// PrepareAdjudicationForIssuerLog populates deterministic defaults and returns the blind entry digest.
func PrepareAdjudicationForIssuerLog(t *AdjudicationTransition) (string, error) {
	if t == nil {
		return "", errors.New("issuer transparency: nil transition")
	}
	t.Version = 2
	if strings.TrimSpace(t.ID) == "" {
		id, err := NewTraceUUIDv7()
		if err != nil {
			return "", err
		}
		t.ID = id
	}
	t.IssuerLogRoot = strings.ToLower(strings.TrimSpace(t.IssuerLogRoot))
	t.CausalLinksDigest = strings.ToLower(strings.TrimSpace(t.CausalLinksDigest))
	t.DelegationsDigest = strings.ToLower(strings.TrimSpace(t.DelegationsDigest))
	z := strings.Repeat("0", 64)
	for _, p := range []*string{&t.PreStateRoot, &t.ABoxRoot, &t.RulesRoot, &t.PolicyRoot, &t.ClearanceRoot, &t.DerivationDigest} {
		if strings.TrimSpace(*p) == "" {
			*p = z
		}
	}
	postQ, err := ComputeAdjudicationPostStateRoot(*t)
	if err != nil {
		return "", err
	}
	t.PostStateRoot = postQ
	return ComputeIssuerLogBlindEntry(t.ID, t.Shard, t.PostStateRoot, string(t.Verdict), t.TimestampMS)
}

// OracleFraudProof is a self-verifying ECDSA proof of provider equivocation or Rules bait-and-switch.
type OracleFraudProof struct {
	ID             string                  `json:"id"`
	Kind           string                  `json:"kind"`
	ProviderPubHex string                  `json:"providerPubHex"`
	OfferID        string                  `json:"offerId,omitempty"`
	OfferRawJSON   json.RawMessage         `json:"offerRawJson,omitempty"`
	TransitionA    AdjudicationTransition  `json:"transitionA"`
	TransitionB    *AdjudicationTransition `json:"transitionB,omitempty"`
	ReportedAt     int64                   `json:"reportedAt,omitempty"`
}

// ComputeOracleFraudProofID derives a deterministic content-addressed ID for deduplication.
func ComputeOracleFraudProofID(fp OracleFraudProof) string {
	bSig := ""
	if fp.TransitionB != nil {
		bSig = strings.ToLower(strings.TrimSpace(fp.TransitionB.SignatureHex))
	}
	return core.ToHex(core.DSHA256(core.Concat(
		[]byte("nektar:oracle-fraud:v1"),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(fp.Kind)))),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(fp.ProviderPubHex)))),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(fp.OfferID)))),
		core.Field([]byte(strings.ToLower(strings.TrimSpace(fp.TransitionA.SignatureHex)))),
		core.Field([]byte(bSig)),
	)))[:32]
}

// VerifyOracleFraudProof deterministically verifies ECDSA signatures and contradiction invariants offline.
func VerifyOracleFraudProof(fp OracleFraudProof) error {
	pubHex := strings.ToLower(strings.TrimSpace(fp.ProviderPubHex))
	if _, _, err := core.ParseStrictCompressedPubKey(pubHex); err != nil {
		return fmt.Errorf("fraud proof: invalid providerPubHex: %w", err)
	}
	if strings.TrimSpace(fp.TransitionA.SignatureHex) == "" {
		return errors.New("fraud proof: transitionA missing signatureHex")
	}
	if err := VerifyAdjudicationTransition(fp.TransitionA, pubHex); err != nil {
		return fmt.Errorf("fraud proof: transitionA invalid: %w", err)
	}
	switch strings.TrimSpace(fp.Kind) {
	case FraudKindIssuerSeqEquivocation:
		if fp.TransitionB == nil || strings.TrimSpace(fp.TransitionB.SignatureHex) == "" {
			return errors.New("fraud proof: issuer_seq_equivocation requires signed transitionB")
		}
		if err := VerifyAdjudicationTransition(*fp.TransitionB, pubHex); err != nil {
			return fmt.Errorf("fraud proof: transitionB invalid: %w", err)
		}
		if fp.TransitionA.IssuerSeq == 0 || fp.TransitionA.IssuerSeq != fp.TransitionB.IssuerSeq {
			return fmt.Errorf("fraud proof: transitions must share non-zero issuerSeq (%d vs %d)", fp.TransitionA.IssuerSeq, fp.TransitionB.IssuerSeq)
		}
		if strings.EqualFold(fp.TransitionA.IssuerLogRoot, fp.TransitionB.IssuerLogRoot) &&
			strings.EqualFold(fp.TransitionA.PostStateRoot, fp.TransitionB.PostStateRoot) &&
			strings.EqualFold(fp.TransitionA.ID, fp.TransitionB.ID) {
			return errors.New("fraud proof: transitionA and transitionB are identical")
		}
		return nil
	case FraudKindOfferRootViolation:
		if len(fp.OfferRawJSON) == 0 {
			return errors.New("fraud proof: offer_root_violation requires signed offerRawJson")
		}
		return verifySignedOfferRootMismatch(pubHex, fp.OfferID, fp.OfferRawJSON, fp.TransitionA)
	default:
		return fmt.Errorf("fraud proof: unsupported kind %q", fp.Kind)
	}
}

func verifySignedOfferRootMismatch(pubHex, expectedOfferID string, rawOffer []byte, tr AdjudicationTransition) error {
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(string(rawOffer)))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return fmt.Errorf("fraud proof: decode offerRawJson: %w", err)
	}
	offerPub, _ := m["providerPubHex"].(string)
	offerID, _ := m["id"].(string)
	pinnedRulesRoot, _ := m["rulesRoot"].(string)
	offerShard, _ := m["shard"].(string)
	manifestHash, _ := m["manifestHash"].(string)
	manifestSigHex, _ := m["manifestSigHex"].(string)
	if !strings.EqualFold(strings.TrimSpace(offerPub), pubHex) ||
		(expectedOfferID != "" && !strings.EqualFold(strings.TrimSpace(offerID), strings.TrimSpace(expectedOfferID))) ||
		len(strings.TrimSpace(pinnedRulesRoot)) != 64 || strings.TrimSpace(manifestSigHex) == "" {
		return errors.New("fraud proof: invalid or mismatched signed offer fields")
	}
	issuedAt, errI := jsonInt64(m["issuedAt"])
	expiresAt, errE := jsonInt64(m["expiresAt"])
	if errI != nil || errE != nil || expiresAt <= issuedAt {
		return errors.New("fraud proof: offer carries invalid validity window")
	}
	m["manifestHash"], m["manifestSigHex"] = "", ""
	canonRaw, err := core.CanonicalJSON(m)
	if err != nil {
		return err
	}
	digest := core.DSHA256(core.Concat(tagRulebookOfferCheckV1, canonRaw))
	if manifestHash != "" && !strings.EqualFold(strings.TrimSpace(manifestHash), core.ToHex(digest)) {
		return errors.New("fraud proof: offer manifestHash mismatch")
	}
	if err := core.FastVerifyStrictHex(pubHex, strings.ToLower(strings.TrimSpace(manifestSigHex)), digest); err != nil {
		return fmt.Errorf("fraud proof: offer signature invalid: %w", err)
	}
	if (offerShard != "" && !strings.EqualFold(strings.TrimSpace(tr.Shard), strings.TrimSpace(offerShard))) ||
		tr.TimestampMS < issuedAt*1000 || tr.TimestampMS > expiresAt*1000 {
		return errors.New("fraud proof: transition shard/timestamp outside signed offer scope")
	}
	if strings.EqualFold(strings.TrimSpace(tr.RulesRoot), strings.TrimSpace(pinnedRulesRoot)) {
		return errors.New("fraud proof: transition rulesRoot matches signed offer")
	}
	return nil
}

func jsonInt64(v any) (int64, error) {
	if n, ok := v.(json.Number); ok {
		return n.Int64()
	}
	if f, ok := v.(float64); ok {
		return int64(f), nil
	}
	return 0, errors.New("not int")
}
