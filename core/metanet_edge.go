package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var (
	// TagMetanetNodeIDV1 domain-separates Metanet node version IDs: SHA256(Tag || P_node || TxID_or_OriginLeaf).
	TagMetanetNodeIDV1 = []byte("nektar:metanet:node-id:v1")
	// TagMetanetParentEdgeV1 domain-separates authoritative parent-signed DAG edges Sig(P_parent).
	TagMetanetParentEdgeV1 = []byte("nektar:metanet:parent-edge:v1")
)

// MetanetParentEdgePayload binds a child Metanet node revision or refinement to its parent node P_parent.
type MetanetParentEdgePayload struct {
	Kind           string `json:"kind"`
	OriginShard    string `json:"originShard"`
	OriginSeq      int64  `json:"originSeq"`
	TargetHDP      string `json:"targetHdp,omitempty"`
	TargetLeaf     string `json:"targetLeaf,omitempty"`
	ParentNodePub  string `json:"parentNodePub"`
	ChildNodePub   string `json:"childNodePub,omitempty"`
	ChildOriginHDP string `json:"childOriginHdp"`
}

// ComputeMetanetNodeID computes MetanetNodeID = SHA256(TagMetanetNodeIDV1 || P_node(33B) || AnchorTxID_or_OriginLeaf(32B))
// per WO2020109907A1 / US20220027903A1, separating stable logical node identity (P_node) from immutable version ID.
func ComputeMetanetNodeID(nodePubHex, anchorTxIDOrLeafHex string) (string, error) {
	_, pubBytes, err := ParseStrictCompressedPubKey(strings.ToLower(strings.TrimSpace(nodePubHex)))
	if err != nil {
		return "", fmt.Errorf("core: invalid Metanet nodePub: %w", err)
	}
	verHex := strings.ToLower(strings.TrimSpace(anchorTxIDOrLeafHex))
	verBytes, err := hex.DecodeString(verHex)
	if err != nil || len(verBytes) != 32 {
		return "", errors.New("core: Metanet version binding requires 32-byte hex anchorTxid or originLeaf")
	}
	h := sha256.New()
	_, _ = h.Write(TagMetanetNodeIDV1)
	_, _ = h.Write(pubBytes)
	_, _ = h.Write(verBytes)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// IsAuthoritativeParentEdgeKind reports whether kind mutates/refines parent lineage and therefore
// requires a valid cryptographic signature from P_parent ("supersedes" or "refines").
func IsAuthoritativeParentEdgeKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "supersedes", "refines":
		return true
	default:
		return false
	}
}

// IsAllowedParentEdgeKind reports whether kind is a recognized MemoryPacket parent reference kind.
func IsAllowedParentEdgeKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "supersedes", "refines", "cites", "derived_from":
		return true
	default:
		return false
	}
}

// MetanetParentEdgeDigest computes DSHA256(TagMetanetParentEdgeV1 || CanonicalJSON(payload)) for Sig(P_parent).
func MetanetParentEdgeDigest(p MetanetParentEdgePayload) ([]byte, error) {
	norm := MetanetParentEdgePayload{
		Kind:           strings.ToLower(strings.TrimSpace(p.Kind)),
		OriginShard:    strings.TrimSpace(p.OriginShard),
		OriginSeq:      p.OriginSeq,
		TargetHDP:      strings.ToLower(strings.TrimSpace(p.TargetHDP)),
		TargetLeaf:     strings.ToLower(strings.TrimSpace(p.TargetLeaf)),
		ParentNodePub:  strings.ToLower(strings.TrimSpace(p.ParentNodePub)),
		ChildNodePub:   strings.ToLower(strings.TrimSpace(p.ChildNodePub)),
		ChildOriginHDP: strings.ToLower(strings.TrimSpace(p.ChildOriginHDP)),
	}
	if !IsAllowedParentEdgeKind(norm.Kind) {
		return nil, fmt.Errorf("core: unknown parent edge kind %q", p.Kind)
	}
	if norm.ParentNodePub == "" || norm.ChildOriginHDP == "" {
		return nil, errors.New("core: parentNodePub and childOriginHdp required for parent edge digest")
	}
	canon, err := CanonicalJSON(norm)
	if err != nil {
		return nil, err
	}
	return DSHA256(Concat(TagMetanetParentEdgeV1, canon)), nil
}

// VerifyMetanetParentEdgeSig verifies Sig(P_parent) strictly against compressed pubkey parentNodePubHex (fail-closed RC2).
func VerifyMetanetParentEdgeSig(parentNodePubHex, sigHex string, digest []byte) error {
	pub := strings.ToLower(strings.TrimSpace(parentNodePubHex))
	sig := strings.ToLower(strings.TrimSpace(sigHex))
	if pub == "" || sig == "" {
		return errors.New("core: missing parentNodePub or parentEdgeSigHex on authoritative parent edge")
	}
	if _, _, err := ParseStrictCompressedPubKey(pub); err != nil {
		return fmt.Errorf("core: invalid parentNodePub: %w", err)
	}
	if err := FastVerifyStrictHex(pub, sig, digest); err != nil {
		return fmt.Errorf("core: invalid Sig(P_parent): %w", err)
	}
	return nil
}

// SelectMetanetVersionHex selects the first valid 32-byte hex anchor (OriginAnchorTxID -> OriginLeaf -> OriginHDP).
func SelectMetanetVersionHex(candidates ...string) string {
	for _, cand := range candidates {
		s := strings.ToLower(strings.TrimSpace(cand))
		if len(s) == 64 {
			if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
				return s
			}
		}
	}
	return ""
}

// VerifyMetanetOriginNodeID validates compressed nodePubHex and optional metanetNodeID against version candidates.
func VerifyMetanetOriginNodeID(nodePubHex, metanetNodeID string, candidates ...string) error {
	pub := strings.ToLower(strings.TrimSpace(nodePubHex))
	if pub == "" {
		return nil
	}
	if _, _, err := ParseStrictCompressedPubKey(pub); err != nil {
		return err
	}
	if strings.TrimSpace(metanetNodeID) == "" {
		return nil
	}
	verHex := SelectMetanetVersionHex(candidates...)
	wantID, err := ComputeMetanetNodeID(pub, verHex)
	if err != nil || !strings.EqualFold(wantID, strings.TrimSpace(metanetNodeID)) {
		return errors.New("core: MetanetNodeID mismatch")
	}
	return nil
}

// SignMetanetParentEdge signs payload when signDigest/nodeSignDigest holds k_parent, returning "" when unheld.
func SignMetanetParentEdge(
	p MetanetParentEdgePayload,
	selfPub string,
	signDigest func([]byte) ([]byte, error),
	nodeSignDigest func(string, []byte) ([]byte, error),
) (string, error) {
	pPub := strings.ToLower(strings.TrimSpace(p.ParentNodePub))
	if pPub == "" || strings.TrimSpace(p.ChildOriginHDP) == "" {
		return "", nil
	}
	var fn func([]byte) ([]byte, error)
	if nodeSignDigest != nil {
		fn = func(d []byte) ([]byte, error) { return nodeSignDigest(pPub, d) }
	} else if signDigest != nil && selfPub != "" && strings.EqualFold(selfPub, pPub) {
		fn = signDigest
	}
	if fn == nil {
		return "", nil
	}
	dig, err := MetanetParentEdgeDigest(p)
	if err != nil {
		return "", err
	}
	sig, err := fn(dig)
	if err != nil {
		return "", err
	}
	if len(sig) == 0 {
		return "", nil
	}
	return hex.EncodeToString(sig), nil
}

// VerifyAuthoritativeMetanetEdge enforces Sig(P_parent), bundled parent NodePub consistency, and Supersedes NodePub continuity.
func VerifyAuthoritativeMetanetEdge(
	p MetanetParentEdgePayload,
	sigHex string,
	bundledParentNodePub string,
	originChildNodePub string,
	allowLegacyUnsigned bool,
) error {
	kind := strings.ToLower(strings.TrimSpace(p.Kind))
	if !IsAllowedParentEdgeKind(kind) {
		return fmt.Errorf("unknown parent edge kind %q", p.Kind)
	}
	if !IsAuthoritativeParentEdgeKind(kind) {
		return nil
	}
	if bundledParentNodePub != "" && p.ParentNodePub != "" && !strings.EqualFold(p.ParentNodePub, bundledParentNodePub) {
		return fmt.Errorf("(%s) parentNodePub mismatches bundled parent origin", kind)
	}
	if strings.TrimSpace(sigHex) == "" && strings.TrimSpace(p.ParentNodePub) == "" && allowLegacyUnsigned {
		return nil
	}
	childPub := strings.ToLower(strings.TrimSpace(p.ChildNodePub))
	if originChildNodePub != "" {
		if childPub != "" && !strings.EqualFold(childPub, originChildNodePub) {
			return errors.New("childNodePub mismatches child origin nodePub")
		}
		childPub = strings.ToLower(strings.TrimSpace(originChildNodePub))
	}
	if kind == "supersedes" && childPub != "" && !strings.EqualFold(childPub, strings.TrimSpace(p.ParentNodePub)) {
		return errors.New("supersedes must preserve child.NodePub == parent.NodePub")
	}
	dig, err := MetanetParentEdgeDigest(p)
	if err != nil {
		return err
	}
	return VerifyMetanetParentEdgeSig(p.ParentNodePub, sigHex, dig)
}
