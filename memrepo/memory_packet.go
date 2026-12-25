package memrepo

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/store"
)

const (
	// MemoryPacketFormat identifies the single canonical transaction-style Memory transfer format.
	MemoryPacketFormat = "nektar-memory-packet"
	// MemoryPacketEncryptedFormat identifies the AES-256-GCM BRC-42/ECDH encrypted MemoryPacket wrapper.
	MemoryPacketEncryptedFormat = "nektar-memory-packet-encrypted"
)

var (
	// TagTransferHop domain-separates per-fragment custody TransferHop signatures.
	TagTransferHop = []byte("nektar:transfer-hop")
	// TagMemoryPacket domain-separates canonical MemoryPacket digests and PacketIDs.
	TagMemoryPacket = []byte("nektar:memory-packet")
)

// TransferHop records one signed custody/transfer step for a specific fragment (A -> B -> C).
// Time is strictly advisory; causal ordering uses PrevPacketHash and BSV block headers when anchored.
// PaymentCommitment is an optional blinded SHA-256(txid || salt) so raw buyer txids stay private.
type TransferHop struct {
	FromPub           string `json:"fromPub"`
	ToPub             string `json:"toPub,omitempty"`
	PrevPacketHash    string `json:"prevPacketHash,omitempty"`
	PaymentCommitment string `json:"paymentCommitment,omitempty"`
	Time              int64  `json:"time,omitempty"`
	SigHex            string `json:"sigHex"`
}

// PacketOriginEntry preserves immutable originator provenance and the fragment's own custody hop chain.
type PacketOriginEntry struct {
	OriginShard      string        `json:"originShard"`
	OriginSeq        int64         `json:"originSeq"`
	OriginHDP        string        `json:"originHdp"`
	OriginLeaf       string        `json:"originLeaf,omitempty"`
	OriginSignerPub  string        `json:"originSignerPub,omitempty"`
	NodePub          string        `json:"nodePub,omitempty"`
	MetanetNodeID    string        `json:"metanetNodeId,omitempty"`
	OriginBatchN     int64         `json:"originBatchN"`
	OriginLeafIndex  int           `json:"originLeafIndex"`
	OriginAnchorTxID string        `json:"originAnchorTxid,omitempty"`
	OriginShardTag   string        `json:"originShardTag,omitempty"`
	Bundled          bool          `json:"bundled"`
	Hops             []TransferHop `json:"hops,omitempty"`
}

// PacketParentRef preserves a Refines/Supersedes/Cites/DerivedFrom edge even when the parent is unbundled or redacted.
type PacketParentRef struct {
	ChildOriginHDP   string `json:"childOriginHdp"`
	ChildNodePub     string `json:"childNodePub,omitempty"`
	OriginShard      string `json:"originShard"`
	OriginSeq        int64  `json:"originSeq"`
	TargetHDP        string `json:"targetHdp,omitempty"`
	TargetLeaf       string `json:"targetLeaf,omitempty"`
	ParentNodePub    string `json:"parentNodePub,omitempty"`
	ParentEdgeSigHex string `json:"parentEdgeSigHex,omitempty"`
	Kind             string `json:"kind"`
	Bundled          bool   `json:"bundled"`
	Redacted         bool   `json:"redacted,omitempty"`
}

// PacketOriginRecord is persisted verbatim in fragments.origin_json and bound into local Leaf via OriginHash.
type PacketOriginRecord struct {
	Origin  PacketOriginEntry `json:"origin"`
	Parents []PacketParentRef `json:"parents,omitempty"`
}

// PacketHeader holds transaction-style envelope metadata for a MemoryPacket.
// CreatedAt is strictly advisory; never use it for causal ordering or rule evaluation.
type PacketHeader struct {
	PacketID       string `json:"packetId,omitempty"`
	Network        string `json:"network,omitempty"`
	OriginRepo     string `json:"originRepo"`
	Branch         string `json:"branch"`
	GenesisPub     string `json:"genesisPub,omitempty"`
	GenesisShardID string `json:"genesisShardId,omitempty"`
	OwnerPub       string `json:"ownerPub"`
	BaseCommit     string `json:"baseCommit,omitempty"`
	HeadCommit     string `json:"headCommit,omitempty"`
	BaseAnchorN    int64  `json:"baseAnchorN"`
	BaseAnchorTxID string `json:"baseAnchorTxid,omitempty"`
	BaseStateQ     []byte `json:"baseStateQ,omitempty"`
	BasePhase      string `json:"basePhase,omitempty"`
	BaseMmrRoot    []byte `json:"baseMmrRoot,omitempty"`
	OwnerSync      bool   `json:"ownerSync,omitempty"`
	SelfContained  bool   `json:"selfContained,omitempty"`
	CreatedAt      int64  `json:"createdAt"`
}

// PacketInputs carries immutable per-fragment origin records (with per-fragment hops[]) and parent commitments.
type PacketInputs struct {
	Origins []PacketOriginEntry `json:"origins,omitempty"`
	Parents []PacketParentRef   `json:"parents,omitempty"`
}

// PacketOutputs carries the fragment records (byte-for-byte original Provenance + HDP) and content blobs.
type PacketOutputs struct {
	Fragments []store.FragmentRecord `json:"fragments,omitempty"`
	Blobs     map[string]BlobObject  `json:"blobs,omitempty"`
}

// PacketWitnesses carries commits, trees, automaton transitions, BUMP-backed anchors, and batch proofs.
type PacketWitnesses struct {
	Commits           []CommitObject                   `json:"commits,omitempty"`
	Trees             map[string]TreeObject            `json:"trees,omitempty"`
	Transitions       []core.TransitionRecord          `json:"transitions,omitempty"`
	Anchors           []store.BatchAnchor              `json:"anchors,omitempty"`
	AnchorConsistency *merkle.MMRConsistencyProof      `json:"anchorConsistency,omitempty"`
	BatchProofs       map[int64]*SubsetDisclosureProof `json:"batchProofs,omitempty"`
}

// MemoryPacketWire is the canonical on-wire JSON shape for "nektar-memory-packet".
type MemoryPacketWire struct {
	Format    string          `json:"format"`
	Header    PacketHeader    `json:"header"`
	Inputs    PacketInputs    `json:"inputs"`
	Outputs   PacketOutputs   `json:"outputs"`
	Witnesses PacketWitnesses `json:"witnesses"`
	Trailer   *CapsuleTrailer `json:"trailer,omitempty"`
}

// EncodePaymentCommitment blinds a raw BSV settlement txid with caller salt so prior buyer txids stay private.
func EncodePaymentCommitment(txID string, salt []byte) string {
	clean := strings.ToLower(strings.TrimSpace(txID))
	if clean == "" {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte("nektar:pay-commit"))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(clean))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(salt)
	return hex.EncodeToString(h.Sum(nil))
}

// TransferHopSignDigest computes the non-circular signing digest for one custody hop.
// It commits strictly to (originLeaf, originHdp, fromPub, toPub, prevPacketHash, paymentCommitment, time)
// — never to the outer header.packetId — avoiding any circular hash dependency.
func TransferHopSignDigest(originLeaf, originHDP string, hop TransferHop) ([]byte, error) {
	payload := struct {
		OriginLeaf        string `json:"originLeaf"`
		OriginHDP         string `json:"originHdp"`
		FromPub           string `json:"fromPub"`
		ToPub             string `json:"toPub"`
		PrevPacketHash    string `json:"prevPacketHash"`
		PaymentCommitment string `json:"paymentCommitment"`
		Time              int64  `json:"time"`
	}{
		OriginLeaf:        strings.ToLower(strings.TrimSpace(originLeaf)),
		OriginHDP:         strings.ToLower(strings.TrimSpace(originHDP)),
		FromPub:           strings.ToLower(strings.TrimSpace(hop.FromPub)),
		ToPub:             strings.ToLower(strings.TrimSpace(hop.ToPub)),
		PrevPacketHash:    strings.ToLower(strings.TrimSpace(hop.PrevPacketHash)),
		PaymentCommitment: strings.ToLower(strings.TrimSpace(hop.PaymentCommitment)),
		Time:              hop.Time,
	}
	canon, err := core.CanonicalJSON(payload)
	if err != nil {
		return nil, fmt.Errorf("memrepo: canonical transfer hop: %w", err)
	}
	return core.DSHA256(core.Concat(TagTransferHop, canon)), nil
}

// SignTransferHop signs hop in place using signDigest over TransferHopSignDigest.
func SignTransferHop(originLeaf, originHDP string, hop *TransferHop, signDigest func([]byte) ([]byte, error)) error {
	if hop == nil || signDigest == nil {
		return errors.New("memrepo: nil hop or signer")
	}
	hop.FromPub = strings.ToLower(strings.TrimSpace(hop.FromPub))
	hop.ToPub = strings.ToLower(strings.TrimSpace(hop.ToPub))
	hop.PrevPacketHash = strings.ToLower(strings.TrimSpace(hop.PrevPacketHash))
	hop.PaymentCommitment = strings.ToLower(strings.TrimSpace(hop.PaymentCommitment))
	if _, _, err := core.ParseStrictCompressedPubKey(hop.FromPub); err != nil {
		return fmt.Errorf("memrepo: invalid hop fromPub: %w", err)
	}
	if hop.ToPub != "" {
		if _, _, err := core.ParseStrictCompressedPubKey(hop.ToPub); err != nil {
			return fmt.Errorf("memrepo: invalid hop toPub: %w", err)
		}
	}
	digest, err := TransferHopSignDigest(originLeaf, originHDP, *hop)
	if err != nil {
		return err
	}
	sig, err := signDigest(digest)
	if err != nil {
		return fmt.Errorf("memrepo: sign transfer hop: %w", err)
	}
	hop.SigHex = hex.EncodeToString(sig)
	return nil
}

func verifySingleTransferHop(origin PacketOriginEntry, i int, hop TransferHop, origSigner string) error {
	fromPub := strings.ToLower(strings.TrimSpace(hop.FromPub))
	toPub := strings.ToLower(strings.TrimSpace(hop.ToPub))
	if _, _, err := core.ParseStrictCompressedPubKey(fromPub); err != nil {
		return fmt.Errorf("memrepo: hop[%d] invalid fromPub: %w", i, err)
	}
	if toPub != "" {
		if _, _, err := core.ParseStrictCompressedPubKey(toPub); err != nil {
			return fmt.Errorf("memrepo: hop[%d] invalid toPub: %w", i, err)
		}
	}
	if i == 0 {
		if fromPub != origSigner {
			return fmt.Errorf("memrepo: hop[0].fromPub %q does not match originSignerPub %q", fromPub, origSigner)
		}
	} else {
		prevTo := strings.ToLower(strings.TrimSpace(origin.Hops[i-1].ToPub))
		if prevTo != "" && fromPub != prevTo {
			return fmt.Errorf("memrepo: hop[%d].fromPub %q breaks chain from hop[%d].toPub %q", i, fromPub, i-1, prevTo)
		}
		if strings.TrimSpace(hop.PrevPacketHash) == "" {
			return fmt.Errorf("memrepo: hop[%d] missing prevPacketHash", i)
		}
	}
	if strings.TrimSpace(hop.SigHex) == "" {
		return fmt.Errorf("memrepo: hop[%d] missing signature", i)
	}
	digest, err := TransferHopSignDigest(origin.OriginLeaf, origin.OriginHDP, hop)
	if err != nil {
		return err
	}
	if err := core.FastVerifyStrictHex(fromPub, strings.TrimSpace(hop.SigHex), digest); err != nil {
		return fmt.Errorf("memrepo: hop[%d] invalid signature: %w", i, err)
	}
	return nil
}

// VerifyTransferHopChain cryptographically validates one fragment's custody hop chain sequentially.
// When enforceRecipient is true and the final hop specifies a non-empty ToPub, it fails closed
// unless expectedRecipientPub matches that final ToPub.
func VerifyTransferHopChain(origin PacketOriginEntry, expectedRecipientPub string, enforceRecipient bool) error {
	if len(origin.Hops) == 0 {
		return nil
	}
	origSigner := strings.ToLower(strings.TrimSpace(origin.OriginSignerPub))
	if origSigner == "" {
		return errors.New("memrepo: transfer hop chain missing originSignerPub")
	}
	for i, hop := range origin.Hops {
		if err := verifySingleTransferHop(origin, i, hop, origSigner); err != nil {
			return err
		}
	}
	if enforceRecipient {
		finalTo := strings.ToLower(strings.TrimSpace(origin.Hops[len(origin.Hops)-1].ToPub))
		if finalTo != "" {
			want := strings.ToLower(strings.TrimSpace(expectedRecipientPub))
			if want == "" || finalTo != want {
				return fmt.Errorf("memrepo: MemoryPacket addressed to %q, refusing import by %q", finalTo, want)
			}
		}
	}
	return nil
}

// CanonicalOriginJSON serializes one fragment's immutable origin record and its scoped parent refs.
func CanonicalOriginJSON(origin PacketOriginEntry, allParents []PacketParentRef) (string, error) {
	childHDP := strings.ToLower(strings.TrimSpace(origin.OriginHDP))
	var scoped []PacketParentRef
	for _, p := range allParents {
		if childHDP == "" || strings.EqualFold(strings.TrimSpace(p.ChildOriginHDP), childHDP) {
			scoped = append(scoped, p)
		}
	}
	slices.SortFunc(scoped, func(a, b PacketParentRef) int {
		if c := strings.Compare(a.OriginShard, b.OriginShard); c != 0 {
			return c
		}
		if a.OriginSeq != b.OriginSeq {
			if a.OriginSeq < b.OriginSeq {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.TargetHDP, b.TargetHDP)
	})
	rec := PacketOriginRecord{Origin: origin, Parents: scoped}
	canon, err := core.CanonicalJSON(rec)
	if err != nil {
		return "", fmt.Errorf("memrepo: encode origin_json: %w", err)
	}
	return string(canon), nil
}

// OriginHashBytes returns SHA-256(trimmed originJSON), or nil when originJSON is empty.
func OriginHashBytes(originJSON string) []byte {
	s := strings.TrimSpace(originJSON)
	if s == "" {
		return nil
	}
	return core.SHA256([]byte(s))
}

// ParsePacketOriginRecord decodes a fragment's stored OriginJSON string.
func ParsePacketOriginRecord(originJSON string) (PacketOriginRecord, error) {
	var rec PacketOriginRecord
	if err := json.Unmarshal([]byte(strings.TrimSpace(originJSON)), &rec); err != nil {
		return PacketOriginRecord{}, fmt.Errorf("memrepo: invalid origin_json: %w", err)
	}
	return rec, nil
}

func wireFromCapsule(capObj *MemoryCapsule) MemoryPacketWire {
	hdr := PacketHeader{
		Network:        capObj.Network,
		OriginRepo:     capObj.Repo,
		Branch:         capObj.Branch,
		GenesisPub:     capObj.GenesisPub,
		GenesisShardID: capObj.GenesisShardID,
		OwnerPub:       capObj.OwnerPub,
		BaseCommit:     capObj.BaseCommit,
		HeadCommit:     capObj.HeadCommit,
		BaseAnchorN:    capObj.BaseAnchorN,
		BaseAnchorTxID: capObj.BaseAnchorTxID,
		BaseStateQ:     capObj.BaseStateQ,
		BasePhase:      capObj.BasePhase,
		BaseMmrRoot:    capObj.BaseMmrRoot,
		OwnerSync:      capObj.OwnerSync,
		SelfContained:  capObj.SelfContained,
		CreatedAt:      capObj.ExportedAt,
	}
	if hdr.Branch == "" {
		hdr.Branch = DefaultBranch
	}
	return MemoryPacketWire{
		Format: MemoryPacketFormat,
		Header: hdr,
		Inputs: PacketInputs{
			Origins: capObj.Origins,
			Parents: capObj.Parents,
		},
		Outputs: PacketOutputs{
			Fragments: capObj.Fragments,
			Blobs:     capObj.Blobs,
		},
		Witnesses: PacketWitnesses{
			Commits:           capObj.Commits,
			Trees:             capObj.Trees,
			Transitions:       capObj.Transitions,
			Anchors:           capObj.Anchors,
			AnchorConsistency: capObj.AnchorConsistency,
			BatchProofs:       capObj.BatchProofs,
		},
	}
}

func capsuleFromWire(w MemoryPacketWire) *MemoryCapsule {
	return &MemoryCapsule{
		Format:            w.Format,
		PacketID:          w.Header.PacketID,
		Network:           w.Header.Network,
		Repo:              w.Header.OriginRepo,
		Branch:            w.Header.Branch,
		GenesisPub:        w.Header.GenesisPub,
		GenesisShardID:    w.Header.GenesisShardID,
		OwnerPub:          w.Header.OwnerPub,
		BaseCommit:        w.Header.BaseCommit,
		HeadCommit:        w.Header.HeadCommit,
		BaseAnchorN:       w.Header.BaseAnchorN,
		BaseAnchorTxID:    w.Header.BaseAnchorTxID,
		BaseStateQ:        w.Header.BaseStateQ,
		BasePhase:         w.Header.BasePhase,
		BaseMmrRoot:       w.Header.BaseMmrRoot,
		OwnerSync:         w.Header.OwnerSync,
		SelfContained:     w.Header.SelfContained,
		ExportedAt:        w.Header.CreatedAt,
		Origins:           w.Inputs.Origins,
		Parents:           w.Inputs.Parents,
		Fragments:         w.Outputs.Fragments,
		Blobs:             w.Outputs.Blobs,
		Commits:           w.Witnesses.Commits,
		Trees:             w.Witnesses.Trees,
		Transitions:       w.Witnesses.Transitions,
		Anchors:           w.Witnesses.Anchors,
		AnchorConsistency: w.Witnesses.AnchorConsistency,
		BatchProofs:       w.Witnesses.BatchProofs,
		Trailer:           w.Trailer,
	}
}

// ComputePacketID computes the canonical non-circular DSHA-256 digest of a MemoryPacketWire
// with Header.PacketID cleared and Trailer excluded.
func ComputePacketID(w *MemoryPacketWire) ([]byte, error) {
	if w == nil {
		return nil, errors.New("memrepo: nil packet")
	}
	cp := *w
	cp.Header.PacketID = ""
	cp.Trailer = nil
	canon, err := core.CanonicalJSON(cp)
	if err != nil {
		return nil, fmt.Errorf("memrepo: canonical packet: %w", err)
	}
	return core.DSHA256(core.Concat(TagMemoryPacket, canon)), nil
}

// OriginEntryForFragment constructs a PacketOriginEntry from either an already-imported fragment's
// immutable OriginJSON (preserving original creator + prior hops) or a fresh origin fragment.
func OriginEntryForFragment(f store.FragmentRecord, fallbackOriginShard string) (PacketOriginEntry, []PacketParentRef, error) {
	if s := strings.TrimSpace(f.OriginJSON); s != "" {
		rec, err := ParsePacketOriginRecord(s)
		if err != nil {
			return PacketOriginEntry{}, nil, err
		}
		if rec.Origin.OriginHDP == "" {
			rec.Origin.OriginHDP = strings.ToLower(strings.TrimSpace(f.HDP))
		}
		return rec.Origin, rec.Parents, nil
	}
	origSigner := ""
	if len(f.Provenance) > 0 {
		if prov, pErr := core.ParseProvenance(f.Provenance); pErr == nil {
			origSigner = strings.ToLower(strings.TrimSpace(prov.SignerPub))
		}
	}
	shard := strings.TrimSpace(f.Shard)
	if shard == "" {
		shard = strings.TrimSpace(fallbackOriginShard)
	}
	return PacketOriginEntry{
		OriginShard:      shard,
		OriginSeq:        f.Seq,
		OriginHDP:        strings.ToLower(strings.TrimSpace(f.HDP)),
		OriginLeaf:       strings.ToLower(strings.TrimSpace(f.Leaf)),
		OriginSignerPub:  origSigner,
		OriginBatchN:     f.BatchN,
		OriginLeafIndex:  f.LeafIndex,
		OriginAnchorTxID: strings.TrimSpace(f.AnchorTxID),
		Bundled:          true,
	}, nil, nil
}
