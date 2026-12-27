package memrepo

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
)

// ErrMemoryPacketLockedVaultForbidden blocks exporting or importing Vault Access Level fragments in foreign MemoryPackets.
var ErrMemoryPacketLockedVaultForbidden = errors.New("memory: Vault Access Level fragments cannot be transferred in a foreign MemoryPacket")

// PacketOriginBuildOpts configures per-fragment origin, Metanet NodePub/Sig(P_parent), & TransferHop stamping.
type PacketOriginBuildOpts struct {
	SignerPub, RecipientPubHex, PaymentCommitment, OriginShardTag string
	FromHandle, ToHandle, ViaHub, OfferID                         string
	SignDigest                                                    func([]byte) ([]byte, error)
	NodePubBySeq, ParentNodeBySeq                                 map[int64]string
	NodeSignDigest                                                func(nodePubHex string, digest []byte) ([]byte, error)
	OwnerSync                                                     bool
}

func resolvePacketGenesisShardTag(pkt *MemoryPacket, explicitTag string) string {
	if tag := strings.ToLower(strings.TrimSpace(explicitTag)); len(tag) == 64 {
		return tag
	}
	if pkt == nil {
		return ""
	}
	for _, anc := range pkt.Anchors {
		if anc.N == 0 {
			if raw, err := hex.DecodeString(strings.TrimSpace(anc.TxID)); err == nil && len(raw) == 32 {
				return core.ComputeAnchorShardTag(raw)
			}
		}
	}
	if pkt.BaseAnchorN == 0 {
		if raw, err := hex.DecodeString(strings.TrimSpace(pkt.BaseAnchorTxID)); err == nil && len(raw) == 32 {
			return core.ComputeAnchorShardTag(raw)
		}
	}
	return ""
}

func signParentEdgeIfHeld(ref *PacketParentRef, selfPub string, opts PacketOriginBuildOpts) error {
	sigHex, err := core.SignMetanetParentEdge(core.MetanetParentEdgePayload{
		Kind: ref.Kind, OriginShard: ref.OriginShard, OriginSeq: ref.OriginSeq,
		TargetHDP: ref.TargetHDP, TargetLeaf: ref.TargetLeaf,
		ParentNodePub: ref.ParentNodePub, ChildNodePub: ref.ChildNodePub, ChildOriginHDP: ref.ChildOriginHDP,
	}, selfPub, opts.SignDigest, opts.NodeSignDigest)
	if err == nil && sigHex != "" {
		ref.ParentEdgeSigHex = sigHex
	}
	return err
}

// PopulatePacketOriginsAndHops extracts immutable per-fragment origins, computes Metanet NodePub/MetanetNodeID,
// signs Sig(P_parent) on authoritative parent edges where k_parent is held, and appends TransferHops.
func PopulatePacketOriginsAndHops(pkt *MemoryPacket, opts PacketOriginBuildOpts) error {
	selfPub := strings.ToLower(strings.TrimSpace(opts.SignerPub))
	recipPub := strings.ToLower(strings.TrimSpace(opts.RecipientPubHex))
	payCommit := strings.ToLower(strings.TrimSpace(opts.PaymentCommitment))
	genShardTag := resolvePacketGenesisShardTag(pkt, opts.OriginShardTag)
	origins := make([]PacketOriginEntry, 0, len(pkt.Fragments))
	var parents []PacketParentRef
	hdpBySeq := make(map[int64]string, len(pkt.Fragments))
	leafBySeq := make(map[int64]string, len(pkt.Fragments))
	nodePubBySeq := make(map[int64]string, len(pkt.Fragments)+len(opts.ParentNodeBySeq))
	for k, v := range opts.ParentNodeBySeq {
		nodePubBySeq[k] = strings.ToLower(strings.TrimSpace(v))
	}
	for _, f := range pkt.Fragments {
		if f.Seq > 0 && f.HDP != "" {
			hdpBySeq[f.Seq] = strings.ToLower(strings.TrimSpace(f.HDP))
			leafBySeq[f.Seq] = strings.ToLower(strings.TrimSpace(f.Leaf))
		}
	}
	for _, f := range pkt.Fragments {
		if f.Forgotten {
			continue
		}
		orig, existingParents, err := OriginEntryForFragment(f, pkt.Repo)
		if err != nil {
			return fmt.Errorf("memory: extract origin seq=%d: %w", f.Seq, err)
		}
		if strings.TrimSpace(f.OriginJSON) != "" {
			if err := VerifyTransferHopChain(orig, "", false); err != nil {
				return fmt.Errorf("memory: fragment seq=%d %w", f.Seq, err)
			}
		} else {
			if selfPub != "" {
				orig.OriginSignerPub = selfPub
			}
			if orig.OriginShardTag == "" {
				if genShardTag != "" {
					orig.OriginShardTag = genShardTag
				} else if orig.OriginBatchN == 0 {
					if raw, dErr := hex.DecodeString(strings.TrimSpace(orig.OriginAnchorTxID)); dErr == nil && len(raw) == 32 {
						orig.OriginShardTag = core.ComputeAnchorShardTag(raw)
					}
				}
			}
			if explicit := strings.ToLower(strings.TrimSpace(opts.NodePubBySeq[f.Seq])); explicit != "" {
				orig.NodePub = explicit
			} else if f.Supersedes > 0 && nodePubBySeq[f.Supersedes] != "" {
				orig.NodePub = nodePubBySeq[f.Supersedes]
			} else if orig.NodePub == "" {
				orig.NodePub = strings.ToLower(strings.TrimSpace(orig.OriginSignerPub))
			}
		}
		if orig.NodePub != "" {
			nodePubBySeq[f.Seq] = orig.NodePub
			if verHex := core.SelectMetanetVersionHex(orig.OriginAnchorTxID, orig.OriginLeaf, orig.OriginHDP); verHex != "" {
				if nid, nErr := core.ComputeMetanetNodeID(orig.NodePub, verHex); nErr == nil {
					orig.MetanetNodeID = nid
				}
			}
		}
		parents = append(parents, existingParents...)
		if !opts.OwnerSync && selfPub != "" && opts.SignDigest != nil {
			prevHash := ""
			if len(orig.Hops) > 0 {
				prevHash = previousHopLinkHex(orig.Hops[len(orig.Hops)-1])
			}
			hop := TransferHop{
				FromPub:           selfPub,
				ToPub:             recipPub,
				FromHandle:        strings.TrimSpace(opts.FromHandle),
				ToHandle:          strings.TrimSpace(opts.ToHandle),
				ViaHub:            strings.TrimRight(strings.TrimSpace(opts.ViaHub), "/"),
				OfferID:           strings.TrimSpace(opts.OfferID),
				PrevPacketHash:    prevHash,
				PaymentCommitment: payCommit,
				Time:              pkt.ExportedAt,
			}
			if err := SignTransferHop(orig.OriginLeaf, orig.OriginHDP, &hop, opts.SignDigest); err != nil {
				return err
			}
			orig.Hops = append(orig.Hops, hop)
		}
		origins = append(origins, orig)
		if len(existingParents) == 0 {
			if f.Supersedes > 0 {
				pNodePub := nodePubBySeq[f.Supersedes]
				if pNodePub == "" {
					pNodePub = orig.NodePub
				}
				supRef := PacketParentRef{
					ChildOriginHDP: orig.OriginHDP, ChildNodePub: orig.NodePub,
					OriginShard: orig.OriginShard, OriginSeq: f.Supersedes,
					TargetHDP: hdpBySeq[f.Supersedes], TargetLeaf: leafBySeq[f.Supersedes],
					ParentNodePub: pNodePub, Kind: "supersedes",
					Bundled: hdpBySeq[f.Supersedes] != "", Redacted: hdpBySeq[f.Supersedes] == "",
				}
				if err := signParentEdgeIfHeld(&supRef, selfPub, opts); err != nil {
					return err
				}
				parents = append(parents, supRef)
			}
			_, derivedRefs := RebindPacketParentRefsWithNodes(orig.OriginHDP, f.DerivedFromIDs, pkt.Repo, pkt.Repo, ParentRebindNodeMap{
				ChildNodePub: orig.NodePub, OriginHDPBySeq: hdpBySeq, ParentNodeBySeq: nodePubBySeq,
			})
			for i := range derivedRefs {
				dr := &derivedRefs[i]
				if dr.OriginSeq > 0 && dr.TargetLeaf == "" && strings.EqualFold(dr.OriginShard, pkt.Repo) {
					dr.TargetLeaf = leafBySeq[dr.OriginSeq]
				}
				if dr.ParentNodePub == "" && strings.EqualFold(dr.OriginShard, pkt.Repo) && selfPub != "" {
					dr.ParentNodePub = selfPub
				}
				dr.Kind = "refines"
				if err := signParentEdgeIfHeld(dr, selfPub, opts); err != nil {
					return err
				}
				if dr.ParentEdgeSigHex == "" {
					dr.Kind = "cites"
				}
			}
			parents = append(parents, derivedRefs...)
		}
	}
	pkt.Origins, pkt.Parents = origins, parents
	return nil
}

func previousHopLinkHex(prev TransferHop) string {
	b, _ := hex.DecodeString(strings.TrimSpace(prev.SigHex))
	if len(b) == 0 {
		b = []byte(prev.FromPub + ":" + prev.ToPub)
	}
	return core.ToHex(core.SHA256(b))
}

// RedactMemoryPacketAboveZone strips segment plaintext & salts for Zone > maxZone inside SegmentedFragmentPayloads.
func RedactMemoryPacketAboveZone(pkt *MemoryPacket, maxZone uint8) error {
	if pkt == nil {
		return nil
	}
	redactedByRoot := make(map[string][]byte)
	for i := range pkt.Fragments {
		f := &pkt.Fragments[i]
		if f.Forgotten {
			continue
		}
		enc, segRoot, ok, err := core.RedactFragmentDataAboveZone(f.Data, f.Provenance, maxZone)
		if err != nil {
			return fmt.Errorf("memrepo: redact segmented fragment seq=%d: %w", f.Seq, err)
		}
		if ok {
			f.Data = enc
			redactedByRoot[strings.ToLower(strings.TrimSpace(segRoot))] = enc
		}
	}
	for bh, b := range pkt.Blobs {
		if b.Redacted || b.Encrypted || len(b.Inline) == 0 {
			continue
		}
		if enc, ok := redactedByRoot[strings.ToLower(strings.TrimSpace(b.ContentSHA256))]; ok {
			b.Inline = enc
			pkt.Blobs[bh] = b
		}
	}
	return nil
}

// VerifyPacketOwnerVaultRelease verifies a packet's recipient-bound OwnerVaultRelease against
// either pkt.OwnerPub or the immutable OriginSignerPub / verified commit author key that created
// the Vault fragment (handling BRC-100 wallets whose SigningPubKeyHex differs from IdentityPubHex).
func VerifyPacketOwnerVaultRelease(pkt *MemoryPacket, recipientPubHex string) error {
	if pkt == nil {
		return errors.New("memrepo: nil packet")
	}
	if err := VerifyOwnerVaultRelease(pkt.VaultRelease, pkt.OwnerPub, recipientPubHex); err == nil {
		return nil
	}
	var authorPub string
	for _, orig := range pkt.Origins {
		if s := strings.ToLower(strings.TrimSpace(orig.OriginSignerPub)); s != "" {
			if authorPub == "" {
				authorPub = s
			} else if authorPub != s {
				return errors.New("memrepo: mixed origin signers in Vault release packet")
			}
		}
	}
	if authorPub == "" && len(pkt.Commits) > 0 {
		authorPub = strings.ToLower(strings.TrimSpace(pkt.Commits[0].AuthorPub))
	}
	if authorPub != "" && !strings.EqualFold(authorPub, pkt.OwnerPub) {
		return VerifyOwnerVaultRelease(pkt.VaultRelease, authorPub, recipientPubHex)
	}
	return VerifyOwnerVaultRelease(pkt.VaultRelease, pkt.OwnerPub, recipientPubHex)
}

// ValidateForeignPacketSafety enforces Vault Access Level exclusion (unless attested by an explicit
// recipient-bound OwnerVaultRelease signature) and per-fragment TransferHop verification.
func ValidateForeignPacketSafety(pkt *MemoryPacket, recipientPubHex string, lockedLevel int) error {
	if pkt == nil {
		return nil
	}
	hasVault := false
	for _, f := range pkt.Fragments {
		if !f.Forgotten && f.Level >= lockedLevel {
			hasVault = true
			break
		}
	}
	if hasVault {
		if err := VerifyPacketOwnerVaultRelease(pkt, recipientPubHex); err != nil {
			return fmt.Errorf("%w: %w", ErrMemoryPacketLockedVaultForbidden, err)
		}
	}
	for _, orig := range pkt.Origins {
		if err := VerifyTransferHopChain(orig, recipientPubHex, true); err != nil {
			return err
		}
	}
	return nil
}

type ImportOriginCtx struct {
	Packet              *MemoryPacket
	TargetRepo          string
	IsForeignImport     bool
	OriginByHDP         map[string]PacketOriginEntry
	LocalSeqByOriginSeq map[int64]int64
	LocalSeqByNodePub   map[string]int64
	OriginHDPBySeq      map[int64]string
}

func hasMatchingParentRef(refs []PacketParentRef, originShard string, originSeq int64, kind string) bool {
	for _, r := range refs {
		if r.OriginSeq == originSeq && strings.EqualFold(r.OriginShard, originShard) && (kind == "" || strings.EqualFold(r.Kind, kind)) {
			return true
		}
	}
	return false
}

// ApplyImportedFragmentOrigin attaches immutable OriginJSON onto f before local custody fields are cleared.
func ApplyImportedFragmentOrigin(f *store.FragmentRecord, oc ImportOriginCtx) error {
	origHDP := strings.ToLower(strings.TrimSpace(f.HDP))
	origEntry, hasOrig := oc.OriginByHDP[origHDP]
	if !hasOrig {
		origEntry, _, _ = OriginEntryForFragment(*f, oc.Packet.Repo)
	}
	var fragParents []PacketParentRef
	parentNodeBySeq := make(map[int64]string)
	for _, p := range oc.Packet.Parents {
		if p.OriginSeq > 0 && p.ParentNodePub != "" {
			parentNodeBySeq[p.OriginSeq] = strings.ToLower(strings.TrimSpace(p.ParentNodePub))
		}
		if p.ChildOriginHDP == "" || strings.EqualFold(strings.TrimSpace(p.ChildOriginHDP), origHDP) {
			fragParents = append(fragParents, p)
		}
	}
	if f.Supersedes > 0 {
		mapped, ok := oc.LocalSeqByOriginSeq[f.Supersedes]
		if (!ok || mapped <= 0) && oc.LocalSeqByNodePub != nil && origEntry.NodePub != "" {
			mapped, ok = oc.LocalSeqByNodePub[strings.ToLower(strings.TrimSpace(origEntry.NodePub))]
		}
		if ok && mapped > 0 {
			if !hasMatchingParentRef(fragParents, oc.Packet.Repo, f.Supersedes, "supersedes") {
				fragParents = append(fragParents, PacketParentRef{ChildOriginHDP: origHDP, ChildNodePub: origEntry.NodePub, OriginShard: oc.Packet.Repo, OriginSeq: f.Supersedes, TargetHDP: oc.OriginHDPBySeq[f.Supersedes], ParentNodePub: origEntry.NodePub, Kind: "supersedes", Bundled: true})
			}
			f.Supersedes = mapped
		} else if oc.IsForeignImport || !strings.EqualFold(oc.TargetRepo, oc.Packet.Repo) {
			if !hasMatchingParentRef(fragParents, oc.Packet.Repo, f.Supersedes, "supersedes") {
				fragParents = append(fragParents, PacketParentRef{ChildOriginHDP: origHDP, ChildNodePub: origEntry.NodePub, OriginShard: oc.Packet.Repo, OriginSeq: f.Supersedes, TargetHDP: oc.OriginHDPBySeq[f.Supersedes], ParentNodePub: origEntry.NodePub, Kind: "supersedes", Redacted: true})
			}
			f.Supersedes = 0
		}
	}
	if len(f.DerivedFromIDs) > 0 {
		reboundIDs, derivedParents := RebindPacketParentRefsWithNodes(origHDP, f.DerivedFromIDs, oc.Packet.Repo, oc.TargetRepo, ParentRebindNodeMap{
			ChildNodePub: origEntry.NodePub, LocalSeqByOriginSeq: oc.LocalSeqByOriginSeq,
			OriginHDPBySeq: oc.OriginHDPBySeq, ParentNodeBySeq: parentNodeBySeq, LocalSeqByNodePub: oc.LocalSeqByNodePub,
		})
		f.DerivedFromIDs = reboundIDs
		for _, dp := range derivedParents {
			if !hasMatchingParentRef(fragParents, dp.OriginShard, dp.OriginSeq, "") {
				fragParents = append(fragParents, dp)
			}
		}
	}
	if !oc.IsForeignImport {
		return nil
	}
	origJSON, err := CanonicalOriginJSON(origEntry, fragParents)
	if err != nil {
		return fmt.Errorf("memory: serialize origin seq=%d: %w", f.Seq, err)
	}
	f.OriginJSON = origJSON
	return nil
}

// IndexPacketOriginsAndHDPs indexes a capsule's Origins and fragment HDPs for fast import hydration.
func IndexPacketOriginsAndHDPs(capObj *MemoryPacket) (map[string]PacketOriginEntry, map[int64]string) {
	originByHDP, hdpBySeq := make(map[string]PacketOriginEntry, len(capObj.Origins)), make(map[int64]string, len(capObj.Fragments))
	for _, o := range capObj.Origins {
		if k := strings.ToLower(strings.TrimSpace(o.OriginHDP)); k != "" {
			originByHDP[k] = o
		}
	}
	for _, f := range capObj.Fragments {
		if f.Seq > 0 && f.HDP != "" {
			hdpBySeq[f.Seq] = strings.ToLower(strings.TrimSpace(f.HDP))
		}
	}
	return originByHDP, hdpBySeq
}
