package memrepo

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
)

var (
	// ErrMemoryPacketLockedVaultForbidden blocks exporting or importing Locked Vault fragments in foreign MemoryPackets.
	ErrMemoryPacketLockedVaultForbidden = errors.New("memory: Locked Vault fragments cannot be transferred in a foreign MemoryPacket")
)

// PacketOriginBuildOpts configures per-fragment origin & TransferHop stamping on MemoryPacket export.
type PacketOriginBuildOpts struct {
	SignerPub         string
	SignDigest        func([]byte) ([]byte, error)
	RecipientPubHex   string
	PaymentCommitment string
	OriginShardTag    string
	OwnerSync         bool
}

func resolvePacketGenesisShardTag(pkt *MemoryPacket, explicitTag string) string {
	if tag := strings.ToLower(strings.TrimSpace(explicitTag)); len(tag) == 64 {
		return tag
	}
	if pkt == nil {
		return ""
	}
	for _, anc := range pkt.Anchors {
		if anc.N != 0 {
			continue
		}
		if raw, err := hex.DecodeString(strings.TrimSpace(anc.TxID)); err == nil && len(raw) == 32 {
			return core.ComputeAnchorShardTag(raw)
		}
	}
	if pkt.BaseAnchorN != 0 {
		return ""
	}
	raw, err := hex.DecodeString(strings.TrimSpace(pkt.BaseAnchorTxID))
	if err != nil || len(raw) != 32 {
		return ""
	}
	return core.ComputeAnchorShardTag(raw)
}

// PopulatePacketOriginsAndHops extracts immutable per-fragment origins (re-verifying stored OriginJSON
// and prior hop chains), collects unbundled parent refs, and appends one signed TransferHop per fragment.
func PopulatePacketOriginsAndHops(pkt *MemoryPacket, opts PacketOriginBuildOpts) error {
	selfPub := strings.ToLower(strings.TrimSpace(opts.SignerPub))
	recipPub := strings.ToLower(strings.TrimSpace(opts.RecipientPubHex))
	payCommit := strings.ToLower(strings.TrimSpace(opts.PaymentCommitment))
	genShardTag := resolvePacketGenesisShardTag(pkt, opts.OriginShardTag)
	origins := make([]PacketOriginEntry, 0, len(pkt.Fragments))
	var parents []PacketParentRef
	hdpBySeq := make(map[int64]string, len(pkt.Fragments))
	for _, f := range pkt.Fragments {
		if f.Seq > 0 && f.HDP != "" {
			hdpBySeq[f.Seq] = strings.ToLower(strings.TrimSpace(f.HDP))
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
				// Bind fresh origin entry to the node identity key signing hop[0].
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
				parents = append(parents, PacketParentRef{
					ChildOriginHDP: orig.OriginHDP, OriginShard: orig.OriginShard, OriginSeq: f.Supersedes,
					TargetHDP: hdpBySeq[f.Supersedes], Kind: "supersedes",
					Bundled: hdpBySeq[f.Supersedes] != "", Redacted: hdpBySeq[f.Supersedes] == "",
				})
			}
			_, derivedRefs := RebindPacketParentRefs(orig.OriginHDP, f.DerivedFromIDs, pkt.Repo, pkt.Repo, nil, hdpBySeq)
			parents = append(parents, derivedRefs...)
		}
	}
	pkt.Origins = origins
	pkt.Parents = parents
	return nil
}

func previousHopLinkHex(prev TransferHop) string {
	b, _ := hex.DecodeString(strings.TrimSpace(prev.SigHex))
	if len(b) == 0 {
		b = []byte(prev.FromPub + ":" + prev.ToPub)
	}
	return core.ToHex(core.SHA256(b))
}

// ValidateForeignPacketSafety enforces Locked Vault exclusion and per-fragment TransferHop
// chain & final-recipient verification on foreign MemoryPacket import.
func ValidateForeignPacketSafety(pkt *MemoryPacket, recipientPubHex string, lockedLevel int) error {
	if pkt == nil {
		return nil
	}
	for _, f := range pkt.Fragments {
		if !f.Forgotten && f.Level >= lockedLevel {
			return fmt.Errorf("%w: seq=%d", ErrMemoryPacketLockedVaultForbidden, f.Seq)
		}
	}
	for _, orig := range pkt.Origins {
		if err := VerifyTransferHopChain(orig, recipientPubHex, true); err != nil {
			return err
		}
	}
	return nil
}

// ImportOriginCtx bundles lookup tables for ApplyImportedFragmentOrigin.
type ImportOriginCtx struct {
	CapObj              *MemoryCapsule
	TargetRepo          string
	IsForeignImport     bool
	OriginByHDP         map[string]PacketOriginEntry
	LocalSeqByOriginSeq map[int64]int64
	OriginHDPBySeq      map[int64]string
}

// ApplyImportedFragmentOrigin attaches immutable OriginJSON (preserving unbundled/redacted parents
// and per-fragment hops) onto f before local custody fields are cleared and Leaf is recomputed.
func ApplyImportedFragmentOrigin(f *store.FragmentRecord, oc ImportOriginCtx) error {
	origHDP := strings.ToLower(strings.TrimSpace(f.HDP))
	origEntry, hasOrig := oc.OriginByHDP[origHDP]
	if !hasOrig {
		origEntry, _, _ = OriginEntryForFragment(*f, oc.CapObj.Repo)
	}
	var fragParents []PacketParentRef
	for _, p := range oc.CapObj.Parents {
		if p.ChildOriginHDP == "" || strings.EqualFold(strings.TrimSpace(p.ChildOriginHDP), origHDP) {
			fragParents = append(fragParents, p)
		}
	}
	if f.Supersedes > 0 {
		if mapped, ok := oc.LocalSeqByOriginSeq[f.Supersedes]; ok {
			fragParents = append(fragParents, PacketParentRef{
				ChildOriginHDP: origHDP, OriginShard: oc.CapObj.Repo, OriginSeq: f.Supersedes,
				TargetHDP: oc.OriginHDPBySeq[f.Supersedes], Kind: "supersedes", Bundled: true,
			})
			f.Supersedes = mapped
		} else if oc.IsForeignImport || !strings.EqualFold(oc.TargetRepo, oc.CapObj.Repo) {
			fragParents = append(fragParents, PacketParentRef{
				ChildOriginHDP: origHDP, OriginShard: oc.CapObj.Repo, OriginSeq: f.Supersedes,
				TargetHDP: oc.OriginHDPBySeq[f.Supersedes], Kind: "supersedes", Bundled: false, Redacted: true,
			})
			f.Supersedes = 0
		}
	}
	if len(f.DerivedFromIDs) > 0 {
		reboundIDs, derivedParents := RebindPacketParentRefs(origHDP, f.DerivedFromIDs, oc.CapObj.Repo, oc.TargetRepo, oc.LocalSeqByOriginSeq, oc.OriginHDPBySeq)
		f.DerivedFromIDs = reboundIDs
		fragParents = append(fragParents, derivedParents...)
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
func IndexPacketOriginsAndHDPs(capObj *MemoryCapsule) (map[string]PacketOriginEntry, map[int64]string) {
	originByHDP := make(map[string]PacketOriginEntry, len(capObj.Origins))
	for _, o := range capObj.Origins {
		if k := strings.ToLower(strings.TrimSpace(o.OriginHDP)); k != "" {
			originByHDP[k] = o
		}
	}
	hdpBySeq := make(map[int64]string, len(capObj.Fragments))
	for _, f := range capObj.Fragments {
		if f.Seq > 0 && f.HDP != "" {
			hdpBySeq[f.Seq] = strings.ToLower(strings.TrimSpace(f.HDP))
		}
	}
	return originByHDP, hdpBySeq
}
