package memrepo

import (
	"fmt"
	"strconv"
	"strings"
)

// ParentRebindNodeMap supplies origin-seq, HDP, and Metanet NodePub indices for cross-repo logical node resolution.
type ParentRebindNodeMap struct {
	ChildNodePub        string
	LocalSeqByOriginSeq map[int64]int64
	OriginHDPBySeq      map[int64]string
	ParentNodeBySeq     map[int64]string
	LocalSeqByNodePub   map[string]int64
}

func (n ParentRebindNodeMap) resolveNode(pub string) (int64, bool) {
	if p := strings.ToLower(strings.TrimSpace(pub)); p != "" && n.LocalSeqByNodePub != nil {
		sq, ok := n.LocalSeqByNodePub[p]
		return sq, ok && sq > 0
	}
	return 0, false
}

// RebindDerivedFromIDs remaps originRepo-scoped DerivedFromIDs onto targetRepo using localSeqByOriginSeq.
func RebindDerivedFromIDs(ids []string, originRepo, targetRepo string, localSeqByOriginSeq map[int64]int64) []string {
	rebound, _ := RebindPacketParentRefs("", ids, originRepo, targetRepo, localSeqByOriginSeq, nil)
	return rebound
}

// RebindDerivedFromIDsWithNodes remaps DerivedFromIDs using both localSeqByOriginSeq and logical Metanet NodePub identity.
func RebindDerivedFromIDsWithNodes(ids []string, originRepo, targetRepo string, localSeqByOriginSeq map[int64]int64, nodes ParentRebindNodeMap) []string {
	nodes.LocalSeqByOriginSeq = localSeqByOriginSeq
	rebound, _ := RebindPacketParentRefsWithNodes("", ids, originRepo, targetRepo, nodes)
	return rebound
}

// RebindPacketParentRefs remaps bundled originRepo-scoped parent IDs onto targetRepo without dropping unbundled refs.
func RebindPacketParentRefs(childOriginHDP string, ids []string, originRepo, targetRepo string, localSeqByOriginSeq map[int64]int64, originHDPBySeq map[int64]string) ([]string, []PacketParentRef) {
	return RebindPacketParentRefsWithNodes(childOriginHDP, ids, originRepo, targetRepo, ParentRebindNodeMap{
		LocalSeqByOriginSeq: localSeqByOriginSeq,
		OriginHDPBySeq:      originHDPBySeq,
	})
}

func (n ParentRebindNodeMap) rebindSingle(s, childHDP, originRepo, targetRepo string) (string, PacketParentRef) {
	childPub := strings.ToLower(strings.TrimSpace(n.ChildNodePub))
	if after, ok := strings.CutPrefix(strings.ToLower(s), "metanet:"); ok {
		nodePub := strings.TrimSpace(after)
		localSeq, matched := n.resolveNode(nodePub)
		reb := ""
		if matched {
			reb = fmt.Sprintf("%s#%d", targetRepo, localSeq)
		}
		return reb, PacketParentRef{ChildOriginHDP: childHDP, ChildNodePub: childPub, OriginShard: originRepo, ParentNodePub: nodePub, Kind: "cites", Bundled: matched}
	}
	sp, sqStr, hasHash := strings.Cut(s, "#")
	if !hasHash {
		sp, sqStr = originRepo, s
	}
	origSeq, err := strconv.ParseInt(strings.TrimSpace(sqStr), 10, 64)
	if err != nil || origSeq <= 0 {
		return "", PacketParentRef{ChildOriginHDP: childHDP, ChildNodePub: childPub, OriginShard: sp, TargetHDP: s, Kind: "cites"}
	}
	var pNodePub, tHDP string
	if n.ParentNodeBySeq != nil {
		pNodePub = strings.ToLower(strings.TrimSpace(n.ParentNodeBySeq[origSeq]))
	}
	if !strings.EqualFold(sp, originRepo) && sp != "" {
		reb := s
		if localSeq, matched := n.resolveNode(pNodePub); matched {
			reb = fmt.Sprintf("%s#%d", targetRepo, localSeq)
		}
		return reb, PacketParentRef{ChildOriginHDP: childHDP, ChildNodePub: childPub, OriginShard: sp, OriginSeq: origSeq, ParentNodePub: pNodePub, Kind: "cites"}
	}
	if n.OriginHDPBySeq != nil {
		tHDP = strings.ToLower(strings.TrimSpace(n.OriginHDPBySeq[origSeq]))
	}
	localSeq, ok := n.LocalSeqByOriginSeq[origSeq]
	if (!ok || localSeq <= 0) && pNodePub != "" {
		localSeq, ok = n.resolveNode(pNodePub)
	}
	if ok && localSeq > 0 {
		return fmt.Sprintf("%s#%d", targetRepo, localSeq), PacketParentRef{ChildOriginHDP: childHDP, ChildNodePub: childPub, OriginShard: originRepo, OriginSeq: origSeq, TargetHDP: tHDP, ParentNodePub: pNodePub, Kind: "cites", Bundled: true}
	}
	reb := ""
	if strings.EqualFold(targetRepo, originRepo) {
		reb = s
	}
	return reb, PacketParentRef{ChildOriginHDP: childHDP, ChildNodePub: childPub, OriginShard: originRepo, OriginSeq: origSeq, TargetHDP: tHDP, ParentNodePub: pNodePub, Kind: "cites", Redacted: true}
}

// RebindPacketParentRefsWithNodes remaps parent IDs using origin-seq mapping first and logical Metanet NodePub across repos.
func RebindPacketParentRefsWithNodes(childOriginHDP string, ids []string, originRepo, targetRepo string, nodes ParentRebindNodeMap) ([]string, []PacketParentRef) {
	rebound := make([]string, 0, len(ids))
	var parentRefs []PacketParentRef
	childHDP := strings.ToLower(strings.TrimSpace(childOriginHDP))
	for _, raw := range ids {
		if s := strings.TrimSpace(raw); s != "" {
			reb, ref := nodes.rebindSingle(s, childHDP, originRepo, targetRepo)
			if reb != "" {
				rebound = append(rebound, reb)
			}
			parentRefs = append(parentRefs, ref)
		}
	}
	return rebound, parentRefs
}
