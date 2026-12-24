package memrepo

import (
	"fmt"
	"strconv"
	"strings"
)

// RebindDerivedFromIDs remaps originRepo-scoped DerivedFromIDs onto targetRepo using localSeqByOriginSeq.
func RebindDerivedFromIDs(ids []string, originRepo, targetRepo string, localSeqByOriginSeq map[int64]int64) []string {
	rebound, _ := RebindPacketParentRefs("", ids, originRepo, targetRepo, localSeqByOriginSeq, nil)
	return rebound
}

// RebindPacketParentRefs remaps bundled originRepo-scoped parent IDs onto targetRepo while NEVER
// silently dropping unbundled or cross-repo references (returned as hash-preserving PacketParentRefs).
func RebindPacketParentRefs(
	childOriginHDP string,
	ids []string,
	originRepo, targetRepo string,
	localSeqByOriginSeq map[int64]int64,
	originHDPBySeq map[int64]string,
) (rebound []string, parentRefs []PacketParentRef) {
	rebound = make([]string, 0, len(ids))
	for _, raw := range ids {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		sp, sqStr, hasHash := strings.Cut(s, "#")
		if !hasHash {
			sp, sqStr = originRepo, s
		}
		origSeq, err := strconv.ParseInt(strings.TrimSpace(sqStr), 10, 64)
		if err != nil || origSeq <= 0 {
			parentRefs = append(parentRefs, PacketParentRef{
				ChildOriginHDP: strings.ToLower(strings.TrimSpace(childOriginHDP)),
				OriginShard:    sp,
				TargetHDP:      s,
				Kind:           "derived_from",
				Bundled:        false,
			})
			continue
		}
		if !strings.EqualFold(sp, originRepo) && sp != "" {
			rebound = append(rebound, s)
			parentRefs = append(parentRefs, PacketParentRef{
				ChildOriginHDP: strings.ToLower(strings.TrimSpace(childOriginHDP)),
				OriginShard:    sp,
				OriginSeq:      origSeq,
				Kind:           "derived_from",
				Bundled:        false,
			})
			continue
		}
		tHDP := ""
		if originHDPBySeq != nil {
			tHDP = strings.ToLower(strings.TrimSpace(originHDPBySeq[origSeq]))
		}
		if localSeq, ok := localSeqByOriginSeq[origSeq]; ok && localSeq > 0 {
			rebound = append(rebound, fmt.Sprintf("%s#%d", targetRepo, localSeq))
			parentRefs = append(parentRefs, PacketParentRef{
				ChildOriginHDP: strings.ToLower(strings.TrimSpace(childOriginHDP)),
				OriginShard:    originRepo,
				OriginSeq:      origSeq,
				TargetHDP:      tHDP,
				Kind:           "derived_from",
				Bundled:        true,
			})
		} else {
			if strings.EqualFold(targetRepo, originRepo) {
				rebound = append(rebound, s)
			}
			parentRefs = append(parentRefs, PacketParentRef{
				ChildOriginHDP: strings.ToLower(strings.TrimSpace(childOriginHDP)),
				OriginShard:    originRepo,
				OriginSeq:      origSeq,
				TargetHDP:      tHDP,
				Kind:           "derived_from",
				Bundled:        false,
				Redacted:       true,
			})
		}
	}
	return rebound, parentRefs
}
