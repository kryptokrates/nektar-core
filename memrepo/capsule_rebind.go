package memrepo

import (
	"fmt"
	"strconv"
	"strings"
)

// RebindDerivedFromIDs remaps originRepo-scoped DerivedFromIDs onto targetRepo using localSeqByOriginSeq.
func RebindDerivedFromIDs(ids []string, originRepo, targetRepo string, localSeqByOriginSeq map[int64]int64) []string {
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		sp, sqStr, hasHash := strings.Cut(s, "#")
		if !hasHash {
			sp, sqStr = originRepo, s
		}
		if !strings.EqualFold(sp, originRepo) && sp != "" {
			out = append(out, s)
			continue
		}
		origSeq, err := strconv.ParseInt(strings.TrimSpace(sqStr), 10, 64)
		if err != nil || origSeq <= 0 {
			continue
		}
		if localSeq, ok := localSeqByOriginSeq[origSeq]; ok && localSeq > 0 {
			out = append(out, fmt.Sprintf("%s#%d", targetRepo, localSeq))
		} else if strings.EqualFold(targetRepo, originRepo) {
			out = append(out, s)
		}
	}
	return out
}
