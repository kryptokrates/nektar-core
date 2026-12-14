package memrepo

import (
	"bytes"
	"sort"
	"strings"

	"github.com/sergi/go-diff/diffmatchpatch"

	"github.com/kryptokrates/nektar-core/bstack"
)

// MergeConflict describes an overlapping 3-way text or binary conflict on one file path.
type MergeConflict struct {
	Path       string `json:"path"`
	BaseText   string `json:"baseText,omitempty"`
	OursText   string `json:"oursText,omitempty"`
	TheirsText string `json:"theirsText,omitempty"`
	Binary     bool   `json:"binary,omitempty"`
}

// ThreeWayMergeResult holds either the cleanly merged file contents or the exact conflict set.
type ThreeWayMergeResult struct {
	BaseCommitHash     string               `json:"baseCommitHash,omitempty"`
	MergedFiles        map[string][]byte    `json:"-"`
	PreservedEncrypted map[string]TreeEntry `json:"-"`
	Conflicts          []MergeConflict      `json:"conflicts,omitempty"`
	AutoMerged         []string             `json:"autoMerged,omitempty"`
}

// ThreeWayMergeTrees performs a true LCA 3-way merge using go-git/v5's Commit.MergeBase()
// and line-level 3-way merging (diffmatchpatch). Non-overlapping edits auto-merge cleanly;
// overlapping edits return structured MergeConflicts unless resolved via resolutions or strategy.
//
//nolint:revive // exported API signature
func ThreeWayMergeTrees(
	proj *GoGitProjection,
	dstCommitHash, srcCommitHash string,
	trees map[string]TreeObject,
	blobs map[string]BlobObject,
	objects bstack.ObjectStore,
	resolutions map[string]string,
	strategy string,
) (*ThreeWayMergeResult, error) {
	return ThreeWayMergeCapsuleTrees(proj, dstCommitHash, srcCommitHash, trees, blobs, nil, objects, resolutions, strategy)
}

// ThreeWayMergeCapsuleTrees performs an LCA 3-way merge while honoring `peerRedactedBlobs` (blob hashes
// that were exported as `Redacted: true` `BlobStub`s in the incoming capsule, even if `blobs` already
// holds a local copy of the same hash from another peer).
//
//nolint:revive // exported API signature
func ThreeWayMergeCapsuleTrees(
	proj *GoGitProjection,
	dstCommitHash, srcCommitHash string,
	trees map[string]TreeObject,
	blobs map[string]BlobObject,
	peerRedactedBlobs map[string]bool,
	objects bstack.ObjectStore,
	resolutions map[string]string,
	strategy string,
) (*ThreeWayMergeResult, error) {
	// 1. Find exact Lowest Common Ancestor (MergeBase) via go-git!
	baseCommitHash := findMergeBaseCommitHash(proj, dstCommitHash, srcCommitHash)
	return threeWayMergeWithBaseAndRedacted(threeWayMergeArgs{
		proj:              proj,
		baseCommitHash:    baseCommitHash,
		oursCommitHash:    dstCommitHash,
		theirsCommitHash:  srcCommitHash,
		trees:             trees,
		blobs:             blobs,
		peerRedactedBlobs: peerRedactedBlobs,
		objects:           objects,
		resolutions:       resolutions,
		strategy:          strategy,
	})
}

func findMergeBaseCommitHash(proj *GoGitProjection, dstCommitHash, srcCommitHash string) string {
	if proj == nil || len(proj.Commits) == 0 || dstCommitHash == "" || srcCommitHash == "" {
		return ""
	}
	if _, ok := proj.Commits[dstCommitHash]; !ok {
		return ""
	}
	if _, ok := proj.Commits[srcCommitHash]; !ok {
		return ""
	}
	// BFS from dst to collect all ancestors and their shortest hop distance.
	dstDist := map[string]int{dstCommitHash: 0}
	q := []string{dstCommitHash}
	for len(q) > 0 {
		h := q[0]
		q = q[1:]
		c, ok := proj.Commits[h]
		if !ok {
			continue
		}
		d := dstDist[h] + 1
		for _, p := range c.Parents {
			if p.CommitHash == "" {
				continue
			}
			if _, seen := dstDist[p.CommitHash]; !seen {
				dstDist[p.CommitHash] = d
				q = append(q, p.CommitHash)
			}
		}
	}

	// BFS from src to find the lowest common ancestor (minimum combined distance, tie-broken by newest timestamp).
	srcDist := map[string]int{srcCommitHash: 0}
	q = []string{srcCommitHash}
	bestHash := ""
	bestScore := -1
	bestTS := int64(-1)
	for len(q) > 0 {
		h := q[0]
		q = q[1:]
		sd := srcDist[h]
		if dd, isCommon := dstDist[h]; isCommon {
			score := sd + dd
			ts := proj.Commits[h].Timestamp
			if bestHash == "" || score < bestScore || (score == bestScore && (ts > bestTS || (ts == bestTS && h < bestHash))) {
				bestHash = h
				bestScore = score
				bestTS = ts
			}
			// No ancestor of a common ancestor can be a better (lower) LCA.
			continue
		}
		c, ok := proj.Commits[h]
		if !ok {
			continue
		}
		for _, p := range c.Parents {
			if p.CommitHash == "" {
				continue
			}
			if _, seen := srcDist[p.CommitHash]; !seen {
				srcDist[p.CommitHash] = sd + 1
				q = append(q, p.CommitHash)
			}
		}
	}
	return bestHash
}

type mergeTreeSnapshot struct {
	files   map[string][]byte
	entries map[string]TreeEntry
}

func loadMergeTreeSnapshot(
	proj *GoGitProjection,
	commitHash string,
	trees map[string]TreeObject,
	blobs map[string]BlobObject,
	objects bstack.ObjectStore,
) mergeTreeSnapshot {
	snap := mergeTreeSnapshot{
		files:   make(map[string][]byte),
		entries: make(map[string]TreeEntry),
	}
	if commitHash == "" {
		return snap
	}
	var treeHash string
	if proj != nil {
		if nc, ok := proj.Commits[commitHash]; ok {
			treeHash = nc.TreeHash
		}
	}
	entries, err := FlattenTreeFromMap(treeHash, trees)
	if err != nil {
		return snap
	}
	for _, e := range entries {
		snap.entries[e.Path] = e
		b, bOK := blobs[e.BlobHash]
		if !bOK {
			continue
		}
		if b.Forgotten {
			delete(snap.entries, e.Path)
			continue
		}
		if b.Encrypted || b.Redacted || e.Encrypted {
			e.Encrypted = true
			snap.entries[e.Path] = e
			// Keep encrypted/redacted entry metadata only; do NOT synthesize plaintext bytes.
			continue
		}
		snap.files[e.Path] = ResolveBlobBytes(b, objects)
	}
	return snap
}

func collectSortedMergePaths(base, ours, theirs map[string]TreeEntry) []string {
	allPaths := make(map[string]bool, len(base)+len(ours)+len(theirs))
	for p := range base {
		allPaths[p] = true
	}
	for p := range ours {
		allPaths[p] = true
	}
	for p := range theirs {
		allPaths[p] = true
	}
	sortedPaths := make([]string, 0, len(allPaths))
	for p := range allPaths {
		sortedPaths = append(sortedPaths, p)
	}
	sort.Strings(sortedPaths)
	return sortedPaths
}

func mergeEncryptedPath(res *ThreeWayMergeResult, p, normStrategy string, base, ours, theirs mergeTreeSnapshot) {
	bEntry, hasB := base.entries[p]
	oEntry, hasO := ours.entries[p]
	tEntry, hasT := theirs.entries[p]
	keep := func(has bool, e TreeEntry, raw []byte) {
		if !has {
			return
		}
		if e.Encrypted {
			res.PreservedEncrypted[p] = e
		} else {
			res.MergedFiles[p] = raw
		}
	}
	switch {
	case hasO == hasT && (!hasO || oEntry.BlobHash == tEntry.BlobHash):
		keep(hasO, oEntry, ours.files[p])
	case hasO == hasB && (!hasO || oEntry.BlobHash == bEntry.BlobHash):
		keep(hasT, tEntry, theirs.files[p])
	case hasT == hasB && (!hasT || tEntry.BlobHash == bEntry.BlobHash):
		keep(hasO, oEntry, ours.files[p])
	case normStrategy == "ours":
		keep(hasO, oEntry, ours.files[p])
	case normStrategy == "theirs":
		keep(hasT, tEntry, theirs.files[p])
	default:
		res.Conflicts = append(res.Conflicts, MergeConflict{Path: p, Binary: true})
	}
}

func mergePlaintextPath(res *ThreeWayMergeResult, p, normStrategy string, base, ours, theirs mergeTreeSnapshot) {
	_, hasB := base.entries[p]
	_, hasO := ours.entries[p]
	_, hasT := theirs.entries[p]
	bVal, oVal, tVal := base.files[p], ours.files[p], theirs.files[p]

	// Identical in ours and theirs (including both deleted).
	if hasO == hasT && bytes.Equal(oVal, tVal) {
		if hasO {
			res.MergedFiles[p] = oVal
		}
		return
	}
	// Only theirs changed relative to base -> take theirs.
	if hasO == hasB && bytes.Equal(oVal, bVal) {
		if hasT {
			res.MergedFiles[p] = tVal
		}
		return
	}
	// Only ours changed relative to base -> take ours.
	if hasT == hasB && bytes.Equal(tVal, bVal) {
		if hasO {
			res.MergedFiles[p] = oVal
		}
		return
	}
	// Both sides diverged relative to base!
	if normStrategy == "ours" {
		if hasO {
			res.MergedFiles[p] = oVal
		}
		return
	}
	if normStrategy == "theirs" {
		if hasT {
			res.MergedFiles[p] = tVal
		}
		return
	}
	// Attempt clean non-overlapping line-level 3-way merge for UTF-8 text files.
	isBin := isBinaryBytes(bVal) || isBinaryBytes(oVal) || isBinaryBytes(tVal)
	if hasO && hasT && !isBin {
		if merged, ok := mergeTextThreeWay(string(bVal), string(oVal), string(tVal)); ok {
			res.MergedFiles[p] = []byte(merged)
			res.AutoMerged = append(res.AutoMerged, p)
			return
		}
	}
	res.Conflicts = append(res.Conflicts, MergeConflict{
		Path:       p,
		BaseText:   string(bVal),
		OursText:   string(oVal),
		TheirsText: string(tVal),
		Binary:     isBin,
	})
}

// ThreeWayMergeWithBase performs a line-level 3-way merge given an explicit base commit hash.
// Shared by ThreeWayMergeTrees (LCA merge), RevertCommit (base=target, ours=head, theirs=parent),
// and CherryPickCommit (base=parent, ours=head, theirs=target).
// Encrypted files are preserved by TreeEntry (BlobHash + KeyedMeta) and never replaced with
// ResolveBlobBytes placeholder JSON.
//
//nolint:revive // exported API signature
func ThreeWayMergeWithBase(
	proj *GoGitProjection,
	baseCommitHash, oursCommitHash, theirsCommitHash string,
	trees map[string]TreeObject,
	blobs map[string]BlobObject,
	objects bstack.ObjectStore,
	resolutions map[string]string,
	strategy string,
) (*ThreeWayMergeResult, error) {
	return threeWayMergeWithBaseAndRedacted(threeWayMergeArgs{
		proj:             proj,
		baseCommitHash:   baseCommitHash,
		oursCommitHash:   oursCommitHash,
		theirsCommitHash: theirsCommitHash,
		trees:            trees,
		blobs:            blobs,
		objects:          objects,
		resolutions:      resolutions,
		strategy:         strategy,
	})
}

type threeWayMergeArgs struct {
	proj              *GoGitProjection
	baseCommitHash    string
	oursCommitHash    string
	theirsCommitHash  string
	trees             map[string]TreeObject
	blobs             map[string]BlobObject
	peerRedactedBlobs map[string]bool
	objects           bstack.ObjectStore
	resolutions       map[string]string
	strategy          string
}

func threeWayMergeWithBaseAndRedacted(a threeWayMergeArgs) (*ThreeWayMergeResult, error) {
	res := &ThreeWayMergeResult{
		BaseCommitHash:     a.baseCommitHash,
		MergedFiles:        make(map[string][]byte),
		PreservedEncrypted: make(map[string]TreeEntry),
	}
	base := loadMergeTreeSnapshot(a.proj, a.baseCommitHash, a.trees, a.blobs, a.objects)
	ours := loadMergeTreeSnapshot(a.proj, a.oursCommitHash, a.trees, a.blobs, a.objects)
	theirs := loadMergeTreeSnapshot(a.proj, a.theirsCommitHash, a.trees, a.blobs, a.objects)

	sortedPaths := collectSortedMergePaths(base.entries, ours.entries, theirs.entries)
	normStrategy := strings.ToLower(strings.TrimSpace(a.strategy))
	for _, p := range sortedPaths {
		if resolved, hasRes := a.resolutions[p]; hasRes {
			res.MergedFiles[p] = []byte(resolved)
			continue
		}
		if preserveOursOnRedactedPeerStub(res, p, a.blobs, a.peerRedactedBlobs, base, ours, theirs) {
			continue
		}
		if base.entries[p].Encrypted || ours.entries[p].Encrypted || theirs.entries[p].Encrypted {
			mergeEncryptedPath(res, p, normStrategy, base, ours, theirs)
			continue
		}
		mergePlaintextPath(res, p, normStrategy, base, ours, theirs)
	}
	return res, nil
}

// preserveOursOnRedactedPeerStub handles paths where `theirs` carries a `Redacted: true` `BlobStub`
// (or deleted a path that was redacted in `base`), meaning the sender withheld `p` from export
// (e.g. L25/L80 private note or foreign tainted peer path). We keep `ours[p]` intact if present and
// never pollute `ours` with an unreadable foreign `BlobStub` or spurious binary merge conflict.
func preserveOursOnRedactedPeerStub(
	res *ThreeWayMergeResult,
	p string,
	blobs map[string]BlobObject,
	peerRedactedBlobs map[string]bool,
	base, ours, theirs mergeTreeSnapshot,
) bool {
	isPeerRedacted := func(bh string) bool {
		return blobs[bh].Redacted || (peerRedactedBlobs != nil && peerRedactedBlobs[bh])
	}
	tEntry, hasT := theirs.entries[p]
	bEntry, hasB := base.entries[p]
	theirsRedacted := hasT && isPeerRedacted(tEntry.BlobHash)
	baseRedactedDelete := !hasT && hasB && isPeerRedacted(bEntry.BlobHash)
	if !theirsRedacted && !baseRedactedDelete {
		return false
	}
	if oEntry, hasO := ours.entries[p]; hasO && !blobs[oEntry.BlobHash].Redacted {
		if oEntry.Encrypted {
			res.PreservedEncrypted[p] = oEntry
		} else {
			res.MergedFiles[p] = ours.files[p]
		}
	}
	return true
}

type lineEdit struct {
	start int // inclusive base line index
	end   int // exclusive base line index (start==end => pure insertion before start)
	lines []string
}

func computeLineEdits(a, b []string) []lineEdit {
	dmp := diffmatchpatch.New()
	c1, c2, lineArray := dmp.DiffLinesToChars(strings.Join(a, ""), strings.Join(b, ""))
	diffs := dmp.DiffMain(c1, c2, false)
	diffs = dmp.DiffCharsToLines(diffs, lineArray)

	var edits []lineEdit
	basePos := 0
	var cur *lineEdit
	flush := func() {
		if cur != nil {
			edits = append(edits, *cur)
			cur = nil
		}
	}
	for _, d := range diffs {
		seg := splitLinesPreserve(d.Text)
		switch d.Type {
		case diffmatchpatch.DiffEqual:
			flush()
			basePos += len(seg)
		case diffmatchpatch.DiffDelete:
			if cur == nil {
				cur = &lineEdit{start: basePos, end: basePos}
			}
			cur.end += len(seg)
			basePos += len(seg)
		case diffmatchpatch.DiffInsert:
			if cur == nil {
				cur = &lineEdit{start: basePos, end: basePos}
			}
			cur.lines = append(cur.lines, seg...)
		}
	}
	flush()
	return edits
}

func editStrictlyBefore(a, b lineEdit) bool {
	return a.end < b.start || (a.end == b.start && a.start < a.end && b.start < b.end)
}

// mergeTextThreeWay performs a true LINE-LEVEL 3-way merge (diff3 semantics).
// Same-line concurrent edits (e.g. "price: 1000" -> "price: 2000" vs "price: 1050") ALWAYS
// return ("", false) conflict instead of silently splicing characters into fabricated values!
// Returns (merged, true) ONLY when ours and theirs modify strictly disjoint line ranges.
func mergeTextThreeWay(baseText, oursText, theirsText string) (string, bool) {
	if oursText == theirsText {
		return oursText, true
	}
	if baseText == "" {
		// Both added a brand-new file with different contents -> genuine conflict.
		return "", false
	}
	baseLines := splitLinesPreserve(baseText)
	oursEdits := computeLineEdits(baseLines, splitLinesPreserve(oursText))
	theirsEdits := computeLineEdits(baseLines, splitLinesPreserve(theirsText))
	if len(theirsEdits) == 0 {
		return oursText, true
	}
	if len(oursEdits) == 0 {
		return theirsText, true
	}

	// Reject any overlapping or co-located line edits (unless both sides made the exact same edit).
	var mergedEdits []lineEdit
	i, j := 0, 0
	for i < len(oursEdits) && j < len(theirsEdits) {
		oe, te := oursEdits[i], theirsEdits[j]
		switch {
		case oe.start == te.start && oe.end == te.end && equalStringSlices(oe.lines, te.lines):
			mergedEdits = append(mergedEdits, oe)
			i++
			j++
		case editStrictlyBefore(oe, te):
			mergedEdits = append(mergedEdits, oe)
			i++
		case editStrictlyBefore(te, oe):
			mergedEdits = append(mergedEdits, te)
			j++
		default:
			// Overlapping or adjacent insertion/modification conflict on the same line region.
			return "", false
		}
	}
	mergedEdits = append(mergedEdits, oursEdits[i:]...)
	mergedEdits = append(mergedEdits, theirsEdits[j:]...)

	var out strings.Builder
	pos := 0
	for _, ed := range mergedEdits {
		for pos < ed.start {
			out.WriteString(baseLines[pos])
			pos++
		}
		for _, ln := range ed.lines {
			out.WriteString(ln)
		}
		pos = ed.end
	}
	for pos < len(baseLines) {
		out.WriteString(baseLines[pos])
		pos++
	}
	return out.String(), true
}

func splitLinesPreserve(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func isBinaryBytes(b []byte) bool {
	limit := min(len(b), 4096)
	for i := range limit {
		if b[i] == 0 {
			return true
		}
	}
	return false
}
