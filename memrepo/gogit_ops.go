package memrepo

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/sergi/go-diff/diffmatchpatch"
)

// UnifiedDiffLine represents one line in a Myers unified diff patch.
type UnifiedDiffLine struct {
	Op   string `json:"op"` // " " (context) | "+" (add) | "-" (del)
	Text string `json:"text"`
}

// UnifiedFileDiff represents the Myers line-by-line diff for one file between two commits.
type UnifiedFileDiff struct {
	Status    string            `json:"status"` // added | modified | deleted
	Path      string            `json:"path"`
	Binary    bool              `json:"binary,omitempty"`
	Additions int               `json:"additions"`
	Deletions int               `json:"deletions"`
	Lines     []UnifiedDiffLine `json:"lines,omitempty"`
}

// ComputeUnifiedDiff computes Myers unified line diffs between fromNektarHash (may be empty for root commit)
// and toNektarHash directly over the native projection using diffmatchpatch.
func ComputeUnifiedDiff(proj *GoGitProjection, fromNektarHash, toNektarHash string) ([]UnifiedFileDiff, error) {
	if proj == nil {
		return nil, errors.New("memrepo: nil projection")
	}
	if _, ok := proj.Commits[toNektarHash]; !ok {
		return nil, fmt.Errorf("memrepo: target commit %s not in projection", toNektarHash)
	}
	toFiles := proj.CommitFiles[toNektarHash]
	var fromFiles map[string][]byte
	if fromNektarHash != "" {
		fromFiles = proj.CommitFiles[fromNektarHash]
	}

	allPaths := make(map[string]struct{}, len(fromFiles)+len(toFiles))
	for p := range fromFiles {
		allPaths[p] = struct{}{}
	}
	for p := range toFiles {
		allPaths[p] = struct{}{}
	}
	sortedPaths := make([]string, 0, len(allPaths))
	for p := range allPaths {
		sortedPaths = append(sortedPaths, p)
	}
	sort.Strings(sortedPaths)

	out := make([]UnifiedFileDiff, 0, len(sortedPaths))
	for _, p := range sortedPaths {
		a, hasA := fromFiles[p]
		b, hasB := toFiles[p]
		if hasA && hasB && bytes.Equal(a, b) {
			continue
		}
		status := "modified"
		if !hasA && hasB {
			status = "added"
		} else if hasA && !hasB {
			status = "deleted"
		}
		bin := isBinaryBytes(a) || isBinaryBytes(b)
		fd := UnifiedFileDiff{
			Status: status,
			Path:   p,
			Binary: bin,
		}
		if !bin {
			appendLineDiff(&fd, string(a), string(b))
		}
		out = append(out, fd)
	}
	return out, nil
}

func appendLineDiff(fd *UnifiedFileDiff, fromText, toText string) {
	dmp := diffmatchpatch.New()
	c1, c2, lineArray := dmp.DiffLinesToChars(fromText, toText)
	diffs := dmp.DiffMain(c1, c2, false)
	diffs = dmp.DiffCharsToLines(diffs, lineArray)

	for _, d := range diffs {
		if d.Text == "" {
			continue
		}
		op := " "
		switch d.Type {
		case diffmatchpatch.DiffInsert:
			op = "+"
		case diffmatchpatch.DiffDelete:
			op = "-"
		}
		for ln := range strings.SplitSeq(strings.TrimSuffix(d.Text, "\n"), "\n") {
			fd.Lines = append(fd.Lines, UnifiedDiffLine{Op: op, Text: ln})
			switch op {
			case "+":
				fd.Additions++
			case "-":
				fd.Deletions++
			}
		}
	}
}
