package memengine

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// PersonalSpace is the canonical Space name for durable cross-project user preferences and identity facts.
const PersonalSpace = "personal"

// DefaultPrivateNoteLevel is the default CLKA tier ("Private", readable by connected local AI apps).
const DefaultPrivateNoteLevel = 25

// ResolveUserNoteLevel maps (explicitLevel, public, borgGroup, locked) into the canonical CLKA tier level:
// locked notes are at least LockedNoteLevel (80); public/borg notes default to 0; private notes default to 25.
func ResolveUserNoteLevel(explicitLevel int, public bool, borgGroup string, locked bool) int {
	if locked {
		if explicitLevel > LockedNoteLevel {
			return explicitLevel
		}
		return LockedNoteLevel
	}
	if explicitLevel > 0 {
		return explicitLevel
	}
	if public || borgGroup != "" {
		return 0
	}
	return DefaultPrivateNoteLevel
}

// ProjectSpacePrefix namespaces automatically created per-repository Spaces ("project/<slug>").
const ProjectSpacePrefix = "project/"

var reProjectSlug = regexp.MustCompile(`[^a-z0-9_-]+`)

// ProjectSlug maps a directory path (or linked Git worktree root) to its canonical Space slug
// (lowercase, [a-z0-9_-], <= 48 chars). If absRoot is a linked Git worktree (`git worktree add`),
// its `.git` pointer file is followed back to the parent repository so parallel worktrees and
// subagents share one unified `project/<repo>` Space.
func ProjectSlug(absRoot string) string {
	trimmed := strings.TrimSpace(absRoot)
	if trimmed == "" {
		return ""
	}
	resolved := resolveGitWorktreeParentRoot(trimmed)
	base := strings.ToLower(strings.TrimSpace(filepath.Base(resolved)))
	base = strings.TrimSuffix(base, ".git")
	base = reProjectSlug.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-_")
	if base == "" || base == "." || IsSystemShard(base) {
		return ""
	}
	if len(base) > 48 {
		base = strings.Trim(base[:48], "-_")
	}
	return base
}

// CanonicalProjectRoot walks up from dir to the enclosing Git root and, if that root is a linked
// `git worktree` (where `.git` is a pointer file), follows `gitdir` / `commondir` back to the
// canonical main repository root directory.
func CanonicalProjectRoot(dir string) string {
	wtRoot := FindProjectRoot(dir)
	if wtRoot == "" {
		return ""
	}
	return resolveGitWorktreeParentRoot(wtRoot)
}

func resolveGitWorktreeParentRoot(root string) string {
	dotGit := filepath.Join(root, ".git")
	fi, err := os.Stat(dotGit)
	if err != nil || fi.IsDir() || fi.Size() <= 0 || fi.Size() > 4096 {
		return root
	}
	raw, err := os.ReadFile(dotGit) // #nosec G304 -- bounded <=4 KiB .git worktree pointer file
	if err != nil {
		return root
	}
	var gitDir string
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if len(line) >= 7 && strings.EqualFold(line[:7], "gitdir:") {
			gitDir = strings.TrimSpace(line[7:])
			break
		}
	}
	if gitDir == "" {
		return root
	}
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(root, gitDir)
	}
	gitDir = filepath.Clean(gitDir)

	commonGitDir := ""
	if commonRaw, cErr := os.ReadFile(filepath.Join(gitDir, "commondir")); cErr == nil && len(commonRaw) <= 4096 { // #nosec G304 -- git worktree commondir pointer
		relCommon := strings.TrimSpace(string(commonRaw))
		if relCommon != "" {
			if filepath.IsAbs(relCommon) {
				commonGitDir = filepath.Clean(relCommon)
			} else {
				commonGitDir = filepath.Clean(filepath.Join(gitDir, relCommon))
			}
		}
	}
	if commonGitDir == "" && strings.EqualFold(filepath.Base(filepath.Dir(gitDir)), "worktrees") {
		commonGitDir = filepath.Dir(filepath.Dir(gitDir))
	}
	if commonGitDir == "" {
		return root
	}
	if strings.EqualFold(filepath.Base(commonGitDir), ".git") {
		parent := filepath.Dir(commonGitDir)
		if parent != "" && parent != "." && parent != commonGitDir {
			return parent
		}
	}
	if strings.HasSuffix(strings.ToLower(filepath.Base(commonGitDir)), ".git") {
		return commonGitDir
	}
	return root
}

// FindProjectRoot walks up from dir to the nearest directory containing a .git entry.
func FindProjectRoot(dir string) string {
	d, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil || d == "" {
		return ""
	}
	home, _ := os.UserHomeDir()
	for {
		if home != "" && strings.EqualFold(filepath.Clean(d), filepath.Clean(home)) {
			return ""
		}
		if _, statErr := os.Stat(filepath.Join(d, ".git")); statErr == nil {
			return d
		}
		parent := filepath.Dir(d)
		if parent == d {
			return ""
		}
		d = parent
	}
}

// ResolveProjectSpace returns the Space a repository's notes belong in.
func ResolveProjectSpace(absRoot string, existing func(name string) bool) string {
	slug := ProjectSlug(absRoot)
	if slug == "" {
		return ""
	}
	if existing != nil && existing(slug) && !existing(ProjectSpacePrefix+slug) {
		return slug
	}
	return ProjectSpacePrefix + slug
}

// ResolveWorkspaceMemoryForCWD returns the Space for notes written from a working directory:
// the enclosing Git repository's project Space, or "default" outside any repository.
func (s *Service) ResolveWorkspaceMemoryForCWD(cwd string) string {
	root := FindProjectRoot(cwd)
	if root == "" {
		return "default"
	}
	space := ResolveProjectSpace(root, s.UserShardExists)
	if space == "" {
		return "default"
	}
	return space
}

// UserShardExists reports whether a user (non-system) Space with this exact name has notes.
func (s *Service) UserShardExists(name string) bool {
	if s == nil {
		return false
	}
	shards, err := s.ListUserShards()
	if err != nil {
		return false
	}
	return slices.Contains(shards, name)
}
