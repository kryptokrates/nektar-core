package memengine

import (
	"os"
	"path/filepath"
	"regexp"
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

// ProjectSlug maps a directory basename to a clean Space slug (lowercase, [a-z0-9_-], <= 48 chars).
func ProjectSlug(absRoot string) string {
	base := strings.ToLower(strings.TrimSpace(filepath.Base(absRoot)))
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
	for _, sh := range shards {
		if sh == name {
			return true
		}
	}
	return false
}
