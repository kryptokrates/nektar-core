package memengine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProjectSlugAndCanonicalProjectRoot_UnifyLinkedGitWorktrees(t *testing.T) {
	tmp := t.TempDir()

	// 1. Main repository: /tmp/atlas-platform/.git/worktrees/feat-oauth
	mainRepo := filepath.Join(tmp, "atlas-platform")
	wtMetaDir := filepath.Join(mainRepo, ".git", "worktrees", "feat-oauth")
	if err := os.MkdirAll(wtMetaDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtMetaDir, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Linked worktree in a completely different sibling/nested path (e.g. obra/superpowers `.worktrees/feat-oauth`).
	wtDir := filepath.Join(tmp, ".worktrees", "feat-oauth")
	subDir := filepath.Join(wtDir, "internal", "oauth")
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: "+wtMetaDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// FindProjectRoot returns the local working tree root (`wtDir`), while CanonicalProjectRoot
	// and ProjectSlug resolve back to `atlas-platform` so all subagents & worktrees share `project/atlas-platform`!
	if gotWT := FindProjectRoot(subDir); filepath.Clean(gotWT) != filepath.Clean(wtDir) {
		t.Fatalf("FindProjectRoot(subDir) = %q, want worktree %q", gotWT, wtDir)
	}
	if gotCanon := CanonicalProjectRoot(subDir); filepath.Clean(gotCanon) != filepath.Clean(mainRepo) {
		t.Fatalf("CanonicalProjectRoot(subDir) = %q, want mainRepo %q", gotCanon, mainRepo)
	}
	if gotSlug := ProjectSlug(wtDir); gotSlug != "atlas-platform" {
		t.Fatalf("ProjectSlug(wtDir) = %q, want %q", gotSlug, "atlas-platform")
	}
	if gotSpace := ResolveProjectSpace(FindProjectRoot(subDir), nil); gotSpace != "project/atlas-platform" {
		t.Fatalf("ResolveProjectSpace(wtDir) = %q, want %q", gotSpace, "project/atlas-platform")
	}

	// 3. Relative `gitdir:` pointer (supported by git worktree --relative-paths) also resolves cleanly.
	relWT := filepath.Join(mainRepo, ".worktrees", "bugfix-42")
	relMeta := filepath.Join(mainRepo, ".git", "worktrees", "bugfix-42")
	if err := os.MkdirAll(relWT, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(relMeta, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(relMeta, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(relWT, ".git"), []byte("gitdir: ../../.git/worktrees/bugfix-42\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if gotSlug := ProjectSlug(relWT); gotSlug != "atlas-platform" {
		t.Fatalf("relative worktree ProjectSlug = %q, want atlas-platform", gotSlug)
	}

	// 4. Plain non-path label strings (e.g. Claude export project names) still slugify cleanly.
	if gotPlain := ProjectSlug("My Cool App!"); gotPlain != "my-cool-app" {
		t.Fatalf("plain string ProjectSlug = %q, want my-cool-app", gotPlain)
	}
}
