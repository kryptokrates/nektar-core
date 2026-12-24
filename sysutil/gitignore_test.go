package sysutil

import "testing"

func TestGitIgnoreMatcher(t *testing.T) {
	m := ParseGitIgnore([]string{
		"# comment",
		"*.log",
		"!important.log",
		"ignored.go",
		"build/",
		"/rootonly.txt",
		"docs/**/tmp/*.md",
	})
	if m == nil {
		t.Fatal("expected non-nil matcher")
	}
	cases := []struct {
		parts []string
		isDir bool
		want  bool
	}{
		{[]string{"app.log"}, false, true},
		{[]string{"sub", "app.log"}, false, true},
		{[]string{"important.log"}, false, false},
		{[]string{"ignored.go"}, false, true},
		{[]string{"pkg", "ignored.go"}, false, true},
		{[]string{"build"}, true, true},
		{[]string{"build"}, false, false},
		{[]string{"build", "out.js"}, false, true},
		{[]string{"rootonly.txt"}, false, true},
		{[]string{"sub", "rootonly.txt"}, false, false},
		{[]string{"docs", "a", "b", "tmp", "draft.md"}, false, true},
		{[]string{"docs", "tmp", "draft.md"}, false, true},
		{[]string{"docs", "keep.md"}, false, false},
	}
	for _, tc := range cases {
		if got := m.Match(tc.parts, tc.isDir); got != tc.want {
			t.Errorf("Match(%v, isDir=%v) = %v, want %v", tc.parts, tc.isDir, got, tc.want)
		}
	}
}
