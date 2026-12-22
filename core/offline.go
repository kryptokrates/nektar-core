package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// ErrOfflineMode is returned when an outbound network operation is attempted while offline mode is active.
var ErrOfflineMode = errors.New("offline mode active (NEKTAR_OFFLINE=1 or OFFLINE sentinel)")

// IsOfflineEnv reports whether NEKTAR_OFFLINE is enabled in the process environment.
func IsOfflineEnv() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("NEKTAR_OFFLINE")))
	return v == "1" || v == "true" || v == "yes"
}

// IsOfflineMode reports whether offline mode is active via NEKTAR_OFFLINE or an on-disk OFFLINE
// sentinel in dataDir, its parent ~/.nektar (or ~/.nektar-memory) root, or its sibling ~/.nektar/<net> profile.
func IsOfflineMode(dataDir string) bool {
	if IsOfflineEnv() {
		return true
	}
	dir := strings.TrimSpace(dataDir)
	if dir == "" || dir == ":memory:" {
		return false
	}
	dir = filepath.Clean(dir)
	candidates := []string{
		filepath.Join(dir, "OFFLINE"),
	}
	parent := filepath.Dir(dir)
	parentBase := strings.ToLower(filepath.Base(parent))
	leafBase := strings.ToLower(filepath.Base(dir))
	if parentBase == ".nektar" || parentBase == ".nektar-memory" ||
		leafBase == "main" || leafBase == "test" || leafBase == "testnet" || leafBase == "regtest" || leafBase == "memory" {
		candidates = append(candidates, filepath.Join(parent, "OFFLINE"))
	}
	if parentBase == ".nektar-memory" {
		homeParent := filepath.Dir(parent)
		nektarRoot := filepath.Join(homeParent, ".nektar")
		candidates = append(candidates,
			filepath.Join(nektarRoot, "OFFLINE"),
			filepath.Join(nektarRoot, filepath.Base(dir), "OFFLINE"),
		)
	}
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return true
		}
	}
	return false
}
