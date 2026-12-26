//go:build !windows

package hub

import (
	"fmt"
	"os"
	"path/filepath"

	bsecretmod "github.com/lightwebinc/bsecret/module"
)

func (n *Node) mountBsecretModule(stateBase, modHdrURL string, defs persistedDefaultTopics, getenv func(string) string) error {
	stDir := filepath.Join(stateBase, "bsecret")
	_ = os.MkdirAll(stDir, 0o700)
	sCfg, sErr := bsecretmod.ParseConfig(withModuleDefaults(getenv, map[string]string{
		"BSECRET_CRYPTS":      defs.BsecretCrypt,
		"BSECRET_STATE_DIR":   stDir,
		"BSECRET_HEADERS_URL": modHdrURL,
	}))
	if sErr != nil {
		return fmt.Errorf("hub: bsecret config: %w", sErr)
	}
	m, mErr := bsecretmod.Mount(n.host, sCfg, nil, nil, n.tracker, nil)
	if mErr != nil {
		return fmt.Errorf("hub: mount bsecret: %w", mErr)
	}
	n.mountModule(m.Module)
	n.modClosers = append(n.modClosers, m)
	n.startModuleBackground(m)
	if len(sCfg.Crypts) > 0 {
		n.defaultBsecretCrypt = sCfg.Crypts[0]
	}
	return nil
}
