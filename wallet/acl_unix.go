//go:build !windows

package wallet

import "github.com/kryptokrates/nektar-core/core"

func hardenFileACL(path string) error {
	return core.HardenSecretFileACL(path)
}
