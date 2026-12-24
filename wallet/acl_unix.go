//go:build !windows

package wallet

import "github.com/kryptokrates/nektar-core/sysutil"

func hardenFileACL(path string) error {
	return sysutil.HardenSecretFileACL(path)
}
