//go:build !windows

package sysutil

import (
	"fmt"
	"os"
)

// HardenSecretFileACL enforces owner-only 0600 permissions on POSIX filesystems.
func HardenSecretFileACL(path string) error {
	return os.Chmod(path, 0o600)
}

// VerifySecretFileACL verifies that path has zero group/world permission bits on POSIX filesystems.
func VerifySecretFileACL(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	perm := fi.Mode().Perm()
	if perm&0o077 != 0 {
		return fmt.Errorf("insecure file mode %04o on %s (expected 0600, group/world bits must be 0)", perm, path)
	}
	return nil
}
