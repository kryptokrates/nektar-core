//go:build !windows && !js

package core

import "golang.org/x/sys/unix"

func diskUsageOS(path string) (DiskStats, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return DiskStats{}, err
	}
	bsize := uint64(st.Bsize)
	return DiskStats{
		FreeBytes:   uint64(st.Bavail) * bsize,
		TotalBytes:  uint64(st.Blocks) * bsize,
		FreeInodes:  uint64(st.Ffree),
		TotalInodes: uint64(st.Files),
	}, nil
}
