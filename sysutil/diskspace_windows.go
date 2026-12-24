//go:build windows

package sysutil

import "golang.org/x/sys/windows"

func diskUsageOS(path string) (DiskStats, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return DiskStats{}, err
	}
	var freeAvail, totalBytes, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p16, &freeAvail, &totalBytes, &totalFree); err != nil {
		return DiskStats{}, err
	}
	return DiskStats{
		FreeBytes:  freeAvail,
		TotalBytes: totalBytes,
	}, nil
}
