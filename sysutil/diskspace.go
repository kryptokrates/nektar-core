package sysutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrInsufficientDiskSpace is returned when free filesystem bytes or inodes drop below the safety floor.
var ErrInsufficientDiskSpace = errors.New("core: insufficient free disk space")

// DiskStats reports free and total bytes (plus POSIX inode counts when available) for a filesystem mount.
type DiskStats struct {
	Path        string  `json:"path"`
	FreeBytes   uint64  `json:"freeBytes"`
	TotalBytes  uint64  `json:"totalBytes"`
	FreeInodes  uint64  `json:"freeInodes,omitempty"`
	TotalInodes uint64  `json:"totalInodes,omitempty"`
	AvailRatio  float64 `json:"availRatio"`
}

func resolveExistingPath(path string) (string, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		clean = "."
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return "", err
	}
	cur := abs
	for {
		if _, statErr := os.Stat(cur); statErr == nil {
			return cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("core: cannot resolve existing mount for %q", path)
		}
		cur = parent
	}
}

// DiskUsage queries OS-level free and total disk capacity for path (walking up to the nearest existing parent directory).
func DiskUsage(path string) (DiskStats, error) {
	target, err := resolveExistingPath(path)
	if err != nil {
		return DiskStats{}, err
	}
	st, err := diskUsageOS(target)
	if err != nil {
		return DiskStats{}, err
	}
	st.Path = target
	if st.TotalBytes > 0 {
		st.AvailRatio = float64(st.FreeBytes) / float64(st.TotalBytes)
	}
	return st, nil
}

// CheckDiskCircuitBreaker fails closed with ErrInsufficientDiskSpace when free bytes < minFreeBytes,
// free byte ratio < minFreeRatio, or (on POSIX mounts reporting inodes) free inode ratio < minFreeRatio.
func CheckDiskCircuitBreaker(path string, minFreeBytes uint64, minFreeRatio float64) error {
	st, err := DiskUsage(path)
	if err != nil {
		return err
	}
	if minFreeBytes > 0 && st.FreeBytes < minFreeBytes {
		return fmt.Errorf("%w on %s: free=%dB < required=%dB", ErrInsufficientDiskSpace, st.Path, st.FreeBytes, minFreeBytes)
	}
	if minFreeRatio > 0 && st.TotalBytes > 0 && st.AvailRatio < minFreeRatio {
		return fmt.Errorf("%w on %s: free ratio %.2f%% < required %.2f%%",
			ErrInsufficientDiskSpace, st.Path, st.AvailRatio*100, minFreeRatio*100)
	}
	if minFreeRatio > 0 && st.TotalInodes > 0 {
		inodeRatio := float64(st.FreeInodes) / float64(st.TotalInodes)
		if inodeRatio < minFreeRatio {
			return fmt.Errorf("%w on %s: free inodes %.2f%% < required %.2f%%",
				ErrInsufficientDiskSpace, st.Path, inodeRatio*100, minFreeRatio*100)
		}
	}
	return nil
}
