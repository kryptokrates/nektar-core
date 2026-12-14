//go:build js

package core

import "errors"

// diskUsageOS is unavailable in the browser (GOOS=js) build used by the offline receipt verifier.
func diskUsageOS(string) (DiskStats, error) {
	return DiskStats{}, errors.New("core: disk usage unavailable on js/wasm")
}
