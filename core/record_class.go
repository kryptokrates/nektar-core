package core

import "strings"

// Record classes inside a Dual-Class Space (arXiv:2506.13246 §§3–9).
const (
	RecordClassFragment = "fragment"
	RecordClassTrace    = "trace"

	MaxTraceSummaryBytes    = 512
	MaxTraceDerivedFromRefs = 64
	// MaxClaimsPerFragment bounds the number of MPE-committed atomic claims in a single fragment K_i
	// so total MPE fields stay well inside merkle.MaxMPEFields (1024).
	MaxClaimsPerFragment = 256
)

// NormalizeRecordClass normalizes empty or unknown record classes to RecordClassFragment ("fragment")
// while preserving explicit RecordClassTrace ("trace").
func NormalizeRecordClass(rc string) string {
	if strings.EqualFold(strings.TrimSpace(rc), RecordClassTrace) {
		return RecordClassTrace
	}
	return RecordClassFragment
}
