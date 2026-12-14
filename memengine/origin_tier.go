package memengine

import (
	"strings"

	"github.com/kryptokrates/nektar-core/memrepo"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/store"
)

const (
	OriginTierSelf            = "self"
	OriginTierPurchased       = "purchased"
	OriginTierImportedCapsule = "imported_capsule"
	OriginTierWasmSkill       = "wasm_skill"
	OriginTierExternal        = "external"
)

func classifyOriginTier(r store.FragmentRecord, provSource string) string {
	src := strings.ToLower(strings.TrimSpace(provSource))
	cls := strings.ToLower(strings.TrimSpace(r.Class))
	shard := strings.ToLower(strings.TrimSpace(r.Shard))
	switch {
	case strings.HasPrefix(src, "market:") || strings.HasPrefix(cls, "market:") || strings.HasPrefix(shard, "market/"):
		return OriginTierPurchased
	case src == "wasm-skill":
		return OriginTierWasmSkill
	case r.Tainted:
		return OriginTierImportedCapsule
	default:
		return OriginTierSelf
	}
}

func capsuleTriggersInboundQuarantine(capObj *memrepo.MemoryCapsule) bool {
	if capObj == nil {
		return false
	}
	for _, f := range capObj.Fragments {
		if len(f.Data) == 0 {
			continue
		}
		if policy.ScanInboundKnowledge(string(f.Data)).Quarantined {
			return true
		}
	}
	for _, b := range capObj.Blobs {
		if b.Encrypted || b.Redacted || len(b.Inline) == 0 {
			continue
		}
		if policy.ScanInboundKnowledge(string(b.Inline)).Quarantined {
			return true
		}
	}
	return false
}
