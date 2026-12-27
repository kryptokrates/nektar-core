package nektarcore_test

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const modulePrefix = "github.com/kryptokrates/nektar-core/"

// packageLayer enforces nektar-core's directed acyclic layering.
var packageLayer = map[string]int{
	// Layer 0: foundational leaf packages (crypto/CBOR TCB, Merkle proofs, ABox, protocol schemas, SQLite/OS helpers, peer-auth IPC).
	"abox":       0,
	"buildinfo":  0,
	"clientcat":  0,
	"core":       0,
	"epistemic":  0,
	"eventbus":   0,
	"ilangcore":  0,
	"ipc":        0,
	"merkle":     0,
	"protocol":   0,
	"sqliteutil": 0,
	"store":      0,
	"sysutil":    0,
	"telemetry":  0,

	// Layer 1: cryptography, guard/authz/scrub, wallet custody, contracts, LightBSV primitives, receipts, spend caps.
	"artifactsig": 1,
	"autonomy":    1,
	"bstack":      1,
	"contracts":   1,
	"fabric":      1,
	"guard":        1,
	"lattice":      1,
	"marketpolicy": 1,
	"receipt":      1,
	"spendguard":  1,
	"wallet":      1,

	// Layer 2: chain port, Git-DAG memrepo, archive/SPV verification, backup, overlay module, p2p GASP, testkit.
	"archive":     2,
	"backup":      2,
	"chain":       2,
	"krtransport": 2,
	"memrepo":     2,
	"module":  2,
	"p2pgasp": 2,
	"signer":  2,
	"testkit": 2,

	// Layer 3: shared verifiable memory engine, discovery, and LightBSV hub host.
	"discovery": 3,
	"hub":       3,
	"memengine": 3,
}

var allowedPrivateKeyPkgs = map[string]bool{
	"core":      true,
	"wallet":    true,
	"bstack":    true,
	"contracts": true,
	"module":    true,
}

func walkProdGoFiles(t *testing.T, fn func(relPath string, f *ast.File)) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		f, pErr := parser.ParseFile(fset, path, nil, 0)
		if pErr != nil {
			t.Errorf("parse %s: %v", path, pErr)
			return nil
		}
		fn(filepath.ToSlash(path), f)
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}

func topPkgName(relPath string) string {
	pkg, _, ok := strings.Cut(relPath, "/")
	if !ok {
		return ""
	}
	return pkg
}

func TestArchLayerBoundaries(t *testing.T) {
	walkProdGoFiles(t, func(relPath string, f *ast.File) {
		srcPkg := topPkgName(relPath)
		if srcPkg == "" {
			return
		}
		srcLayer, ok := packageLayer[srcPkg]
		if !ok {
			t.Errorf("%s: package %q is not registered in packageLayer (arch_test.go)", relPath, srcPkg)
			return
		}
		for _, imp := range f.Imports {
			target := strings.Trim(imp.Path.Value, `"`)
			dstPkg, isCore := strings.CutPrefix(target, modulePrefix)
			if !isCore {
				continue
			}
			dstPkg, _, _ = strings.Cut(dstPkg, "/")
			if dstPkg == srcPkg {
				continue
			}
			if srcPkg == "core" {
				t.Errorf("%s: foundational leaf core must not import %s", relPath, dstPkg)
				continue
			}
			dstLayer, known := packageLayer[dstPkg]
			if !known {
				t.Errorf("%s: imports unregistered nektar-core package %q", relPath, dstPkg)
				continue
			}
			if dstLayer > srcLayer {
				t.Errorf("%s: layer violation — %s (L%d) must not import %s (L%d)",
					relPath, srcPkg, srcLayer, dstPkg, dstLayer)
			}
		}
	})
}

func TestArchPurityAndKeyCustody(t *testing.T) {
	forbiddenImports := []string{
		"codeberg.org/TauCeti/mangle-go",
		"github.com/yuin/goldmark",
		"github.com/speakeasy-api/agenthooks",
		"github.com/baum-ai/goredact",
		"github.com/consensys/gnark",
		"github.com/kryptokrates/nektar",
		"github.com/kryptokrates/nektar-memory",
	}
	forbiddenKeySel := map[string]bool{
		"PrivateKey":          true,
		"PrivateKeyFromBytes": true,
		"NewPrivateKey":       true,
		"PrivKeyFromBytes":    true,
		"GeneratePrivateKey":  true,
	}
	walkProdGoFiles(t, func(relPath string, f *ast.File) {
		pkg := topPkgName(relPath)
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbiddenImports {
				if p == bad || strings.HasPrefix(p, bad+"/") {
					t.Errorf("%s: forbidden import %q inside pure shared nektar-core", relPath, p)
				}
			}
			if (pkg == "lattice" || pkg == "receipt" || pkg == "archive") && p == "net/http" {
				t.Errorf("%s: forbidden net/http import inside offline deterministic package %s", relPath, pkg)
			}
		}
		if !allowedPrivateKeyPkgs[pkg] {
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if ok && (id.Name == "ec" || id.Name == "dsecp") && forbiddenKeySel[sel.Sel.Name] {
					t.Errorf("%s: raw %s.%s reference outside allowed key-custody packages", relPath, id.Name, sel.Sel.Name)
				}
				return true
			})
		}
	})
}

func TestArchGuardedBEEFParsing(t *testing.T) {
	forbidden := map[string]bool{
		"ParseBeef":                 true,
		"NewBeefFromBytes":          true,
		"NewBeefFromAtomicBytes":    true,
		"NewTransactionFromBEEF":    true,
		"NewTransactionFromBEEFHex": true,
		"NewTransactionFromBytes":   true,
		"NewMerklePathFromBinary":   true,
	}
	walkProdGoFiles(t, func(relPath string, f *ast.File) {
		if topPkgName(relPath) == "testkit" {
			return
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if ok && id.Name == "transaction" && forbidden[sel.Sel.Name] {
				t.Errorf("%s: unguarded transaction.%s violates guarded BEEF invariant (use guard.ParseBEEF)", relPath, sel.Sel.Name)
			}
			return true
		})
	})
}

// TestArchFileSizeRatchet prevents production Go files from regrowing into unmaintainable mega-files.
// Hard ceiling: zero production .go files >= 1200 LOC.
// New-file ceiling: <= 750 LOC unless pinned in legacyFileLineCeilings (ratchet only tightens over time).
func TestArchFileSizeRatchet(t *testing.T) {
	const (
		hardMaxProdLines    = 1200
		defaultMaxProdLines = 750
	)
	legacyFileLineCeilings := map[string]int{
		"bstack/bfinger_record.go":                941,
		"bstack/blogs_stream.go":                  1091,
		"bstack/bsecret_vault.go":                 850,
		"bstack/carrier_trees.go":                 1161,
		"bstack/module.go":                        959,
		"bstack/wire_cbor.go":                     881,
		"chain/broadcaster.go":                    965,
		"discovery/directory_peers.go":            900,
		"fabric/fabric.go":                        931,
		"hub/http.go":                             1134,
		"hub/overlay_store_windows.go":            858,
		"hub/sync_ring.go":                        1151,
		"memengine/memory_anchor.go":              1114,
		"memengine/memory_grounding_verify.go":    944,
		"memengine/memory_repo_packet_import.go": 862,
		"p2pgasp/mesh.go":                         1160,
		"testkit/overlay.go":                      802,
		"wallet/engine_brc100_actions.go":         895,
		"wallet/engine_storage.go":                938,
	}

	seen := make(map[string]bool, len(legacyFileLineCeilings))
	walkProdGoFiles(t, func(relPath string, _ *ast.File) {
		raw, err := os.ReadFile(relPath)
		if err != nil {
			t.Errorf("read %s: %v", relPath, err)
			return
		}
		lines := bytes.Count(raw, []byte("\n"))
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			lines++
		}
		if lines >= hardMaxProdLines {
			t.Errorf("%s: %d lines hits hard mega-file ceiling (>= %d LOC); split by domain responsibility", relPath, lines, hardMaxProdLines)
			return
		}
		if ceiling, pinned := legacyFileLineCeilings[relPath]; pinned {
			seen[relPath] = true
			if lines > ceiling {
				t.Errorf("%s: %d lines exceeds ratcheted ceiling %d LOC; extract cohesive helper file instead of growing legacy file", relPath, lines, ceiling)
			}
			if lines <= defaultMaxProdLines {
				t.Errorf("%s: shrunk to %d lines (<= %d); remove from legacyFileLineCeilings to tighten ratchet", relPath, lines, defaultMaxProdLines)
			}
			return
		}
		if lines > defaultMaxProdLines {
			t.Errorf("%s: %d lines exceeds default new-file cap (%d LOC); split into focused files", relPath, lines, defaultMaxProdLines)
		}
	})
	for relPath := range legacyFileLineCeilings {
		if !seen[relPath] {
			t.Errorf("%s: stale entry in legacyFileLineCeilings (file removed/renamed); delete it to tighten ratchet", relPath)
		}
	}
}

// TestArchPackageSizeRatchet prevents lateral God-package sprawl across nektar-core.
func TestArchPackageSizeRatchet(t *testing.T) {
	const defaultMaxPkgProdLines = 6000
	legacyPkgCeilings := map[string]int{
		"memengine": 20040, // +memengine/automaton_lifecycle.go (§3) + Wave 2 DerivedFromIDs/keyless compat
		"bstack":    16600,
		"wallet":    13600,
		"hub":       10400,
		"chain":     9100,
		"discovery": 7300,
	}

	got := make(map[string]int)
	walkProdGoFiles(t, func(relPath string, _ *ast.File) {
		pkg := topPkgName(relPath)
		if pkg == "" {
			return
		}
		raw, err := os.ReadFile(relPath)
		if err != nil {
			t.Errorf("read %s: %v", relPath, err)
			return
		}
		lines := bytes.Count(raw, []byte("\n"))
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			lines++
		}
		got[pkg] += lines
	})

	for pkg, lines := range got {
		if ceiling, pinned := legacyPkgCeilings[pkg]; pinned {
			if lines > ceiling {
				t.Errorf("%s: package grew to %d prod LOC (exceeds anti-calcification ceiling %d LOC) — extract focused subpackage or prune dead code", pkg, lines, ceiling)
			}
			if lines <= defaultMaxPkgProdLines {
				t.Errorf("%s: shrunk to %d prod LOC (<= %d); remove from legacyPkgCeilings to tighten ratchet", pkg, lines, defaultMaxPkgProdLines)
			}
			continue
		}
		if lines > defaultMaxPkgProdLines {
			t.Errorf("%s: package grew to %d prod LOC (exceeds default package cap %d LOC); carve clean subpackage boundary", pkg, lines, defaultMaxPkgProdLines)
		}
	}
	for pkg := range legacyPkgCeilings {
		if _, ok := got[pkg]; !ok {
			t.Errorf("%s: stale entry in legacyPkgCeilings; delete it", pkg)
		}
	}
}

// TestArchAllowedDependencies enforces a strict dependency-cruiser-style package import allowlist
// across nektar-core packages so horizontal same-layer tangles cannot silently form.
func TestArchAllowedDependencies(t *testing.T) {
	allowed := map[string]map[string]bool{
		"core":        {},
		"epistemic":   {"core": true},
		"clientcat":   {},
		"ipc":         {},
		"sysutil":     {},
		"buildinfo":   {},
		"eventbus":    {},
		"telemetry":   {},
		"merkle":      {"core": true},
		"sqliteutil":  {"sysutil": true},
		"abox":        {"core": true, "merkle": true},
		"protocol":    {"abox": true, "core": true, "merkle": true},
		"spendguard":  {"core": true, "sysutil": true},
		"artifactsig": {"core": true, "protocol": true, "sysutil": true},
		"autonomy":    {"core": true, "protocol": true, "sysutil": true},
		"contracts":   {"core": true, "merkle": true, "protocol": true},
		"guard":       {"core": true, "merkle": true, "protocol": true, "sysutil": true},
		"ilangcore":   {"core": true, "protocol": true},
		"receipt":     {"abox": true, "core": true, "merkle": true, "protocol": true},
		"store":       {"core": true, "merkle": true, "protocol": true, "sqliteutil": true, "sysutil": true},
		"wallet":      {"core": true, "protocol": true, "spendguard": true, "sqliteutil": true, "sysutil": true},
		"fabric":      {"eventbus": true},
		"archive":     {"abox": true, "contracts": true, "core": true, "merkle": true, "protocol": true},
		"bstack":       {"artifactsig": true, "core": true, "guard": true, "merkle": true, "protocol": true, "sqliteutil": true, "sysutil": true},
		"chain":        {"contracts": true, "core": true, "merkle": true, "protocol": true, "spendguard": true, "sysutil": true, "wallet": true},
		"lattice":      {"core": true, "merkle": true, "protocol": true},
		"marketpolicy": {"core": true, "guard": true},
		"krtransport": {"bstack": true, "core": true, "lattice": true},
		"module":      {"bstack": true, "buildinfo": true, "core": true, "protocol": true, "sysutil": true},
		"p2pgasp":     {"bstack": true, "core": true, "protocol": true, "sysutil": true},
		"signer":      {"core": true, "ipc": true, "lattice": true, "sysutil": true},
		"testkit":     {"bstack": true, "module": true},
		"backup":      {"bstack": true, "chain": true, "core": true, "protocol": true, "sqliteutil": true, "store": true, "sysutil": true, "wallet": true},
		"memrepo":     {"abox": true, "archive": true, "bstack": true, "chain": true, "contracts": true, "core": true, "merkle": true, "protocol": true, "store": true, "sysutil": true},
		"memengine":   {"abox": true, "archive": true, "bstack": true, "chain": true, "contracts": true, "core": true, "eventbus": true, "guard": true, "krtransport": true, "lattice": true, "memrepo": true, "merkle": true, "protocol": true, "receipt": true, "spendguard": true, "store": true, "sysutil": true, "wallet": true},
		"discovery":   {"bstack": true, "buildinfo": true, "chain": true, "core": true, "fabric": true, "memengine": true, "memrepo": true, "merkle": true, "protocol": true, "spendguard": true, "sqliteutil": true, "store": true, "sysutil": true, "wallet": true},
		"hub":         {"bstack": true, "buildinfo": true, "chain": true, "contracts": true, "core": true, "eventbus": true, "fabric": true, "guard": true, "merkle": true, "module": true, "p2pgasp": true, "protocol": true, "spendguard": true, "sqliteutil": true, "sysutil": true, "telemetry": true, "wallet": true},
	}

	walkProdGoFiles(t, func(relPath string, f *ast.File) {
		src := topPkgName(relPath)
		if src == "" {
			return
		}
		allowSet, ok := allowed[src]
		if !ok {
			t.Errorf("%s: package %s missing from TestArchAllowedDependencies allowlist", relPath, src)
			return
		}
		for _, imp := range f.Imports {
			dst, isMod := strings.CutPrefix(strings.Trim(imp.Path.Value, `"`), modulePrefix)
			if !isMod {
				continue
			}
			dst, _, _ = strings.Cut(dst, "/")
			if dst == src {
				continue
			}
			if !allowSet[dst] {
				t.Errorf("%s: forbidden horizontal/spaghetti import %s -> %s (not in TestArchAllowedDependencies allowlist)", relPath, src, dst)
			}
		}
	})
}

// TestArchFileFanOutAndNoInitSpaghetti prevents high-fan-out glue files and new hidden func init() side effects.
func TestArchFileFanOutAndNoInitSpaghetti(t *testing.T) {
	const defaultMaxFanOut = 8
	pinnedFanOut := map[string]int{
		"discovery/directory.go":     9,
		"hub/hub.go":                 9,
		"memengine/memory.go":        11,
		"memengine/memory_anchor.go": 9,
	}
	allowedLegacyInits := map[string]bool{
		"core/ecverify.go":          true,
		"core/schema_provenance.go": true,
		"hub/hub_oemodule_unix.go":  true,
		"ilangcore/verbs.go":        true,
		"merkle/smt.go":             true,
	}
	walkProdGoFiles(t, func(relPath string, f *ast.File) {
		src := topPkgName(relPath)
		seen := make(map[string]bool)
		for _, imp := range f.Imports {
			dst, ok := strings.CutPrefix(strings.Trim(imp.Path.Value, `"`), modulePrefix)
			if !ok {
				continue
			}
			dst, _, _ = strings.Cut(dst, "/")
			if dst != src {
				seen[dst] = true
			}
		}
		limit := defaultMaxFanOut
		if pinned, ok := pinnedFanOut[relPath]; ok {
			limit = pinned
		}
		if len(seen) > limit {
			t.Errorf("%s: imports %d module packages (max %d) — split orchestration to avoid spaghetti coupling", relPath, len(seen), limit)
		}
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "init" && !allowedLegacyInits[relPath] {
				t.Errorf("%s: forbidden hidden func init() side effect — use explicit initialization instead", relPath)
			}
		}
	})
}

// TestArchNoNewWritersToTagBatchMetaV2 ensures TagBatchMetaV2 remains strictly isolated to
// its definition (core/hash.go) and the frozen read-only block #977626 verifier (protocol/legacy_anchor_v2.go).
func TestArchNoNewWritersToTagBatchMetaV2(t *testing.T) {
	allowedFiles := map[string]bool{
		"core/hash.go":                 true,
		"protocol/legacy_anchor_v2.go": true,
	}
	walkProdGoFiles(t, func(relPath string, f *ast.File) {
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if ok && id.Name == "TagBatchMetaV2" && !allowedFiles[relPath] {
				t.Errorf("%s: forbidden reference to TagBatchMetaV2 (frozen strictly for block #977626 read-only verifier)", relPath)
			}
			return true
		})
	})
}

// TestArchMemengineKeylessPathNoMasterKey guarantees memengine/keyless.go never imports
// wallet or chain packages (physical §7 split-custody invariant).
func TestArchMemengineKeylessPathNoMasterKey(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "memengine/keyless.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse memengine/keyless.go: %v", err)
	}
	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		if p == modulePrefix+"wallet" || p == modulePrefix+"chain" {
			t.Errorf("memengine/keyless.go must not import %s (violates §7 keyless broker boundary)", p)
		}
	}
}
