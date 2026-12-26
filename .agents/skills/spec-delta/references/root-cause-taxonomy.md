# Structural Root-Cause Taxonomy (`RC1–RC6`) & Semantic Audit Playbook

When a spec and codebase diverge, patching the immediate line you noticed almost guarantees the delta returns within 5 agent sessions. Every finding in `spec-delta` MUST identify **why the architecture allowed the spec and code to diverge** and prescribe the corresponding structural cure.

---

## 1. The Six Structural Root-Cause Archetypes

### `RC1` — Bypassable Primitive (Missing Chokepoint)
- **Diagnostic signature:** Spec states a universal invariant (*"every scoped export omits node-global policies"*, *"every BEEF payload passes `guard.ParseBEEF`"*), and one high-visibility caller obeys it, while sibling callers (`PublishLawBook`, `PublishDefaultPackToHub`, HTTP batch route, test helper promoted to prod) call a lower-level exported function that skips the gate.
- **Why symptom band-aids fail:** Grepping today's 3 callers and pasting `if` checks leaves the raw exported function open for the 4th caller next week.
- **Root-cause fix:**
  1. Push the invariant check *down* into the single storage/export/parse chokepoint, **or**
  2. Unexport the raw primitive and accept an unforgeable capability/validated wrapper type (`ScopedKeyRing`, `ValidatedQueryFacts`), **plus**
  3. Add an `arch_test.go` AST ban if the raw primitive lives in an external SDK (e.g., banning `transaction.NewTransactionFromBytes` outside `guard`).

### `RC2` — Opt-In Safety Default (Zero-Value Bypass)
- **Diagnostic signature:** Spec promises automatic protection or drift detection (*"recalled Context Memory Fragments check live workspace files for Contextual Drift in `<2 ms` so stale knowledge is flagged automatically"*). Unit tests pass because tests construct `RecallOptions{AnnotateDrift: true}`, while CLI, MCP, HTTP, or SDK callers pass `RecallOptions{}` (Go zero-value `false`), silently disabling the spec's core promise in real life.
- **Why symptom band-aids fail:** Updating one caller's struct literal still leaves every future caller defaulting to unsafe/silent behavior.
- **Root-cause fix:**
  1. Invert the option polarity so Go's zero-value is **safe/spec-compliant by default** (e.g., `SkipDriftCheck bool` or default-on inside the service constructor/entrypoint unless explicitly opted out), **and**
  2. Assert the default behavior through the outermost public transport (MCP tool / HTTP handler / CLI E2E test) with an empty request payload.

### `RC3` — Prose-Only Boundary (Missing Mechanical Ratchet)
- **Diagnostic signature:** `docs/specs/00-product-thesis.md` or `AGENTS.md` declares a hard boundary (*"Deleted/banned off-thesis packages (`internal/{vault,spendpolicy,capmanifest,automaton}`): do not reintroduce"*, *"Use canonical one-word Access Levels (`Public`, `Context`, `Vault`) in user UX"*, *"Never recreate `site/verify/`"*), yet no `TestArch*` or CI check fails when an agent violates it.
- **Why symptom band-aids fail:** Context windows compress, agents optimize locally for user prompts, and prose warnings decay under token pressure.
- **Root-cause fix:**
  1. Convert the prose rule into a `<100 ms` deterministic test in `arch_test.go` (e.g., frozen-package file/LOC/exported-symbol ceiling ratchet, AST import ban, or user-surface terminology scan).
  2. Once enforced by `arch_test.go`, keep the `AGENTS.md` line to 1 short pointer referencing the test name.

### `RC4` — Split Source of Truth (Cross-Repo / Dual-Surface Duplication)
- **Diagnostic signature:** Two repositories (`nektar-memory/internal/judgebridge` ↔ `nektar/internal/server`), or code + docs/site/skills (`site/llm.txt` ↔ `site/llms-full.txt`, Access-Level names, `MaxCallerQueryFacts = 32`, wire error codes) hardcode parallel definitions of the same contract without a shared constant or cross-check test.
- **Why symptom band-aids fail:** Hand-syncing both copies fixes today's diff and guarantees another silent split on the next edit.
- **Root-cause fix:**
  1. Move shared constants/types into the lowest shared module (`nektar-core`), **or**
  2. Add a cross-file parity test (like `llm.txt == llms-full.txt` or `TestNoLegacyTerminologyDrift` or DTO schema parity test) that fails immediately on divergence.

### `RC5` — Happy-Path Verification Theater (Missing Adversarial Proof)
- **Diagnostic signature:** Spec declares a fail-closed soundness or security invariant (`I1..I4`), and line coverage is green, yet mutating or commenting out the guard in `file.go` breaks zero tests — because tests only check that well-formed inputs succeed (`PROVEN`) or only check unsigned garbage that fails earlier at signature verification.
- **Why symptom band-aids fail:** More happy-path E2E tests raise coverage % without testing the invariant boundary at all.
- **Root-cause fix:**
  1. Construct a **minimally invalid, validly signed/authenticated** test vector that reaches the exact invariant line (e.g., properly signed `nektar-lawbook/json` containing a non-monotonic tier-25 override or logical contradiction; valid `BRC-105` payment replayed on a 1-byte-different query; `@OWNER` tag forged by non-owner caller).
  2. Assert fail-closed rejection with the specific error sentinel — and cover it in `internal/verifycore` tests whenever the invariant touches `reasoning`, `policy`, `render`, or `verifycore`.

### `RC6` — Unratified Code Evolution (Spec Rot or Silent Vagueness Branch)
- **Diagnostic signature:** Code moved ahead of `docs/specs/*.md`: either legitimately (`site/verify/` or `.zip` export retired cleanly) OR via an unapproved agent *"vagueness branch"* (magic forgiveness heuristic, silent timeout/fallback, extra CLI flag).
- **Why symptom band-aids fail:** Once developers distrust `docs/specs/`, specs become dead weight that agents ignore.
- **Root-cause fix:**
  1. **If legitimate evolution:** Update `docs/specs/*.md` exported chokepoints, `Test*` anchors, and trade-offs (never inserting brittle `file:line` offsets) plus any stale `.agents/skills/*` references, and run `--record-baseline`.
  2. **If unratified vagueness branch:** Surface the exact trade-off fork to the founder (`Keep & Ratify in Spec` vs. `Tighten/Remove Silent Heuristic`).

---

## 2. Severity & Priority Matrix

Rank deltas by **Blast Radius × Exploitability / User Impact**:

| Severity | Criteria | Examples |
|---|---|---|
| **`CRITICAL`** | Production entrypoint bypasses a Satoshi, custody, formal-soundness (`PROVEN`/`DENIED`/`UNPROVABLE`), or `Vault` Access Level secret-isolation invariant (`RC1`/`RC2`). | Scoped export leaking global policies or `Vault` ciphertexts; offline JSON verifier accepting signed contradictory rules; `guard.ParseBEEF` bypass on untrusted input. |
| **`HIGH`** | Spec's headline user promise is disabled by default in CLI/MCP/HTTP (`RC2`), OR a high-blast-radius invariant has zero negative/adversarial test (`RC5`), OR cross-repo wire/compile parity (`GOWORK=off`) is broken (`RC4`). | Recall freshness bypassed because default `RecallOptions{}` leaves `AnnotateDrift: false`; sibling repo fails `GOWORK=off go vet`. |
| **`MEDIUM`** | Deleted/banned off-thesis packages lack an `arch_test.go` absence ratchet (`RC3`), shadow behavior grew in a calibrated subsystem without spec coverage (`RC6`), or internal skills/docs steer agents toward retired architecture (`RC4`/`RC6`). | `internal/{vault,spendpolicy,capmanifest,automaton}` ban enforced only in prose; internal skill/MCP still instructs calling removed `export_zip` / `VerifyLawBookZip` or pitching `"Community Pools"`. |
| **`LOW`** | Minor exported symbol or test-name rename where invariant enforcement remains intact (`RC6`). | `Test*` or exported wrapper renamed during a clean refactor. |

---

## 3. Nektar 5-Repo High-Value Checkpoints (`00–05`)

> **Important:** A `100/100` mechanical score from `spec-delta-scanner.mjs` verifies chokepoint/test anchors, terminology, and banned-directory absence — **not** semantic compliance. Trace all 6 checkpoints below directly in source. On Windows zero-CGO (`CGO_ENABLED=0`), run `go test -count=1` + `go vet` (`-race` requires `CGO_ENABLED=1` on Linux/CI).

When running `spec-delta` across `nektar` + `../nektar-core` + `../nektar-memory` + `../nektar-hermes` + `../nektar-obsidian`, always verify these cross-cutting contracts in Phase 2:

1. **Client Surfaces (`02-surfaces.md`):**
   - Does `nektar mcp` fail closed to `strict-readonly` on unknown profiles, deduplicate `verify` through `:18420`, keep MCP descriptions aligned with handlers (`export_json`, `lawBookJson`, no `.zip`), and preserve `verifyUrl` + `"space"`?
   - Do `hooks/runner.go`, `nektar-hermes`, and `nektar-obsidian` enforce `<140 ms` fail-open prefetch, symlink/Space isolation, and zero fabricated receipts?
2. **Memory, Vault, Clearance KeyRings & Sync (`03-memory-vault-and-sync.md`):**
   - Do MCP `recall`, HTTP `/v1/recall`, and CLI `recall` enable `EvaluateNoteFreshness` by default, and does `siphonInlineLocksOnRemember` run on *every* write path (`remember`, `mdsync`, `ingest`)?
   - Do `OpenWithKeyRing` and `EvaluateLawBookWithKeyRing` default to **`SchemeGGM` (`clka-ggm-brc369`)**, hold zero master-key / wallet reference, enforce `ExpiresAt` + `AllowOwnerVaultInternal` gating, and zeroize 32-byte buffers?
   - Does `AdoptMemoryPacket` verify Origin/`TransferHop` signatures, block prompt injection, check online origin freshness fail-closed, and quarantine (`Tainted=true`) while rejecting `.receipt.json` and `Vault` Access Level records?
3. **Rules, Proofs, Tool Gates & Secret Doors (`04-rules-proofs-and-doors.md`):**
   - Do all JSON Rules export callers (`cli`, HTTP export, `PublishLawBook`, `PublishDefaultPackToHub`) omit node-global `PolicyDAG` rules on non-owner/public exports, and does `VerifyLawBookJSON` run monotonicity, consistency, and canonical derivation checks?
   - Do `PreToolUse` hooks (`shellcanon.Analyze` + `runGatePreToolUse`), `doors` harvest/unlock, and `door_gate` owner pinning + monotonic `handoff_seq` fail closed on parse/daemon ambiguity?
4. **Daemon Runtime, SQLite WAL, Consensus-Time Clock Anchoring & `SpendGuard` (`05-runtime-storage-and-anchoring.md`):**
   - Does `judgebridge` reject non-loopback `server_url` fallbacks, require `withAuth`, and scrub tokens from child `os.Environ()`?
   - Do `AnchorShard` (`pending_anchors`) and `SpendGuard` (`KILL` checked before `overrideGuard`) hold fail-closed (with static `.zip` selling & Community Pools absent, and experimental `BRC-105` Live Oracles kept out of active `00–05` specs)?
5. **Product Thesis & Guardrails (`00-product-thesis.md`, `01-system-blueprint.md`, `AGENTS.md`):**
   - Are deleted off-thesis packages (`internal/{vault,spendpolicy,capmanifest,automaton}`) absent and locked by `TestArchNoOffThesisPackagesReintroduced` (`nektar/arch_test.go`)?
   - Does `GOWORK=off` pass `go vet` and `arch_test.go` across all 3 Go sibling repos independently (plus `nektar-hermes` unit tests and `nektar-obsidian` `npm test`/`npm run build`)?
