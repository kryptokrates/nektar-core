---
name: spec-delta
description: >
  Use when the user wants to measure the delta or drift between specs
  (docs/specs/*.md, AGENTS.md, ADRs) and live code across one or more
  repositories, verify whether declared invariants/defaults/frozen boundaries
  are actually enforced in production entrypoints and tests, catch stale
  file:line or constant citations, detect shadow features or prose-only rules,
  and get structural root-cause fixes rather than symptom band-aids.
---

# spec-delta — Spec-to-Code Delta Auditor & Structural Root-Cause Engine

Measures the exact gap between **what the specs promise** (`docs/specs/*.md`, `AGENTS.md`) and **what the live code, production defaults, and fitness tests actually enforce** — then traces every discrepancy to its **structural root cause** so fixes eliminate the *class* of drift rather than patching one symptom.

> **Altitude split with sibling skills:**
> - `comprehension-debt` calibrates **human 3am mental-model ownership**.
> - `arch-review` hunts **live runtime failure modes & package-graph coupling**.
> - `debt-hunter` hunts **dead code, migration ghosts, and safe deletions**.
> - **`spec-delta` measures the contract delta (`Spec ↔ Code ↔ Callers ↔ Fitness Tests`)** and prescribes **root-cause fixes** (`Chokepoint`, `Safe Zero-Value Default`, `arch_test.go Ratchet`, `Single Source of Truth`, `Adversarial Test`, or `Spec Ratification`).

## Operating Rules

1. **Audit read-only first.** Never mutate source code, tests, `docs/specs/`, `AGENTS.md`, or `.agents/spec-baseline.json` during measurement. Present the ranked Delta & Root-Cause Ledger first unless the user explicitly asks to apply fixes.
2. **Measure mechanically before reading prose (`<2s`).** Always run [scripts/spec-delta-scanner.mjs](./scripts/spec-delta-scanner.mjs) first (`--with-siblings` in multi-repo workspaces covering `nektar`, `nektar-core`, `nektar-memory`, `nektar-hermes`, and `nektar-obsidian`) so `file:line` citations, symbol/constant values, banned off-thesis package absence, surface vocabulary, subsystem churn, and fitness ratchets are measured deterministically before spending context on deep semantic traces.
   - **False-green warning:** A **`100/100`** mechanical score verifies citation syntax, terminology hygiene, and directory absence — **never** semantic compliance. Phase 2 caller, default-wiring, and adversarial mutation traces are mandatory before calling a codebase spec-compliant.
3. **Never confuse primitive existence with production enforcement.** A helper function passing a unit test is **still a `HIGH` delta** if any production entrypoint (CLI, HTTP, MCP, background worker, batch publisher) bypasses it or passes a zero-value options struct that leaves it disabled.
4. **Never prescribe symptom band-aids.** Every finding must carry a **Directionality tag** and one of the **6 Structural Root-Cause Archetypes (`RC1–RC6`)** from [references/root-cause-taxonomy.md](./references/root-cause-taxonomy.md).

---

## Workflow

### Phase 1 — Deterministic Pre-Scan (`<2s`)

Run the zero-dependency Node scanner from the primary repo root (pass `--with-siblings` when sibling repos `../nektar-core`, `../nektar-memory`, `../nektar-hermes`, and `../nektar-obsidian` exist):

```bash
node .agents/skills/spec-delta/scripts/spec-delta-scanner.mjs . --with-siblings --pretty
```

The scanner parses every `docs/specs/*.md` card + `AGENTS.md` across repos and emits 6 measured JSON signals:
1. **`citationDelta`** — Exact verification of every `file:line` reference, backticked symbol, and `Const = Value` literal (`EXACT`, `LINE_DRIFT`, `MOVED_SYMBOL`, `MISSING_SYMBOL`, `MISSING_FILE`, `VALUE_MISMATCH`).
2. **`frozenBoundaryDelta`** — Verifies deleted/banned off-thesis packages (`internal/{vault,spendpolicy,capmanifest,automaton}`) remain **absent** (`ABSENT_BANNED_LOCKED`) and mechanically locked by `TestArchNoOffThesisPackagesReintroduced` (flagging any reappearance as `REINTRODUCED_OFF_THESIS_PKG`).
3. **`terminologyAndSurfaceDelta`** — Scans READMEs, `site/`, `docs/`, `cmd/`, templates, and skills for banned/retired spec terms (raw `Level 25`/`Level 80` in user UX, retired `site/verify/` or `nektar.run/verify` refs, off-thesis `"Robot Judge"` framing).
4. **`fitnessGateDelta`** — Cross-checks spec invariants and `AGENTS.md` rules against `arch_test.go` (`TestArch*`) and adversarial/negative tests (`Reject`/`Deny`/`Replay`/`Tamper`/`Contradict`).
5. **`subsystemCoverageDelta`** — Expands each spec's `subsystem:` frontmatter globs, flagging uncited `>=150`-LOC production files (*shadow code*) and post-spec git churn.
6. **`alignmentScore`** — Weighted `0–100` Spec Alignment Score broken down across 5 dimensions.

---

### Phase 2 — Deep Semantic & Caller-Wiring Audit

Scripts catch structural and citation drift; you must verify **4 semantic deltas** directly in code for each spec (`00..0N`):

1. **All-Entrypoint Chokepoint Check:** For each Hard Invariant (`I1..In`), list *every* production caller/route (CLI command, loopback HTTP handler, MCP tool, Hub/marketplace publisher, background sync). Can any entrypoint reach durable state or network I/O without passing the invariant gate? Watch specifically for high-frequency semantic defect classes: empty-list guard skips (`len(Derivations) == 0`), empty `Principal{}` elevating to `Owner`, missing `withAuth` on sync/wallet/key endpoints, `NEKTAR_OFFLINE=1` bypasses, non-loopback `server_url` fallbacks, and `os.Environ()` token leakage into child daemons.
2. **Default / Zero-Value Wiring Check:** When a spec promises automatic behavior (e.g., *"recalled notes check workspace freshness automatically"*, *"scoped exports omit global policies"*), inspect what CLI, MCP, and HTTP handlers pass by default. Does Go's zero-value `Options{}` silently turn the feature off?
3. **Mutation / Fail-Closed Verification Check:** Pick the highest-blast-radius `if` check for each spec. If an agent commented out that check tomorrow, which exact named test fails — across **both** native Go and `verifycore.wasm` (for L1–L2 formal packages)?
4. **Silent Trade-Off & Shadow-Behavior Check:** Inspect `uncitedSubsystemFiles` and dirty/recent diffs from Phase 1. Did code introduce magic thresholds, silent fallbacks, or new public flags/endpoints not ratified in `docs/specs/`?

---

### Phase 3 — Root-Cause Classification (`RC1–RC6`)

Load [references/root-cause-taxonomy.md](./references/root-cause-taxonomy.md) and classify every confirmed delta along two axes:

- **Directionality (Who moves?):**
  - `CODE_LAGS_SPEC` — Spec invariant is right; code bypasses, omits, or partially enforces it.
  - `SILENT_DEFAULT_MISMATCH` — Engine primitive works in tests, but CLI/MCP/HTTP production defaults leave it off or permissive.
  - `PROSE_ONLY_INVARIANT` — Code obeys today by coincidence, with zero `arch_test.go` or negative regression test preventing tomorrow's drift.
  - `UNAUTHORIZED_CREEP` — Frozen/off-thesis surface expanded or unapproved vagueness branch landed.
  - `SPEC_LAGS_CODE` — Code intentionally evolved (refactor, 750-LOC split, deliberate removal) leaving stale `file:line`, symbol, or path claims in specs/skills.

- **Structural Root Cause (`RC1–RC6`):**
  - **`RC1` Bypassable Primitive (Missing Chokepoint)** → Seal raw primitive; force all callers through one validated chokepoint/type.
  - **`RC2` Opt-In Safety Default (Zero-Value Bypass)** → Flip struct field to `DisableX` / safe-by-default so zero-value enforces the spec.
  - **`RC3` Prose-Only Boundary (Missing Fitness Ratchet)** → Add `<100 ms` `arch_test.go` AST/LOC/terminology gate.
  - **`RC4` Split Source of Truth (Cross-Repo / Surface Duplication)** → Consolidate constant/DTO or add golden cross-repo contract test.
  - **`RC5` Happy-Path Verification Theater** → Add adversarial fail-closed test (valid signature + violated invariant → exact error).
  - **`RC6` Unratified Code Evolution (Spec Rot)** → Update `docs/specs/*.md` `file:line` / trade-offs and refresh `.agents/spec-baseline.json`.

---

## Deliverable Format: Spec-to-Code Delta & Root-Cause Report

Keep prose dense and cite exact `repo/file:line` on both the spec side and code side:

1. **Spec Alignment Scorecard (`0–100`)** — Overall score + per-spec table (`Spec | Alignment % | Citations Exact/Drifted | Entrypoint Chokepoints | Default Wiring | Fitness/Negative Tests | Top Gap`).
2. **Ranked Delta & Root-Cause Ledger (`CRITICAL` → `LOW`)** — For each finding:
   - **Delta:** `Spec Claim (spec.md:line)` vs. `Actual Code Reality (file.go:line)`.
   - **Classification:** `Directionality` + `Root Cause (RC1–RC6)` + `Blast Radius`.
   - **Why Band-Aids Fail → Structural Root-Cause Fix:** Exact smallest structural change (chokepoint signature, zero-value flip, `arch_test.go` ratchet, negative test, or spec line update) that makes this class of drift impossible.
3. **Citation & Constant Drift Patch List** — Compact table of shifted `file:line` or renamed/moved symbols ready to sync in one batch.
4. **Approval Prompt** — Ask which root-cause fix batches (`Code Chokepoints/Defaults`, `arch_test.go Ratchets & Negative Tests`, `Spec Sync & Baseline Lock`) to execute. When approved and green, lock the baseline via:
   ```bash
   node .agents/skills/spec-delta/scripts/spec-delta-scanner.mjs . --with-siblings --record-baseline
   ```
