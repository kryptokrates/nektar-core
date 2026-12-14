# nektar-core

**The shared pure-Go engine behind [`nektar`](https://github.com/kryptokrates/nektar) and [`nektar-memory`](https://github.com/kryptokrates/nektar-memory).**

`nektar-core` provides all the shared building blocks — local encrypted storage, Git-style versioning, time-limited encryption keys, built-in wallet custody, offline `.zip` archive verification, and automatic multi-hub 0-sat timestamping — so neither app duplicates security-critical code. See [CHANGELOG.md](CHANGELOG.md) for release notes.

## Which repository should you use?

- **End-users & AI agents wanting encrypted Markdown memory (Hermes, Claude, Cursor, Codex):**
  Start with **[`nektar-memory`](https://github.com/kryptokrates/nektar-memory)**.
- **End-users, teams & Hub operators wanting AI safety rules, spend vaults, offline receipts, or to run a Hub:**
  Start with **[`nektar`](https://github.com/kryptokrates/nektar)** or read **[https://nektar.run/docs](https://nektar.run/docs)**.
- **Go developers & auditors inspecting or importing the shared verifiable substrate:**
  You are in the right place.

## What `nektar-core` Provides

- **Zero-CGO Local Storage & Git History (`store`, `memrepo`, `memengine`):** Pure-Go SQLite (`modernc.org/sqlite`) with WAL mode, pluggable migrations, full-text search, and Git-like branches, diffs, and 3-way merges.
- **Time-Limited Encryption (`lattice`):** `CLKA v3` GGM key rings so private notes and rules stay encrypted by tier, domain, and time epoch.
- **Single Key-Custody Boundary (`wallet`, `guard`):** Embedded BRC-100 SQLite wallet (sole home of raw private keys), optional BSV Desktop local bridge with automatic retry/fallback hints, and fail-closed `SpendGuard` daily limits.
- **Free 0-Sat Multi-Hub Timestamping & Offline Verification (`hub`, `chain`, `archive`, `receipt`):** Automatic failover across multiple Hubs (`overlay.nektar.run` → `overlay2.nektar.run`), post-mining BUMP settlement upgrades (`unsettled` → `mined`), standalone `.zip` archive verification, and `nektarr1.*` receipts.
- **Hub Operator Tooling (`hub`, `discovery`, `backup`, `contracts`):** Bare-origin Overlay & Sponsored Notarization Hub server, `NKTBAK02` AES-256-GCM encrypted backups, `bfinger` handle resolution, and Rúnar L1 anchor covenants.

<details>
<summary><strong>Strict 4-Layer Architecture &amp; Purity Guarantees (Enforced by <code>arch_test.go</code>)</strong></summary>

- **Zero CGO** (pure Go 1.27 + `modernc.org/sqlite`)
- **Zero `mangle-go`**, **zero `goldmark`**, **zero UI/LLM dependencies**
- **Strict 4-layer DAG:**
  - **L0:** `buildinfo`, `core`, `eventbus`, `store` (`OpenWithMigrations`), `telemetry`
  - **L1:** `artifactsig`, `autonomy`, `bstack`, `contracts`, `fabric`, `guard` (Principal/Authz/DenyList/PII+Secret Scrub), `lattice` (`CLKA v3` GGM KeyRings), `receipt` (CBOR `nektarr1.*` + quote grounding), `wallet` (BRC-100 SQLite custody)
  - **L2:** `archive` (`.zip` Open Memory Archive + Composite Notarization SPV + `bfinger`), `backup` (`NKTBAK02`), `chain`, `memrepo` (Git-DAG, diff/3-way merge, capsules), `module`, `testkit`
  - **L3:** `memengine` (extensible via `Hooks`), `discovery`, `hub` (LightBSV overlay + 0-sat BRC-104 Sponsored Notarization)

</details>

## Run Tests & Architecture Checks

```sh
go vet ./...
go test -count=1 ./...
go test -v -run TestArch .
```

Released under the [MIT License](LICENSE).
