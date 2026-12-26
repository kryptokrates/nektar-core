# nektar-core

**The shared pure-Go substrate powering [`nektar`](https://github.com/kryptokrates/nektar) and [`nektar-memory`](https://github.com/kryptokrates/nektar-memory) — one shared Immutable Memory & Policy Graph Rules for all your AI agents *(plus optional creator Live Oracles)*.**

---

## Wait — Are You in the Right Repo?

Most people do **not** need to install `nektar-core` directly:

- **Want AI agent Immutable Memory + Policy Graph Rules + offline Reconstructive Certificates?** → Go to **[`nektar`](https://github.com/kryptokrates/nektar)**.
- **Want only the lightweight local Markdown memory for AI agents?** → Go to **[`nektar-memory`](https://github.com/kryptokrates/nektar-memory)**.
- **Are you a Go developer or security auditor inspecting the shared foundation?** → You are in the right place.

---

## What `nektar-core` Does (In Plain English)

Instead of copying security-critical code between `nektar` and `nektar-memory`, both apps import `nektar-core` for five shared jobs:

- **Local storage & Git-style history:** Pure-Go SQLite database + branches, diffs, and merges (no C compiler / zero CGO).
- **On-device encryption:** Time- and tier-limited encryption keys so private notes stay locked on the user's machine.
- **Isolated key custody:** Raw private-key construction is confined strictly to `wallet` and the low-level signing helpers allowlisted in `arch_test.go` (`core`, `wallet`, `bstack`, `contracts`, `module`), guarded by hard daily spend limits (`guard`).
- **Free background Clock Anchoring & offline verification:** Automatically anchors 32-byte Memory Anchors (Consensus-Time) with multi-hub failover and verifies signed `MemoryPacket` Delegated Graph Instances, `nektar-lawbook/json` snapshots, and `nektarr1.*` Reconstructive Certificates 100% offline.
- **Optional Hub server & encrypted backups:** Everything needed to run a private or public Clock Anchoring Hub.

---

<details>
<summary><strong>For Developers &amp; Auditors: 4-Layer Architecture &amp; Purity Rules (<code>arch_test.go</code>)</strong></summary>

- **Zero CGO** (pure Go 1.27 + `modernc.org/sqlite`)
- **Zero `mangle-go`**, **zero `goldmark`**, **zero UI/LLM dependencies**
- **Strict 4-layer DAG (enforced by `arch_test.go`):**
  - **L0:** `buildinfo`, `core`, `eventbus`, `ilangcore`, `store` (`OpenWithMigrations`), `telemetry`
  - **L1:** `artifactsig`, `autonomy`, `bstack`, `contracts`, `fabric`, `guard` (Principal/Authz/DenyList/PII+Secret Scrub), `lattice` (`CLKA v3` GGM Clearance `KeyRing`s across `Public` / `Context` / `Vault` Access Levels in the Access Lattice), `receipt` (CBOR `nektarr1.*` + quote grounding), `wallet` (primary BRC-100 SQLite custody; low-level key helpers bounded by `allowedPrivateKeyPkgs` in `arch_test.go`)
  - **L2:** `archive` (legacy archive/SPV helpers + `bfinger`), `backup` (`NKTBAK02`), `chain`, `memrepo` (Git-DAG, diff/3-way merge, capsules), `module`, `p2pgasp`, `testkit`
  - **L3:** `memengine` (extensible via `Hooks`), `discovery`, `hub` (LightBSV overlay + 0-sat BRC-104 Sponsored Notarization)

See [CHANGELOG.md](CHANGELOG.md) for release notes.

</details>

## Run Tests

```sh
go vet ./...
go test -count=1 ./...
go test -v -run TestArch .
```

Released under the [MIT License](LICENSE).
