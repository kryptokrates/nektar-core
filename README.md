# nektar-core

Shared pure-Go verifiable storage, cryptography, Git-DAG, CLKA v3 lattice, LightBSV wallet/SPV, and Hub library powering both:

- **[`nektar`](https://github.com/kryptokrates/nektar)** — Deterministic, Proof-Carrying Datalog Merkle Automaton ("Robot Judge") & Agent Safety Governor
- **[`nektar-memory`](https://github.com/kryptokrates/nektar-memory)** — Universal Git-Versioned, Encrypted, Provable Markdown Memory Management

## Architecture & Purity Guarantees

Enforced by [`arch_test.go`](arch_test.go):
- **Zero CGO** (pure Go 1.27 + `modernc.org/sqlite`)
- **Zero `mangle-go`**, **zero `goldmark`**, **zero `agenthooks`**, **zero UI/LLM dependencies**
- **Strict 4-layer DAG:**
  - **L0:** `buildinfo`, `core`, `eventbus`, `store` (with pluggable `OpenWithMigrations`), `telemetry`
  - **L1:** `artifactsig`, `autonomy`, `bstack`, `contracts`, `fabric`, `guard` (Principal/Authz/DenyList/PII+Secret Scrub), `lattice` (CLKA v3 GGM KeyRings), `receipt` (CBOR `nektarr1.*` + quote grounding), `wallet` (BRC-100 SQLite custody)
  - **L2:** `archive` (`.zip` Open Memory Archive + Composite Notarization SPV + `bfinger`), `backup` (`NKTBAK02`), `chain`, `memrepo` (Git-DAG, diff/3-way merge, capsules), `module`, `testkit`
  - **L3:** `memengine` (extensible via `Hooks`), `discovery`, `hub` (LightBSV overlay + 0-sat BRC-104 Sponsored Notarization)

## Verification

```sh
go vet ./...
go test -count=1 ./...
go test -v -run TestArch .
```
