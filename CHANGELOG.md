# Changelog

All notable changes to `nektar-core` are documented in this file.
Default runtime build version stays at **`0.1.0`** until explicitly bumped (published Go module tags in `go.mod` follow Go's immutable module proxy rules).

## [0.1.0] — Current Release

- **Shared Zero-CGO Pure-Go Verifiable Substrate:** SQLite (`modernc.org/sqlite`) + FTS5, Git-DAG `memrepo`, `CLKA v3` depth-64 binary-HKDF GGM `KeyRing`s, embedded `BRC-100` wallet custody (`wallet`), fail-closed `SpendGuard`, `NKTBAK02` encrypted backups, and Rúnar L1 anchor covenants (`contracts`).
- **iLang v5.0 Core Compiler (`ilangcore`):** Zero-float fixed-point `f_v5` evaluator, 88 MIT `dict.csv` verbs, closed `::RULE` safety compiler, irreversible-action clamping, and `BRC-100` owner provenance signatures (`core/provenance_sig.go`).
- **Free 0-Sat Multi-Hub Failover (`hub`, `chain`, `archive`):** `BRC-104` Sponsored Notarization with multi-hub failover (`overlay.nektar.run` -> `overlay2.nektar.run`), post-mining BUMP upgrades (`UpgradeHubProofBEEF`), and offline `.zip` archive verification.
