# nektar-core

Shared pure-Go verifiable substrate for **[Nektar](https://github.com/kryptokrates/nektar)** (**Policy Graph Rules** & offline verification) and **[nektar-memory](https://github.com/kryptokrates/nektar-memory)** (**Immutable Memory** across all your AI agents) — providing append-only **Memory Fragments**, the single canonical **Epistemic Stratum** resolver (`Primary` · `Verified` · `Unverified`), **Access Lattice** encryption (**Context** · **Public** · **Vault**), expiring **Clearance KeyRings**, recipient-addressed **`MemoryPacket`** Delegated Graph Instances, offline **Reconstructive Certificates** (including **`SweepCoverageProof`** completeness witnesses), and pure-Go SQLite storage with zero CGO (`CGO_ENABLED=0`).

> **Looking to install Nektar for your agents?** Start at **[github.com/kryptokrates/nektar](https://github.com/kryptokrates/nektar)** (`curl -fsSL https://nektar.run/install.sh | sh`, then `nektar setup`).

---

## Build & Test

```sh
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test ./...
```

On Linux/macOS with a C toolchain installed, run the race detector as well:

```sh
go test -race ./...
```

---

## Security Boundaries (Enforced by `arch_test.go`)

- **Strict 4-layer acyclic package graph:** Lower layers never import higher layers (`TestArchLayering`).
- **Isolated key custody:** Raw `ec.PrivateKey` access is confined exclusively to `allowedPrivateKeyPkgs` (`wallet` primary; `core`, `bstack`, `contracts`, and `module` low-level signing helpers).
- **Keyless scoped evaluation:** `memengine` Clearance KeyRing verification paths never touch wallet master keys (`TestArchMemengineKeylessPathNoMasterKey`).
- **Zero-CGO static portability:** `modernc.org/sqlite` only — no `mattn/go-sqlite3`, no `import "C"`, and no `gnark` SNARK dependencies.

<details>
<summary><strong>Technical architecture: 4-layer pure-Go package layout &amp; cryptographic TCB</strong></summary>

Grounded in [arXiv:2506.13246v1](https://arxiv.org/html/2506.13246v1):

- **Layer 0 (`abox`, `buildinfo`, `clientcat`, `core`, `epistemic`, `eventbus`, `ilangcore`, `ipc`, `merkle`, `protocol`, `sqliteutil`, `store`, `sysutil`, `telemetry`):** Pure-Go constant-time `secp256k1` (`ScalarMultConstTime` / `ScalarBaseMultConstTime`), canonical RFC 8949 CDE CBOR (`nkt1`), Dual-Class Merkle Automaton (`RecordClassFragment` knowledge vertices $K_i = (d_i, p_i)$ vs. domain-separated `0x02` `RecordClassTrace` execution transitions), single canonical **Epistemic Stratum** resolver (`epistemic.Resolve`: `Primary`, `Verified`, `Unverified` with ECDSA-signed `Provenance.Modality` bound into `HDP`), Merkle/MMR/SMT inclusion & non-membership proofs, ordered `ABoxIndex`, peer-authenticated local IPC, and single-writer pure-Go SQLite WAL (`store`).
- **Layer 1 (`artifactsig`, `autonomy`, `bstack`, `contracts`, `fabric`, `guard`, `lattice`, `marketpolicy`, `receipt`, `spendguard`, `wallet`):** `CLKA v3` GGM binary-HKDF Access Lattice (**Context**, **Public**, **Vault**) & epoch-bounded `KeyRing`s (`[MinEpoch, MaxEpoch]`), BRC-100 wallet custody, Rúnar-compiled Bitcoin Script covenants (`NektarAnchor` Oracle-of-Record head-UTXO succession & key rotation), fail-closed `SpendGuard` caps, and compact `nektarr1.*` CBOR receipts (including CBOR Key `29` `SweepCoverageProof` completeness proofs).
- **Layer 2 (`archive`, `backup`, `chain`, `krtransport`, `memrepo`, `module`, `p2pgasp`, `signer`, `testkit`):** Witnessed PoW SPV header tracking, Git-DAG `memrepo` & recipient-addressed `MemoryPacket` Delegated Graph Instances (preserving immutable `Origin` + `TransferHop` + blinded `PaymentCommitment` lineage), encrypted `KeyRing` transport (`krtransport`), OS-isolated `nektar-signer`, BRC-88 GASP sync, and streamed `O(1 MiB)` `NKTBAK02` AES-256-GCM backups.
- **Layer 3 (`discovery`, `hub`, `memengine`):** Shared verifiable memory & non-blocking Clock Anchoring engine (`memengine`, including keyless `EvaluateLawBookWithKeyRing`), BRC-104 handle discovery, and bare-origin LightBSV Overlay Hub host.

Cross-language golden vectors: `python3 scripts/verify_vectors.py` · Constant-time assembly check: `bash scripts/check_ct_asm.sh`.

</details>

---

## License

MIT
