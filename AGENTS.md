# nektar-core — Shared Pure-Go Substrate Checklist

**North Star (`../nektar/docs/specs/00-product-thesis.md`):** Shared zero-CGO Go 1.27 verifiable memory, Git-DAG (`memrepo`), CLKA v3 GGM `lattice`, SQLite WAL `store`, `archive`/`backup`, LightBSV `hub`/`p2pgasp`, and BRC-100 `wallet` substrate consumed by `nektar` and `nektar-memory`.

## 1. Layering, Purity & Custody Gates (`arch_test.go`)

- **4-layer DAG (`TestArchLayerBoundaries`):**
  - `L0`: `buildinfo`, `core`, `eventbus`, `ilangcore`, `store`, `telemetry` (`core` imports zero sibling packages)
  - `L1`: `artifactsig`, `autonomy`, `bstack`, `contracts`, `fabric`, `guard`, `lattice`, `receipt`, `wallet`
  - `L2`: `archive`, `backup`, `chain`, `memrepo`, `module`, `p2pgasp`, `testkit`
  - `L3`: `discovery`, `hub`, `memengine`
- **Hard bans (`TestArchPurityAndKeyCustody`):** Zero `mangle-go`, `goldmark`, `nektar`, or `nektar-memory` imports. Zero `net/http` inside offline `lattice`, `receipt`, or `archive`.
- **Guarded BEEF & key custody:** Always parse untrusted BEEF via `guard.ParseBEEF` (`TestArchGuardedBEEFParsing`, except `testkit`). Never reference raw `ec`/`dsecp` private-key constructors outside `allowedPrivateKeyPkgs` (prefer confining custody strictly to `wallet`).
- **File-size ratchet (`TestArchFileSizeRatchet`):** New production `.go` files `<= 750` LOC (hard ceiling `< 1200` LOC; never raise `legacyFileLineCeilings`).

## 2. Verification & Multi-Repo Release Order

- **Release `nektar-core` first:** Verify standalone with **`GOWORK=off`** (`CGO_ENABLED=0 go test -race ./...` and `golangci-lint run ./...`), tag `vX.Y.Z`, and push before bumping `nektar` and `nektar-memory` `go.mod` pins.
- **WASM impact:** `archive`, `artifactsig`, `buildinfo`, `contracts`, `core`, `guard`, `lattice`, and `receipt` compile into `nektar`'s browser `verifycore.wasm` (`-tags nektar_lite`) — never pull `database/sql`, `modernc.org/sqlite`, `os/exec`, or `net/http` into their transitive graph.
- **GitHub Push Protection (`GH013`):** Construct synthetic test secret prefixes dynamically (`"sk-" + "proj-..."`) — never as literal strings.
