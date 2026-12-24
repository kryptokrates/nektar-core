#!/usr/bin/env bash
set -euo pipefail

# Verifies compiled machine code of constant-time secp256k1 and GF(256) primitives
# contains no unexpected conditional branch instructions outside pinned public bounds/loop checks.
# Re-run whenever upgrading the Go toolchain or github.com/decred/dcrd/dcrec/secp256k1/v4.

export GOWORK=off
export CGO_ENABLED=0

TMPDIR_CT="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_CT"' EXIT

go test -c -o "$TMPDIR_CT/core.test" ./core
go test -c -o "$TMPDIR_CT/wallet.test" ./wallet

BRANCH_RE='\b(JE|JNE|JZ|JNZ|JL|JLE|JG|JGE|JA|JAE|JB|JBE|JS|JNS|JC|JNC|B\.EQ|B\.NE|B\.LT|B\.LE|B\.GT|B\.GE|B\.LO|B\.LS|B\.HI|B\.HS|CBZ|CBNZ|TBZ|TBNZ)\b'

check_max_branches() {
  local bin="$1"
  local sym="$2"
  local max_allowed="$3"
  local dump
  dump="$(go tool objdump -s "$sym" "$bin")"
  if [[ -z "$dump" ]]; then
    echo "FAIL: symbol regex '$sym' matched zero instructions in $bin" >&2
    exit 1
  fi
  local count
  count="$(printf '%s\n' "$dump" | grep -Ec "$BRANCH_RE" || true)"
  echo "CT asm check: $sym -> $count conditional branches (max $max_allowed)"
  if (( count > max_allowed )); then
    echo "FAIL: $sym emitted $count conditional branches (> $max_allowed):" >&2
    printf '%s\n' "$dump" | grep -E "$BRANCH_RE" >&2 || true
    exit 1
  fi
}

# Pure straight-line RCB projective point arithmetic & cmov: only Go stack-growth check allowed (1 each).
check_max_branches "$TMPDIR_CT/core.test" 'core\.cmovProjPoint\(' 1
check_max_branches "$TMPDIR_CT/core.test" 'core\.rcbAdd\(' 1
check_max_branches "$TMPDIR_CT/core.test" 'core\.rcbDouble\(' 1
check_max_branches "$TMPDIR_CT/core.test" 'core\.projToJacobian\(' 1
check_max_branches "$TMPDIR_CT/core.test" 'core\.jacobianToProj\(' 2

# Fixed-window constant-time scalar mult: stack check + nil checks + fixed public loop counters only.
check_max_branches "$TMPDIR_CT/core.test" 'core\.ScalarMultConstTime\(' 9
check_max_branches "$TMPDIR_CT/core.test" 'core\.ScalarBaseMultConstTime\(' 6

# dsecp FieldVal core arithmetic: stack-growth checks only.
check_max_branches "$TMPDIR_CT/core.test" 'FieldVal\)\.(Mul|SquareVal|Normalize|Add|Negate)$' 5

# Branchless straight-line GF(256) Fermat inverse (0^254 == 0; fixed 8-bit loop inside gf256Mul).
check_max_branches "$TMPDIR_CT/wallet.test" 'wallet\.gf256Inv\(' 16

echo "OK: all constant-time assembly branch budgets passed."
