#!/usr/bin/env bash
# Checks the verified kernels: proof rules, Verus proofs, proof counts and tests.
#
# Usage: scripts/verify-kernels.sh [kernel ...]
# Without arguments it checks every kernel in the table in TCB.md, which also holds the expected
# proof counts. Set VERUS_BIN_DIR to the directory with `verus` and `cargo-verus`, or put it in PATH.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

readonly VERUS_VERSION=0.2026.12.13.c2ee748
RUST_VERSION="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
readonly RUST_VERSION
# `verifier::external` also matches `external_body` and the other `external_*` attributes.
readonly ESCAPE_HATCHES='\baxiom\b|verus_verify\s*\(\s*external|\bassume\s*\(|\badmit\s*\(|\bunsafe\b|verifier\s*(::\s*|\(\s*)external|assume_specification|external_(body|fn_specification|type_specification|trait_specification)|cfg\s*\(\s*not\s*\(\s*verus_only'

if [[ -n "${VERUS_BIN_DIR:-}" ]]; then
    PATH="$VERUS_BIN_DIR:$PATH"
fi

fail() {
    echo "error: $*" >&2
    exit 1
}

expected_proofs() {
    awk -F'|' -v crate="\`crates/$1\`" '{ gsub(/ /, "", $2); gsub(/[ ,]/, "", $3) } $2 == crate { print $3 }' TCB.md
}

check_versions() {
    local rust verus
    rust="$(rustc --version)"
    verus="$(verus --version)"
    [[ "$rust" == "rustc $RUST_VERSION "* ]] || fail "expected Rust $RUST_VERSION, found: $rust"
    [[ "$verus" == *"$VERUS_VERSION"* ]] || fail "expected Verus $VERUS_VERSION, found: $verus"
}

check_proof_rules() {
    local src="crates/$1/src"
    grep -q '^#!\[forbid(unsafe_code)\]' "$src/lib.rs" || fail "$src/lib.rs must forbid unsafe code"
    if grep -rnE "$ESCAPE_HATCHES" "$src"; then
        fail "$1 uses a proof escape hatch"
    fi
}

check_proofs() {
    local kernel="$1" expected output verified started="$SECONDS"
    expected="$(expected_proofs "$kernel")"
    [[ -n "$expected" ]] || fail "TCB.md has no proof count for $kernel"
    # Verus does nothing for a crate that is already built.
    touch "crates/$kernel/src/lib.rs"
    output="$(cargo-verus verify --manifest-path "crates/$kernel/Cargo.toml" 2>&1)" || {
        echo "$output" >&2
        fail "$kernel does not verify"
    }
    verified="$(sed -n 's/^verification results:: \([0-9]*\) verified, 0 errors.*/\1/p' <<<"$output" | tail -1)"
    [[ "$verified" == "$expected" ]] ||
        fail "$kernel has ${verified:-no} verified proofs, TCB.md expects $expected"
    echo "$kernel: $verified proofs, $((SECONDS - started)) s"
}

if (($#)); then
    kernels=("$@")
else
    mapfile -t kernels < <(sed -n 's/^| `crates\/\(oms-[a-z-]*kernel\)` |.*/\1/p' TCB.md)
fi
((${#kernels[@]})) || fail "no kernels found in TCB.md"
if ! (($#)); then
    for dir in crates/*-kernel; do
        [[ " ${kernels[*]} " == *" ${dir#crates/} "* ]] || fail "TCB.md has no row for ${dir#crates/}"
    done
fi

check_versions
for kernel in "${kernels[@]}"; do
    check_proof_rules "$kernel"
    check_proofs "$kernel"
    RUSTFLAGS="--deny warnings" cargo test --quiet --manifest-path "crates/$kernel/Cargo.toml"
done
