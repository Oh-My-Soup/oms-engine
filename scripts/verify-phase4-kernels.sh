#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BOARD_DIR="${REPO_ROOT}/crates/oms-board-kernel"
BEADS_DIR="${REPO_ROOT}/crates/oms-beads-kernel"
MNEMOPI_DIR="${REPO_ROOT}/crates/oms-mnemopi-kernel"
COMPACTION_DIR="${REPO_ROOT}/crates/oms-compaction-kernel"

# Prepend pinned Rust + Verus + Z3 toolchain if installed at the standard location.
VERUS_BIN_DIR="${VERUS_BIN_DIR:-/home/oms/oms-next/tools/verus/0.2026.12.13.c2ee748/verus-x86-linux}"
if [[ -d "${VERUS_BIN_DIR}" ]]; then
    export PATH="/home/oms/.cargo/bin:${VERUS_BIN_DIR}:${PATH}"
else
    export PATH="/home/oms/.cargo/bin:${PATH}"
fi

FORBIDDEN_PATTERN='(\bassume\s*\(|\badmit\s*\(|external_body|external_fn_specification|external_type_specification|#\[verifier::external\]|\bunsafe\b)'

audit_kernel() {
    local name="$1"
    local src_dir="$2"

    echo "==> Auditing ${name} proof hygiene (zero assume/admit/external_body/unsafe/cfg(not(verus_only)))..."

    if ! grep -q '^#!\[forbid(unsafe_code)\]' "${src_dir}/lib.rs"; then
        echo "ERROR: ${src_dir}/lib.rs MUST contain #![forbid(unsafe_code)]" >&2
        exit 1
    fi

    if grep -rnE "${FORBIDDEN_PATTERN}" "${src_dir}"; then
        echo "ERROR: Forbidden unverified construct found in ${src_dir}!" >&2
        exit 1
    fi

    if grep -rn 'cfg(not(verus_only))' "${src_dir}"; then
        echo "ERROR: cfg(not(verus_only)) is prohibited in ${src_dir}!" >&2
        exit 1
    fi

    echo "    ${name} hygiene audit PASSED (0 forbidden constructs)."
}

echo "==> [1/10] Auditing Phase 4 kernel proof hygiene (4 kernels)..."
audit_kernel "oms-board-kernel" "${BOARD_DIR}/src"
audit_kernel "oms-beads-kernel" "${BEADS_DIR}/src"
audit_kernel "oms-mnemopi-kernel" "${MNEMOPI_DIR}/src"
audit_kernel "oms-compaction-kernel" "${COMPACTION_DIR}/src"

echo "==> [2/10] Checking toolchain versions..."
rustc --version
verus --version

echo "==> [3/10] Running Verus verification on oms-board-kernel (136 proofs)..."
cargo-verus verify --manifest-path "${BOARD_DIR}/Cargo.toml"

echo "==> [4/10] Running Verus verification on oms-beads-kernel (131 proofs)..."
cargo-verus verify --manifest-path "${BEADS_DIR}/Cargo.toml"

echo "==> [5/10] Running Verus verification on oms-mnemopi-kernel (106 proofs)..."
cargo-verus verify --manifest-path "${MNEMOPI_DIR}/Cargo.toml"

echo "==> [6/10] Running Verus verification on oms-compaction-kernel (79 proofs)..."
cargo-verus verify --manifest-path "${COMPACTION_DIR}/Cargo.toml"

echo "==> [7/10] Running executable Rust unit & integration tests on oms-board-kernel..."
RUSTFLAGS="-D warnings" cargo test --manifest-path "${BOARD_DIR}/Cargo.toml"

echo "==> [8/10] Running executable Rust unit & integration tests on oms-beads-kernel..."
RUSTFLAGS="-D warnings" cargo test --manifest-path "${BEADS_DIR}/Cargo.toml"

echo "==> [9/10] Running executable Rust unit & integration tests on oms-mnemopi-kernel..."
RUSTFLAGS="-D warnings" cargo test --manifest-path "${MNEMOPI_DIR}/Cargo.toml"

echo "==> [10/10] Running executable Rust unit & integration tests on oms-compaction-kernel..."
RUSTFLAGS="-D warnings" cargo test --manifest-path "${COMPACTION_DIR}/Cargo.toml"

echo "==> SUCCESS: All 4 Phase 4 Verus kernels (oms-board-kernel 136 + oms-beads-kernel 131 + oms-mnemopi-kernel 106 + oms-compaction-kernel 79 = 452 proofs; 1,315 total across all 8 kernels) verified and tested with 0 errors."
