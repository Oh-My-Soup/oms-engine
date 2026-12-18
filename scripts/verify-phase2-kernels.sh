#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

REDACTION_DIR="${REPO_ROOT}/crates/oms-redaction-kernel"
STORE_DIR="${REPO_ROOT}/crates/oms-store-kernel"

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

echo "==> [1/6] Auditing Phase 2 kernel proof hygiene..."
audit_kernel "oms-redaction-kernel" "${REDACTION_DIR}/src"
audit_kernel "oms-store-kernel" "${STORE_DIR}/src"

echo "==> [2/6] Checking toolchain versions..."
rustc --version
verus --version

echo "==> [3/6] Running Verus verification on oms-redaction-kernel..."
cargo-verus verify --manifest-path "${REDACTION_DIR}/Cargo.toml"

echo "==> [4/6] Running Verus verification on oms-store-kernel..."
cargo-verus verify --manifest-path "${STORE_DIR}/Cargo.toml"

echo "==> [5/6] Running executable Rust unit & integration tests on oms-redaction-kernel..."
RUSTFLAGS="-D warnings" cargo test --manifest-path "${REDACTION_DIR}/Cargo.toml"

echo "==> [6/6] Running executable Rust unit & integration tests on oms-store-kernel..."
RUSTFLAGS="-D warnings" cargo test --manifest-path "${STORE_DIR}/Cargo.toml"

echo "==> SUCCESS: Both Phase 2 Verus kernels (oms-redaction-kernel & oms-store-kernel) verified and tested with 0 errors."
