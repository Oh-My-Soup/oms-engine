#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
KERNEL_DIR="${REPO_ROOT}/crates/oms-kernel"
KERNEL_MANIFEST="${KERNEL_DIR}/Cargo.toml"
KERNEL_SRC="${KERNEL_DIR}/src"

# Prepend pinned Rust + Verus + Z3 toolchain if installed at the standard location.
VERUS_BIN_DIR="${VERUS_BIN_DIR:-/home/oms/oms-next/tools/verus/0.2026.12.13.c2ee748/verus-x86-linux}"
if [[ -d "${VERUS_BIN_DIR}" ]]; then
    export PATH="/home/oms/.cargo/bin:${VERUS_BIN_DIR}:${PATH}"
else
    export PATH="/home/oms/.cargo/bin:${PATH}"
fi

echo "==> [1/4] Auditing oms-kernel proof hygiene (zero assume/admit/external_body/unsafe)..."

if ! grep -q '^#!\[forbid(unsafe_code)\]' "${KERNEL_SRC}/lib.rs"; then
    echo "ERROR: ${KERNEL_SRC}/lib.rs MUST contain #![forbid(unsafe_code)]" >&2
    exit 1
fi

FORBIDDEN_PATTERN='(\bassume\s*\(|\badmit\s*\(|external_body|external_fn_specification|external_type_specification|#\[verifier::external\]|\bunsafe\b)'
if grep -rnE "${FORBIDDEN_PATTERN}" "${KERNEL_SRC}"; then
    echo "ERROR: Forbidden unverified construct (assume/admit/external_body/unsafe) found in ${KERNEL_SRC}!" >&2
    exit 1
fi

# Verify cfg(verus_only) is ONLY used for ghost/spec trait imports or PartialEqSpecImpl, never executable logic.
if grep -rn 'cfg(not(verus_only))' "${KERNEL_SRC}"; then
    echo "ERROR: cfg(not(verus_only)) is prohibited — production and verified builds must execute identical code!" >&2
    exit 1
fi

echo "    Proof hygiene audit PASSED (0 forbidden constructs)."

echo "==> [2/4] Checking toolchain versions..."
rustc --version
verus --version

echo "==> [3/4] Running full Verus verification (cargo-verus verify)..."
cargo-verus verify --manifest-path "${KERNEL_MANIFEST}"

echo "==> [4/4] Running executable Rust unit & integration tests (RUSTFLAGS=\"-D warnings\" cargo test)..."
RUSTFLAGS="-D warnings" cargo test --manifest-path "${KERNEL_MANIFEST}"

echo "==> SUCCESS: oms-kernel verified and tested with 0 errors."
