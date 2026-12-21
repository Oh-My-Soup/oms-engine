# oms-engine

The runtime behind [OMS](https://github.com/Oh-My-Soup/oms-next). It runs sessions and tool calls, stores their history in SQLite, checks permissions, sandboxes tool processes and installs signed modules.

The rules that decide what is allowed live in eight small kernel crates that are formally verified with [Verus](https://github.com/verus-lang/verus). The other crates do the I/O and call into them.

## Runtime crates

| Crate | Purpose |
| --- | --- |
| `oms-runtime` | Runs a session: model turns, tool calls, approvals, compaction and crash recovery |
| `oms-storage-sqlite` | Session store in SQLite, JSONL import and export, moving a session between databases |
| `oms-memory-local` | Local note memory in SQLite, and the planner that orders prompt contributions |
| `oms-security-runtime` | Brokers for file reads and HTTP credentials, and redaction of secrets in streamed output |
| `oms-confinement` | Linux sandbox for tool processes: Landlock, seccomp and resource limits |
| `oms-wasm-host` | Runs WebAssembly component tools with fuel, memory, time and output limits |
| `oms-store` | Installs modules from signed local, TUF and OCI sources, and records permission grants |
| `oms-daemon` | Per-user Unix socket service for session leases, provider concurrency slots and credentials |
| `oms-profile-builder` | Generates a custom binary crate from a profile, with a build attestation |
| `oms-cli` | The `oms` command line tool for this workspace |
| `oms-e2e-acceptance` | End-to-end tests across the engine, the CLI and the modules |

## Verified kernels

| Crate | Decides | Script |
| --- | --- | --- |
| `oms-kernel` | Tool call lifecycle, scheduling, permissions, approvals, session history and retries | `verify-kernel.sh` |
| `oms-redaction-kernel` | Redaction of secrets that may be split across stream chunks | `verify-phase2-kernels.sh` |
| `oms-store-kernel` | Update metadata rollback checks, archive path and size limits, grant matching | `verify-phase2-kernels.sh` |
| `oms-move-kernel` | Two-phase session moves with only one writable copy | `verify-phase3-kernels.sh` |
| `oms-board-kernel` | Shared board halts, file claims and task dependencies | `verify-phase4-kernels.sh` |
| `oms-beads-kernel` | Task graph claims, cycle checks, priorities and paging | `verify-phase4-kernels.sh` |
| `oms-mnemopi-kernel` | Which stored beliefs are active, feedback scores and recall ranking | `verify-phase4-kernels.sh` |
| `oms-compaction-kernel` | Context compaction stages and cut points, screen coordinate mapping | `verify-phase4-kernels.sh` |

The proofs cover the kernel code only. [TCB.md](TCB.md) lists what each kernel proves, the proof counts, and what is assumed about everything outside them. [docs/RFC-0001.md](docs/RFC-0001.md) is the original architecture design, which source comments cite by section and requirement ID.

## Run the proofs

You need Rust 1.100.1 and Verus `0.2026.12.13.c2ee748` for Linux. Set `VERUS_BIN_DIR` to the directory that contains `verus` and `cargo-verus`, and run the scripts from the repo root:

```bash
export VERUS_BIN_DIR=/path/to/verus-x86-linux
./scripts/verify-kernel.sh
./scripts/verify-phase2-kernels.sh
./scripts/verify-phase3-kernels.sh
./scripts/verify-phase4-kernels.sh
```

The built-in default for `VERUS_BIN_DIR` is a path on the original development machine. If the directory does not exist, the scripts use `verus` and `cargo-verus` from your `PATH`.

Each script rejects `unsafe` code and proof escape hatches such as `assume` and `admit`, runs `cargo-verus verify`, then runs the kernel's tests with warnings as errors.

## Development

Requires Rust 1.100.1. Clone these repos next to this one:

- `oms-contracts`, `oms-platform`
- `oms-provider-anthropic`, `oms-provider-google`, `oms-provider-openai`
- `oms-frontend-acp`, `oms-frontend-tui`
- `oms-memory-mnemopi`, `oms-middleware-core`, `oms-observer-observational`
- `oms-tool-board`, `oms-tool-desktop`, `oms-tool-mcp-bridge`, `oms-tool-re-disasm`, `oms-tool-shell`

The end-to-end tests also need `oms-tool-files` and `oms-store-dev` next to this repo. They run debug binaries from `oms-tool-files` and `oms-tool-mcp-bridge` and compile a WebAssembly guest, so build the binaries and add the target first. From the repo root:

```bash
rustup target add wasm32-wasip2
(cd ../oms-tool-files && cargo build)
(cd ../oms-tool-mcp-bridge && cargo build)
cargo test
```

## License

[MIT](LICENSE)
