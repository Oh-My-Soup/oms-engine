# oms-engine

The runtime behind [OMS](https://github.com/Oh-My-Soup/oms-next). It runs sessions and tool calls, stores their history in SQLite, checks permissions, sandboxes tool processes and installs signed modules.

It runs on Linux, macOS and Windows, on x64 and ARM64. The verification below needs Linux.

The rules that decide what is allowed live in eight small kernel crates that are formally verified with [Verus](https://github.com/verus-lang/verus). The other crates do the I/O and call into them.

## Runtime crates

| Crate | Purpose |
| --- | --- |
| `oms-runtime` | Runs a session: model turns, tool calls, approvals, compaction and crash recovery |
| `oms-storage-sqlite` | Session store in SQLite, JSONL import and export, moving a session between databases |
| `oms-memory-local` | Local note memory in SQLite, and the planner that orders prompt contributions |
| `oms-security-runtime` | Brokers for file reads and HTTP credentials, and redaction of secrets in streamed output |
| `oms-model-catalog` | Reads the user's model catalog and settings, and sets up the credential broker for the chosen model |
| `oms-wasm-host` | Runs WebAssembly component tools with fuel, memory, time and output limits |
| `oms-store` | Installs modules from signed local, TUF and OCI sources, and records and revokes permission grants |
| `oms-daemon` | Per-user service, on a Unix socket or a Windows named pipe, for session leases, provider concurrency slots and credentials |
| `oms-profile-builder` | Generates a custom binary crate from a profile, with a build attestation |
| `oms-admin` | Store, session, daemon and build commands that the `oms` and `oms-next` command line tools share |
| `oms-cli` | The `oms` command line tool |

## Verified kernels

| Crate | Decides |
| --- | --- |
| `oms-kernel` | Tool call lifecycle, scheduling, permissions, approvals, session history and retries |
| `oms-redaction-kernel` | Redaction of secrets that may be split across stream chunks |
| `oms-store-kernel` | Update metadata rollback checks, archive path and size limits, grant matching |
| `oms-move-kernel` | Two-phase session moves with only one writable copy |
| `oms-board-kernel` | Shared board halts, file claims and task dependencies |
| `oms-beads-kernel` | Task graph claims, cycle checks, priorities and paging |
| `oms-mnemopi-kernel` | Which stored beliefs are active, feedback scores and recall ranking |
| `oms-compaction-kernel` | Context compaction stages and cut points, screen coordinate mapping |

The proofs cover the kernel code only. [TCB.md](TCB.md) lists what each kernel proves, the proof counts, and what is assumed about everything outside them. [docs/RFC-0001.md](docs/RFC-0001.md) is the original architecture design, which source comments cite by section and requirement ID. Coding standards, lints, formatting and verification rules live in [RFC-0002](https://github.com/Oh-My-Soup/oms-next/blob/main/docs/RFC-0002.md).

## Run the proofs

You need Linux, Rust 1.100.1 and Verus `0.2026.12.13.c2ee748`. Set `VERUS_BIN_DIR` to the directory that contains `verus` and `cargo-verus`:

```bash
export VERUS_BIN_DIR=/path/to/verus-x86-linux
./scripts/verify-kernels.sh              # all kernels
./scripts/verify-kernels.sh oms-kernel   # one kernel
```

The script rejects `unsafe` code and proof escape hatches such as `assume` and `admit`, runs `cargo-verus verify`, compares the number of proofs with [TCB.md](TCB.md), and runs the kernel's tests.

## Development

Requires Rust 1.100.1. Clone `oms-contracts`, `oms-platform`, `oms-provider-openai` and `oms-frontend-tui` next to this repo. `oms-provider-openai` is only for `oms-model-catalog` and `oms-cli`, and `oms-frontend-tui` only for `oms-cli`. The tests compile a WebAssembly guest, so add its target first:

```bash
rustup target add wasm32-wasip2
cargo test
```

The end-to-end tests are in [oms-next](https://github.com/Oh-My-Soup/oms-next). The sandbox for tool processes is `oms-confinement` in [oms-platform](https://github.com/Oh-My-Soup/oms-platform).

## License

[MIT](LICENSE)
