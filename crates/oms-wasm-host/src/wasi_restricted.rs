//! Zero-authority WASI context builder for `wasm32-wasip2` components.
//!
//! Rust `std` compiled for `wasm32-wasip2` links minimal WASI p2 runtime hooks
//! (allocator/abort/preopens table queries). This module supplies a completely
//! empty, restricted [`WasiCtx`] with:
//! - **ZERO** preopened directories (no ambient filesystem access)
//! - **ZERO** inherited environment variables or argv
//! - **ZERO** network access (TCP, UDP, and DNS lookup all explicitly disabled)
//! - **ZERO** inherited host stdio (stdin closed, stdout/stderr discarded)
//! - **ZERO** ambient host clocks (fixed zero wall & monotonic clocks)
//!
//! All real authority flows EXCLUSIVELY through `oms:plugin/host-caps`.

#![forbid(unsafe_code)]

use std::time::Duration;

use wasmtime_wasi::{HostMonotonicClock, HostWallClock, WasiCtx, WasiCtxBuilder};

/// Zero-authority wall clock returning epoch zero (no host time leakage).
struct ZeroWallClock;

impl HostWallClock for ZeroWallClock {
    fn resolution(&self) -> Duration {
        Duration::from_secs(1)
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

/// Zero-authority monotonic clock returning 0 ns (no high-resolution timing side channel).
struct ZeroMonotonicClock;

impl HostMonotonicClock for ZeroMonotonicClock {
    fn resolution(&self) -> u64 {
        1_000_000_000
    }

    fn now(&self) -> u64 {
        0
    }
}

/// Build a completely restricted [`WasiCtx`] granting zero ambient host authority.
pub(crate) fn build_restricted_wasi_ctx() -> WasiCtx {
    let mut builder = WasiCtxBuilder::new();
    builder
        .wall_clock(ZeroWallClock)
        .monotonic_clock(ZeroMonotonicClock)
        .allow_tcp(false)
        .allow_udp(false)
        .allow_ip_name_lookup(false);
    builder.build()
}
