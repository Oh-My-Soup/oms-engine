//! Wasmtime Component Model bindings generated from `oms-wit` (`wit/oms.wit`).
//!
//! Kept in an isolated submodule because `wasmtime::component::bindgen!` expands
//! macro-generated canonical ABI glue.

wasmtime::component::bindgen!({
    world: "tool-plugin",
    path: "../../../oms-contracts/crates/oms-wit/wit",
    imports: {
        default: async | trappable,
    },
    exports: {
        default: async,
    },
});
