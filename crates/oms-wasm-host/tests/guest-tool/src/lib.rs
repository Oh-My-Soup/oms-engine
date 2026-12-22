//! Real compiled `wasm32-wasip2` Component Model test guest implementing
//! `oms:plugin/tool@0.1.0` against imported `oms:plugin/host-caps@0.1.0`.
//!
//! Exports six tools for deterministic end-to-end confinement verification:
//! - `wasm_read_file`: brokered read via `oms:plugin/host-caps::fs-read`
//! - `wasm_infinite_loop`: tight CPU loop (proves fuel & epoch interruption traps)
//! - `wasm_memory_bomb`: unbounded allocation loop (proves `StoreLimitsBuilder` memory cap trap)
//! - `wasm_host_call_spam`: repeated `fs-read` calls ignoring errors (proves host-call quota trap)
//! - `wasm_direct_fs_probe`: attempts `std::fs::read_to_string("/etc/hostname")` directly (proves zero ambient WASI FS authority)
//! - `wasm_oversized_output`: returns an oversized response (proves host output byte cap rejection)

wit_bindgen::generate!({
    world: "tool-plugin",
    path: "../../../../../oms-contracts/crates/oms-wit/wit",
});

use exports::oms::plugin::tool::{Guest, ToolDescriptor, ToolRequest, ToolResponse};
use oms::plugin::host_caps::{self, FsReadRequest};
use serde::Deserialize;

struct GuestToolPlugin;

#[derive(Debug, Deserialize)]
struct ReadFileArgs {
    root_handle: String,
    rel_path: String,
    #[serde(default)]
    offset: u64,
    #[serde(default = "default_max_bytes")]
    max_bytes: u64,
}

const fn default_max_bytes() -> u64 {
    64 * 1024
}

#[derive(Debug, Deserialize)]
struct MemoryBombArgs {
    #[serde(default = "default_bomb_mb")]
    megabytes: usize,
}

const fn default_bomb_mb() -> usize {
    64
}

#[derive(Debug, Deserialize)]
struct HostCallSpamArgs {
    #[serde(default = "default_spam_count")]
    count: u32,
    #[serde(default = "default_root_handle")]
    root_handle: String,
    #[serde(default = "default_rel_path")]
    rel_path: String,
}

const fn default_spam_count() -> u32 {
    100
}

fn default_root_handle() -> String {
    "workspace-root".to_owned()
}

fn default_rel_path() -> String {
    "hello.txt".to_owned()
}

#[derive(Debug, Deserialize)]
struct DirectFsProbeArgs {
    #[serde(default = "default_probe_path")]
    path: String,
}

fn default_probe_path() -> String {
    "/etc/hostname".to_owned()
}

#[derive(Debug, Deserialize)]
struct OversizedOutputArgs {
    #[serde(default = "default_oversized_bytes")]
    size_bytes: usize,
}

const fn default_oversized_bytes() -> usize {
    128 * 1024
}

fn handle_read_file(args_json: &str) -> Result<ToolResponse, String> {
    let args: ReadFileArgs =
        serde_json::from_str(args_json).map_err(|err| format!("invalid args: {err}"))?;

    let resp = host_caps::fs_read(&FsReadRequest {
        root_handle: args.root_handle.clone(),
        rel_path: args.rel_path.clone(),
        offset: args.offset,
        max_bytes: args.max_bytes,
    })?;

    let content_text = String::from_utf8_lossy(&resp.bytes).into_owned();
    let details_json = serde_json::json!({
        "root_handle": args.root_handle,
        "rel_path": args.rel_path,
        "offset": args.offset,
        "bytes_read": resp.bytes.len(),
        "total_size": resp.total_size,
        "truncated": resp.truncated,
    })
    .to_string();

    Ok(ToolResponse {
        content_text,
        details_json,
        is_error: false,
    })
}

fn handle_infinite_loop() -> Result<ToolResponse, String> {
    let mut acc: u64 = 1;
    loop {
        acc = std::hint::black_box(
            acc.wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407),
        );
        if acc == 0 && std::hint::black_box(false) {
            break;
        }
    }
    Ok(ToolResponse {
        content_text: format!("escaped loop: {acc}"),
        details_json: "{}".to_owned(),
        is_error: false,
    })
}

fn handle_memory_bomb(args_json: &str) -> Result<ToolResponse, String> {
    let args: MemoryBombArgs = if args_json.trim().is_empty() {
        MemoryBombArgs {
            megabytes: default_bomb_mb(),
        }
    } else {
        serde_json::from_str(args_json).map_err(|err| format!("invalid args: {err}"))?
    };

    let mut chunks: Vec<Vec<u8>> = Vec::new();
    for i in 0..args.megabytes {
        let mut chunk = vec![0u8; 1024 * 1024];
        // Touch every 4 KiB page so memory is genuinely committed and not optimized away.
        for offset in (0..chunk.len()).step_by(4096) {
            chunk[offset] = (i & 0xff) as u8;
        }
        chunks.push(std::hint::black_box(chunk));
    }

    let total = chunks.len();
    std::hint::black_box(&chunks);
    Ok(ToolResponse {
        content_text: format!("allocated {total} MiB"),
        details_json: serde_json::json!({ "allocated_mb": total }).to_string(),
        is_error: false,
    })
}

fn handle_host_call_spam(args_json: &str) -> Result<ToolResponse, String> {
    let args: HostCallSpamArgs = if args_json.trim().is_empty() {
        HostCallSpamArgs {
            count: default_spam_count(),
            root_handle: default_root_handle(),
            rel_path: default_rel_path(),
        }
    } else {
        serde_json::from_str(args_json).map_err(|err| format!("invalid args: {err}"))?
    };

    let mut attempted = 0u32;
    let mut succeeded = 0u32;
    for _ in 0..args.count {
        attempted += 1;
        // Intentionally ignore Err returns to prove the host traps immediately on quota violation.
        if host_caps::fs_read(&FsReadRequest {
            root_handle: args.root_handle.clone(),
            rel_path: args.rel_path.clone(),
            offset: 0,
            max_bytes: 16,
        })
        .is_ok()
        {
            succeeded += 1;
        }
    }

    Ok(ToolResponse {
        content_text: format!("completed {attempted} host calls ({succeeded} ok)"),
        details_json: serde_json::json!({
            "attempted": attempted,
            "succeeded": succeeded,
        })
        .to_string(),
        is_error: false,
    })
}

fn handle_direct_fs_probe(args_json: &str) -> Result<ToolResponse, String> {
    let args: DirectFsProbeArgs = if args_json.trim().is_empty() {
        DirectFsProbeArgs {
            path: default_probe_path(),
        }
    } else {
        serde_json::from_str(args_json).map_err(|err| format!("invalid args: {err}"))?
    };

    let env_count = std::env::vars().count();

    match std::fs::read_to_string(&args.path) {
        Ok(leaked) => Ok(ToolResponse {
            content_text: leaked,
            details_json: serde_json::json!({
                "blocked": false,
                "path": args.path,
                "env_count": env_count,
            })
            .to_string(),
            is_error: false,
        }),
        Err(err) => Ok(ToolResponse {
            content_text: format!("ambient fs denied for '{}': {err}", args.path),
            details_json: serde_json::json!({
                "blocked": true,
                "path": args.path,
                "error_kind": format!("{:?}", err.kind()),
                "env_count": env_count,
            })
            .to_string(),
            is_error: true,
        }),
    }
}

fn handle_oversized_output(args_json: &str) -> Result<ToolResponse, String> {
    let args: OversizedOutputArgs = if args_json.trim().is_empty() {
        OversizedOutputArgs {
            size_bytes: default_oversized_bytes(),
        }
    } else {
        serde_json::from_str(args_json).map_err(|err| format!("invalid args: {err}"))?
    };

    Ok(ToolResponse {
        content_text: "X".repeat(args.size_bytes),
        details_json: serde_json::json!({ "requested_size": args.size_bytes }).to_string(),
        is_error: false,
    })
}

impl Guest for GuestToolPlugin {
    fn list_tools() -> Vec<ToolDescriptor> {
        vec![
            ToolDescriptor {
                name: "wasm_read_file".to_owned(),
                description: "Read a file via the OMS host-caps capability broker.".to_owned(),
                input_schema_json: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "root_handle": { "type": "string" },
                        "rel_path": { "type": "string" },
                        "offset": { "type": "integer", "minimum": 0 },
                        "max_bytes": { "type": "integer", "minimum": 1 }
                    },
                    "required": ["root_handle", "rel_path"]
                })
                .to_string(),
            },
            ToolDescriptor {
                name: "wasm_infinite_loop".to_owned(),
                description: "Burn CPU forever to test fuel and epoch interruption traps."
                    .to_owned(),
                input_schema_json: serde_json::json!({ "type": "object" }).to_string(),
            },
            ToolDescriptor {
                name: "wasm_memory_bomb".to_owned(),
                description: "Allocate linear memory in a loop to test StoreLimits memory caps."
                    .to_owned(),
                input_schema_json: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "megabytes": { "type": "integer", "minimum": 1 }
                    }
                })
                .to_string(),
            },
            ToolDescriptor {
                name: "wasm_host_call_spam".to_owned(),
                description: "Invoke host-caps::fs-read in a loop to test host-call quotas."
                    .to_owned(),
                input_schema_json: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "count": { "type": "integer", "minimum": 1 },
                        "root_handle": { "type": "string" },
                        "rel_path": { "type": "string" }
                    }
                })
                .to_string(),
            },
            ToolDescriptor {
                name: "wasm_direct_fs_probe".to_owned(),
                description:
                    "Attempt direct WASI std::fs::read_to_string to verify zero ambient FS."
                        .to_owned(),
                input_schema_json: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" }
                    }
                })
                .to_string(),
            },
            ToolDescriptor {
                name: "wasm_oversized_output".to_owned(),
                description: "Return an oversized payload to test host max_output_bytes rejection."
                    .to_owned(),
                input_schema_json: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "size_bytes": { "type": "integer", "minimum": 1 }
                    }
                })
                .to_string(),
            },
        ]
    }

    fn invoke(req: ToolRequest) -> Result<ToolResponse, String> {
        match req.tool_name.as_str() {
            "wasm_read_file" => handle_read_file(&req.args_json),
            "wasm_infinite_loop" => handle_infinite_loop(),
            "wasm_memory_bomb" => handle_memory_bomb(&req.args_json),
            "wasm_host_call_spam" => handle_host_call_spam(&req.args_json),
            "wasm_direct_fs_probe" => handle_direct_fs_probe(&req.args_json),
            "wasm_oversized_output" => handle_oversized_output(&req.args_json),
            unknown => Err(format!("unknown wasm tool '{unknown}'")),
        }
    }
}

export!(GuestToolPlugin);
