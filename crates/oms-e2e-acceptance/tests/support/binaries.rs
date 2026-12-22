//! Builds the binaries that the acceptance tests run.
//!
//! Cargo runs once per test process and binary even if the file exists, because an existing one may
//! be out of date.

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::LazyLock,
};

use serde_json::Value;

static OMS_CLI: LazyLock<PathBuf> =
    LazyLock::new(|| build_binary("oms-engine", "oms", &["--locked", "-p", "oms-cli"]));
static OMS_TOOL_FILES: LazyLock<PathBuf> =
    LazyLock::new(|| build_binary("oms-tool-files", "oms-tool-files", &["--locked"]));

/// Path of an `oms` binary built from the current sources.
pub(crate) fn ensure_oms_cli_binary() -> PathBuf {
    OMS_CLI.clone()
}

/// Paths of the `oms-tool-files` module manifest and of a binary built from the current sources.
pub(crate) fn ensure_oms_tool_files_binary() -> (PathBuf, PathBuf) {
    (
        repo_dir("oms-tool-files").join("oms-module.toml"),
        OMS_TOOL_FILES.clone(),
    )
}

/// Build the binary `bin` of the sibling repo `repo` in debug mode and return its path.
pub(crate) fn build_binary(repo: &str, bin: &str, cargo_args: &[&str]) -> PathBuf {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    // Cargo reports where it put the binary, so `CARGO_TARGET_DIR` and Cargo config are respected.
    let output = Command::new(cargo)
        .args(["build", "--message-format=json-render-diagnostics"])
        .arg("--manifest-path")
        .arg(repo_dir(repo).join("Cargo.toml"))
        .args(["--bin", bin])
        .args(cargo_args)
        .stderr(Stdio::inherit())
        .output()
        .expect("run cargo build");
    assert!(output.status.success(), "cargo build of `{bin}` failed");

    String::from_utf8(output.stdout)
        .expect("cargo messages are UTF-8")
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|message| message["target"]["name"] == bin)
        .find_map(|message| message["executable"].as_str().map(PathBuf::from))
        .expect("cargo reports the path of the binary")
}

fn repo_dir(repo: &str) -> PathBuf {
    // CARGO_MANIFEST_DIR is `<parent>/oms-engine/crates/oms-e2e-acceptance`.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("parent directory of the repos")
        .join(repo)
}
