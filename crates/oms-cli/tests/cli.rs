//! Tests that run the built `oms` binary.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread::{self, JoinHandle},
};

use oms_contracts::{
    ArtifactDigest, ExecutionContextScope, ModuleId, ModuleIdentity, ModuleTransport, PublisherId,
    StoreTrustRootId,
};
use oms_store::{HostGrantStore, TufRepositoryPublisher, TufSigningKey, current_target_triple};
use serde_json::{Value, json};

const API_KEY: &str = "sk-live-split-secret-0123456789";

/// A directory that is removed at the end of the test.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("oms-cli-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Where `oms` keeps its data for the user with this home directory.
fn data_home(home: &Path) -> PathBuf {
    home.join(if cfg!(windows) {
        "AppData/Local"
    } else {
        ".local/share"
    })
}

/// An `oms` command of a user with this home directory.
fn oms_command(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oms"));
    command
        .env("HOME", home)
        .env_remove("XDG_DATA_HOME")
        // Windows takes the folders from these.
        .env("USERPROFILE", home)
        .env("LOCALAPPDATA", data_home(home));
    command
}

fn oms<I: IntoIterator<Item = S>, S: AsRef<OsStr>>(home: &Path, args: I) -> Output {
    oms_command(home).args(args).output().expect("run oms")
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "oms failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// ============================================================================
// `oms run`
// ============================================================================

/// Serve one Chat Completions stream with these deltas, and return the base URL.
fn serve_one_completion(deltas: &[Value]) -> (String, JoinHandle<()>) {
    let mut body = String::new();
    for delta in deltas {
        let chunk = json!({
            "id": "chatcmpl_1",
            "object": "chat.completion.chunk",
            "choices": [{ "index": 0, "delta": delta, "finish_reason": null }]
        });
        body.push_str("data: ");
        body.push_str(&chunk.to_string());
        body.push_str("\n\n");
    }
    body.push_str(concat!(
        "data: {\"id\":\"chatcmpl_1\",\"object\":\"chat.completion.chunk\",",
        "\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],",
        "\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":4,\"total_tokens\":8}}\n\n",
        "data: [DONE]\n\n"
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut content_length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.trim().parse().unwrap();
                }
            }
        }
        let mut request = vec![0u8; content_length];
        reader.read_exact(&mut request).unwrap();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    (base_url, server)
}

/// Run one turn in which the model sends `deltas`.
fn run_turn(deltas: &[Value], json_output: bool) -> Output {
    let output = run_turn_into(deltas, json_output, Stdio::piped(), Stdio::piped());
    assert_success(&output);
    output
}

fn run_turn_into(deltas: &[Value], json_output: bool, stdout: Stdio, stderr: Stdio) -> Output {
    let dir = TempDir::new();
    let home = dir.path("home");
    let workspace = home.join("project");
    let agent_dir = dir.path("agent");
    let data_dir = dir.path("data");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&agent_dir).unwrap();

    let (base_url, server) = serve_one_completion(deltas);
    fs::write(
        agent_dir.join("config.yml"),
        "modelRoles:\n  default: local/mock\n",
    )
    .unwrap();
    fs::write(
        agent_dir.join("models.yml"),
        format!(
            r#"providers:
  local:
    baseUrl: "{base_url}"
    api: openai-completions
    apiKey: "{API_KEY}"
    models:
      - id: mock
        name: Mock
        contextWindow: 131072
        maxTokens: 1024
"#
        ),
    )
    .unwrap();

    let mut args = vec![
        OsStr::new("run"),
        OsStr::new("--prompt"),
        OsStr::new("hello"),
        OsStr::new("--oms-catalog"),
        OsStr::new("--oms-agent-dir"),
        agent_dir.as_os_str(),
        OsStr::new("--workspace"),
        workspace.as_os_str(),
        OsStr::new("--data-dir"),
        data_dir.as_os_str(),
    ];
    if json_output {
        args.push(OsStr::new("--json"));
    }
    let output = oms_command(&home)
        .args(args)
        .stdout(stdout)
        .stderr(stderr)
        .output()
        .expect("run oms");
    server.join().unwrap();
    output
}

/// A file on a disk without free space.
#[cfg(target_os = "linux")]
fn full_disk() -> Stdio {
    fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap()
        .into()
}

/// Let every user of the computer write to `dir` and to what is created in it later, as folders in
/// the root of a drive do.
#[cfg(windows)]
fn open_to_all_users(dir: &Path) {
    let output = Command::new("icacls.exe")
        .arg(dir)
        .args(["/grant", "*S-1-5-11:(OI)(CI)M"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

/// Without a catalog, the key comes from the environment and is bound to `--endpoint`.
#[test]
fn run_uses_an_explicit_endpoint() {
    let dir = TempDir::new();
    let home = dir.path("home");
    let workspace = home.join("project");
    fs::create_dir_all(&workspace).unwrap();
    // The new data directory must not take over these rules.
    #[cfg(windows)]
    open_to_all_users(&dir.0);
    let (base_url, server) =
        serve_one_completion(&[json!({ "role": "assistant", "content": "done" })]);

    let output = oms_command(&home)
        .env("OPENAI_API_KEY", API_KEY)
        .args(["run", "--json", "--prompt", "hello", "--model", "mock"])
        .args(["--api", "chat-completions", "--endpoint", &base_url])
        .arg("--workspace")
        .arg(&workspace)
        .arg("--data-dir")
        .arg(dir.path("data"))
        .output()
        .expect("run oms");
    assert_success(&output);
    server.join().unwrap();
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["final_text"], "done");
}

#[test]
fn run_redacts_a_secret_split_across_reasoning_deltas() {
    let (head, tail) = API_KEY.split_at(9);
    let deltas = [
        json!({ "role": "assistant", "reasoning_content": format!("the key is {head}") }),
        json!({ "reasoning_content": format!("{tail} ok") }),
        json!({ "content": "done" }),
    ];

    for json_output in [true, false] {
        let output = run_turn(&deltas, json_output);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        for stream in [&stdout, &stderr] {
            assert!(!stream.contains(API_KEY), "secret was printed: {stream}");
            assert!(!stream.contains(tail), "secret was printed: {stream}");
        }
        if json_output {
            let summary: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(summary["thinking_summary"], "the key is [REDACTED] ok");
        } else {
            assert!(
                stderr.contains("[thinking] the key is [REDACTED] ok"),
                "{stderr}"
            );
        }
    }
}

#[test]
fn run_prints_model_text_without_terminal_control_sequences() {
    let text = "a\x1b]52;c;eA==\x07b\u{009B}2Jc";
    let whole = [json!({ "role": "assistant", "content": text })];
    let split = [
        json!({ "role": "assistant", "content": "a\x1b]52;c;e" }),
        json!({ "content": "A==\x07b\u{009B}" }),
        json!({ "content": "2Jc" }),
    ];

    for deltas in [&whole[..], &split[..]] {
        let output = run_turn(deltas, false);
        assert_eq!(String::from_utf8(output.stdout).unwrap(), "ab2Jc\n");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            !stderr.contains(['\x1b', '\x07', '\u{009B}']),
            "control character on stderr: {stderr:?}"
        );

        let output = run_turn(deltas, true);
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(summary["final_text"], text, "JSON keeps the original text");
    }
}

#[test]
fn run_prints_the_text_of_a_control_sequence_that_never_ends() {
    let deltas = [
        json!({ "role": "assistant", "content": "a\x1b]rest of " }),
        json!({ "content": "the answer" }),
    ];
    let output = run_turn(&deltas, false);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "arest of the answer\n"
    );
}

/// As with `oms run ... 2>&1 | head`, where nobody reads the end of the output.
#[cfg(target_os = "linux")]
#[test]
fn a_finished_turn_is_a_success_if_its_summary_cannot_be_written() {
    let deltas = [
        json!({ "role": "assistant", "reasoning_content": "thought" }),
        json!({ "content": "done" }),
    ];
    let output = run_turn_into(&deltas, false, Stdio::piped(), full_disk());
    assert_success(&output);
    assert_eq!(output.stdout, b"done\n");
}

/// As with `oms run ... > answer.txt` on a full disk. The turn still ends normally.
#[cfg(target_os = "linux")]
#[test]
fn an_answer_that_cannot_be_written_is_an_error() {
    let deltas = [json!({ "role": "assistant", "content": "done" })];
    let output = run_turn_into(&deltas, false, full_disk(), Stdio::piped());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(r#""final_text":"done""#), "{stderr}");
    assert!(stderr.contains("failed to write to stdout"), "{stderr}");
}

#[test]
fn run_refuses_a_workspace_that_exposes_the_home_directory() {
    let dir = TempDir::new();
    let outside = TempDir::new();
    let home = dir.path("home");
    let data_dir = outside.path("data");
    fs::create_dir_all(&home).unwrap();

    for workspace in [&home, &dir.0] {
        let output = oms(
            &home,
            [
                OsStr::new("run"),
                OsStr::new("--prompt"),
                OsStr::new("hello"),
                OsStr::new("--workspace"),
                workspace.as_os_str(),
                OsStr::new("--data-dir"),
                data_dir.as_os_str(),
            ],
        );
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("home directory"), "{stderr}");
        assert!(!data_dir.exists(), "nothing may be opened before the check");
    }
}

#[test]
fn tui_refuses_a_directory_that_contains_the_home_directory() {
    let dir = TempDir::new();
    let outside = TempDir::new();
    let home = dir.path("home");
    fs::create_dir_all(&home).unwrap();
    let output = oms(
        &home,
        [
            OsStr::new("tui"),
            OsStr::new("--offline"),
            OsStr::new("--workspace"),
            dir.0.as_os_str(),
            OsStr::new("--data-dir"),
            outside.path("data").as_os_str(),
        ],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("contains the home directory"), "{stderr}");
}

// ============================================================================
// `oms build`
// ============================================================================

/// A crate from a stranger, whose name and file names try to control the terminal.
fn write_hostile_crate(dir: &Path, manifest_end: &str) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname = \"a\\u001B]52;c;eA==\\u0007b\\u009B2Jc\"\n{manifest_end}"),
    )
    .unwrap();
    fs::write(dir.join("src/lib.rs"), "").unwrap();
}

fn compute_tcb_digest(dir: &TempDir, json_output: bool) -> Command {
    let mut command = oms_command(&dir.0);
    if json_output {
        command.arg("--json");
    }
    command
        .args(["build", "compute-tcb-digest", "--crate-dir"])
        .arg(&dir.0);
    command
}

#[test]
fn text_of_an_audited_crate_does_not_control_the_terminal() {
    let dir = TempDir::new();
    write_hostile_crate(&dir.0, "");
    let accepted = compute_tcb_digest(&dir, false).output().unwrap();
    assert_success(&accepted);
    let stdout = String::from_utf8(accepted.stdout).unwrap();
    assert!(stdout.contains("ab2Jc@"), "{stdout:?}");

    write_hostile_crate(&dir.0, "[lib]\npath = \"missing.rs\"\n");
    for json_output in [false, true] {
        let refused = compute_tcb_digest(&dir, json_output).output().unwrap();
        assert!(!refused.status.success());
        let stderr = String::from_utf8(refused.stderr).unwrap();
        assert!(stderr.contains("missing.rs"), "{stderr:?}");
        for output in [&stdout, &stderr] {
            assert!(
                !output.contains(['\x1b', '\x07', '\u{009B}']),
                "control character in {output:?}"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn output_that_cannot_be_written_is_an_error_and_not_a_panic() {
    let dir = TempDir::new();
    write_hostile_crate(&dir.0, "");
    let output = compute_tcb_digest(&dir, true)
        .stdout(full_disk())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("failed to write to stdout"), "{stderr}");
}

// ============================================================================
// `oms store`
// ============================================================================

/// Write a manifest and an entrypoint for `module_id`, and return both paths.
fn write_module(dir: &TempDir, module_id: &str) -> (PathBuf, PathBuf) {
    let file_name = module_id.replace('/', "-");
    let manifest = dir.path(&format!("{file_name}.toml"));
    let binary = dir.path(&file_name);
    fs::write(
        &manifest,
        format!(
            r#"manifest_schema_version = "0.1.0"
module_id = "{module_id}"
publisher_id = "oms-dev"
module_package_version = "0.1.0"
rust_sdk_version = "0.1.0"
target_triple = "x86_64-unknown-linux-gnu"
transport = "native_rpc_stdio"
trust_class = "confined_native"
entrypoint = "bin/tool"

[[interfaces]]
slot = "tool"
version_range = "^0.1.0"
protocol_range = "^0.1.0"
negotiated_features = []
"#
        ),
    )
    .unwrap();
    // The start of an executable of this system. It does not run, but its format is right.
    let mut content = Vec::new();
    fs::File::open(std::env::current_exe().unwrap())
        .unwrap()
        .take(4096)
        .read_to_end(&mut content)
        .unwrap();
    content.extend_from_slice(module_id.as_bytes());
    fs::write(&binary, content).unwrap();
    (manifest, binary)
}

fn publish_dev(dir: &TempDir, module_id: &str) -> Output {
    let (manifest, binary) = write_module(dir, module_id);
    oms(
        &dir.0,
        [
            OsStr::new("--json"),
            OsStr::new("store"),
            OsStr::new("publish-dev"),
            OsStr::new("--trust-root"),
            OsStr::new("test-store"),
            OsStr::new("--store-dir"),
            dir.path("store").as_os_str(),
            OsStr::new("--key-file"),
            dir.path("store.key").as_os_str(),
            OsStr::new("--manifest"),
            manifest.as_os_str(),
            OsStr::new("--binary"),
            binary.as_os_str(),
        ],
    )
}

fn init_dev(dir: &TempDir, store_dir: &Path, pubkey_out: &Path) -> Output {
    oms(
        &dir.0,
        [
            OsStr::new("store"),
            OsStr::new("init-dev"),
            OsStr::new("--trust-root"),
            OsStr::new("test-store"),
            OsStr::new("--store-dir"),
            store_dir.as_os_str(),
            OsStr::new("--key-out"),
            dir.path("store.key").as_os_str(),
            OsStr::new("--pubkey-out"),
            pubkey_out.as_os_str(),
        ],
    )
}

#[test]
fn a_failed_init_dev_keeps_the_key() {
    let dir = TempDir::new();
    let store_dir = dir.path("store");
    let pubkey_path = dir.path("store.pub");
    assert_success(&init_dev(&dir, &store_dir, &pubkey_path));
    let key = fs::read(dir.path("store.key")).unwrap();

    for (bad_store_dir, bad_pubkey_out) in [
        (Path::new("https://example.com/store"), &pubkey_path),
        // A file cannot be the store, and a directory cannot be replaced by the public key.
        (pubkey_path.as_path(), &pubkey_path),
        (store_dir.as_path(), &store_dir),
    ] {
        let refused = init_dev(&dir, bad_store_dir, bad_pubkey_out);
        assert!(!refused.status.success(), "{refused:?}");
        assert_eq!(fs::read(dir.path("store.key")).unwrap(), key);
    }
}

#[test]
fn publish_dev_refuses_a_store_with_only_one_index_file() {
    let dir = TempDir::new();
    assert_success(&init_dev(&dir, &dir.path("store"), &dir.path("store.pub")));
    assert_success(&publish_dev(&dir, "oms/first"));

    let index_path = dir.path("store/store-index.json");
    let sig_path = dir.path("store/store-index.sig");
    let index = fs::read(&index_path).unwrap();
    let signature = fs::read(&sig_path).unwrap();

    fs::remove_file(&sig_path).unwrap();
    assert!(!publish_dev(&dir, "oms/second").status.success());
    assert_eq!(fs::read(&index_path).unwrap(), index);
    assert!(!sig_path.exists());

    fs::write(&sig_path, &signature).unwrap();
    fs::remove_file(&index_path).unwrap();
    assert!(!publish_dev(&dir, "oms/second").status.success());
    assert!(!index_path.exists());

    fs::write(&index_path, &index).unwrap();
    let published = publish_dev(&dir, "oms/second");
    assert_success(&published);
    let summary: Value = serde_json::from_slice(&published.stdout).unwrap();
    assert_eq!(summary["total_targets_in_index"], 2);
}

/// `oms-next` recorded a grant before the programs shared a grant store. `oms` finds and revokes it.
#[test]
fn store_revoke_ends_a_grant_of_the_other_program() {
    let dir = TempDir::new();
    let data_home = data_home(&dir.0);
    let old_grants = HostGrantStore::open(data_home.join("oms-next/grants.sqlite")).unwrap();
    let identity = ModuleIdentity {
        store_trust_root_id: StoreTrustRootId::new("test-store").unwrap(),
        publisher_id: PublisherId::new("oms-dev").unwrap(),
        module_id: ModuleId::new("oms/tool").unwrap(),
        version: "0.1.0".parse().unwrap(),
        target_triple: current_target_triple(),
        transport: ModuleTransport::NativeRpcStdio,
        artifact_digest: ArtifactDigest::sha256_of(b"tool"),
    };
    old_grants
        .grant(
            &identity,
            &ExecutionContextScope::UserGlobal,
            Vec::new(),
            old_grants.current_policy_epoch().unwrap(),
            None,
        )
        .unwrap();

    let revoke = || {
        oms_command(&dir.0)
            .args(["--json", "store", "revoke", "--module", "oms/tool"])
            .args(["--context", "user", "--data-dir"])
            .arg(data_home.join("oms-v2"))
            .output()
            .expect("run oms")
    };
    let first = revoke();
    assert_success(&first);
    let summary: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(summary["revoked_grants"].as_array().unwrap().len(), 1);
    assert!(data_home.join("oms/grants.sqlite").exists());

    let second = revoke();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("no active grant"));
}

fn publish_tuf(dir: &TempDir, module_id: &str, key_in: Option<&Path>) -> Output {
    oms(&dir.0, publish_tuf_args(dir, module_id, key_in))
}

fn publish_tuf_args(dir: &TempDir, module_id: &str, key_in: Option<&Path>) -> Vec<OsString> {
    let (manifest, binary) = write_module(dir, module_id);
    let mut args: Vec<OsString> = vec![
        "--json".into(),
        "store".into(),
        "publish-tuf".into(),
        "--trust-root".into(),
        "test-tuf".into(),
        "--repo-dir".into(),
        dir.path("repo").into_os_string(),
        "--key-out".into(),
        dir.path("tuf.key").into_os_string(),
        "--pubkey-out".into(),
        dir.path("tuf.pub").into_os_string(),
        "--bootstrap-out".into(),
        dir.path("root.json").into_os_string(),
        "--manifest".into(),
        manifest.into_os_string(),
        "--binary".into(),
        binary.into_os_string(),
    ];
    if let Some(key_path) = key_in {
        args.push("--key-in".into());
        args.push(key_path.into());
    }
    args
}

/// Without `--key-in` a new key replaces the file at `--key-out`. A publication that fails must
/// leave the only key of the repository there.
#[test]
fn a_failed_publish_tuf_keeps_the_key() {
    let dir = TempDir::new();
    assert_success(&publish_tuf(&dir, "oms/first", None));
    let key = fs::read(dir.path("tuf.key")).unwrap();

    let mut args = publish_tuf_args(&dir, "oms/second", None);
    args.extend(["--metadata-version".into(), "0".into()]);
    let refused = oms(&dir.0, args);
    assert!(!refused.status.success());
    assert_eq!(fs::read(dir.path("tuf.key")).unwrap(), key);

    // This module cannot be packed, because its program would be inside a file.
    let args = publish_tuf_args(&dir, "oms/second", None);
    let manifest_path = dir.path("oms-second.toml");
    let manifest = fs::read_to_string(&manifest_path).unwrap();
    fs::write(
        &manifest_path,
        manifest.replace("bin/tool", "oms-module.toml/tool"),
    )
    .unwrap();
    let refused = oms(&dir.0, args);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("failed to package"), "{stderr}");
    assert_eq!(fs::read(dir.path("tuf.key")).unwrap(), key);

    // A file is where the directory of the artifact has to be.
    let blocked = dir.path("repo/artifacts/oms/second");
    fs::write(&blocked, "").unwrap();
    assert!(!publish_tuf(&dir, "oms/second", None).status.success());
    assert_eq!(fs::read(dir.path("tuf.key")).unwrap(), key);
    fs::remove_file(&blocked).unwrap();

    // The copy of the root cannot replace a directory.
    let bootstrap_path = dir.path("root.json");
    fs::remove_file(&bootstrap_path).unwrap();
    fs::create_dir(&bootstrap_path).unwrap();
    assert!(!publish_tuf(&dir, "oms/second", None).status.success());
    assert_eq!(fs::read(dir.path("tuf.key")).unwrap(), key);
    fs::remove_dir(&bootstrap_path).unwrap();

    assert_success(&publish_tuf(&dir, "oms/second", Some(&dir.path("tuf.key"))));
}

/// The module ID is a part of the path of the artifact, which `targets.json` contains.
#[test]
fn publish_tuf_refuses_a_module_id_that_is_no_path_before_it_writes() {
    let dir = TempDir::new();
    assert_success(&publish_tuf(&dir, "oms/first", None));
    let read_all = || {
        [
            "tuf.key",
            "tuf.pub",
            "root.json",
            "repo/1.root.json",
            "repo/targets.json",
            "repo/snapshot.json",
            "repo/timestamp.json",
        ]
        .map(|name| fs::read(dir.path(name)).unwrap())
    };
    let before = read_all();

    for module_id in ["../tool", ".oms-x"] {
        let refused = publish_tuf(&dir, module_id, None);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            stderr.contains(&format!("cannot publish `{module_id}`")),
            "{stderr}"
        );
        assert!(read_all() == before, "`{module_id}` changed a file");
    }
    assert!(!dir.path("repo/artifacts/.oms-x").exists());
}

#[test]
fn publish_tuf_refuses_existing_targets_that_the_key_did_not_sign() {
    let dir = TempDir::new();
    let key_path = dir.path("tuf.key");
    let targets_path = dir.path("repo/targets.json");
    assert_success(&publish_tuf(&dir, "oms/first", None));
    let signed_targets = fs::read(&targets_path).unwrap();

    let mut tampered: Value = serde_json::from_slice(&signed_targets).unwrap();
    let mut injected = tampered["signed"]["targets"][0].clone();
    injected["module_id"] = json!("oms/injected");
    tampered["signed"]["targets"]
        .as_array_mut()
        .unwrap()
        .push(injected);
    let tampered = serde_json::to_vec_pretty(&tampered).unwrap();
    fs::write(&targets_path, &tampered).unwrap();

    let refused = publish_tuf(&dir, "oms/second", Some(&key_path));
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("not signed by the --key-in key"),
        "{stderr}"
    );
    assert_eq!(fs::read(&targets_path).unwrap(), tampered);
    assert!(!dir.path("repo/2.targets.json").exists());

    fs::write(&targets_path, &signed_targets).unwrap();
    let published = publish_tuf(&dir, "oms/second", Some(&key_path));
    assert_success(&published);
    let summary: Value = serde_json::from_slice(&published.stdout).unwrap();
    assert_eq!(summary["targets_version"], 2);
    assert_eq!(summary["total_targets"], 2);
}

#[test]
fn publish_tuf_refuses_to_hand_out_a_root_from_another_key() {
    let dir = TempDir::new();
    let attacker = TempDir::new();
    let bootstrap_path = dir.path("root.json");
    assert_success(&publish_tuf(&dir, "oms/first", None));
    assert_success(&publish_tuf(&attacker, "oms/first", None));
    let trusted_root = fs::read(&bootstrap_path).unwrap();
    let targets = fs::read(dir.path("repo/targets.json")).unwrap();
    fs::copy(
        attacker.path("repo/1.root.json"),
        dir.path("repo/1.root.json"),
    )
    .unwrap();

    let refused = publish_tuf(&dir, "oms/second", Some(&dir.path("tuf.key")));
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("not signed by the --key-in key"),
        "{stderr}"
    );
    assert_eq!(fs::read(&bootstrap_path).unwrap(), trusted_root);
    assert_eq!(fs::read(dir.path("repo/targets.json")).unwrap(), targets);
}

#[test]
fn publish_tuf_updates_a_rotated_repository_with_a_trusted_root_copy() {
    const EXPIRES_AT: u64 = 4_000_000_000;

    let dir = TempDir::new();
    let old_key = TufSigningKey::generate(9);
    let new_key = TufSigningKey::generate(1);
    let publisher =
        TufRepositoryPublisher::new(dir.path("repo"), StoreTrustRootId::new("test-tuf").unwrap())
            .unwrap();
    publisher
        .publish_initial_root(
            1,
            [old_key.public_key_entry()].into(),
            &[&old_key],
            EXPIRES_AT,
        )
        .unwrap();
    publisher
        .publish_rotated_root(
            2,
            1,
            [new_key.public_key_entry()].into(),
            &[&old_key, &new_key],
            EXPIRES_AT,
        )
        .unwrap();
    let key_path = dir.path("new.key");
    fs::write(&key_path, new_key.keypair.secret_key_hex()).unwrap();

    let refused = publish_tuf(&dir, "oms/first", Some(&key_path));
    assert!(!refused.status.success());
    assert!(!dir.path("root.json").exists());

    fs::copy(dir.path("repo/1.root.json"), dir.path("root.json")).unwrap();
    assert_success(&publish_tuf(&dir, "oms/first", Some(&key_path)));
}

// ============================================================================
// `oms daemon`
// ============================================================================

/// `ulimit` sets a limit that Windows does not have, and the clients connect to a Unix socket.
#[cfg(unix)]
mod daemon {
    use std::{
        os::unix::net::UnixStream,
        process::{Child, Stdio},
        sync::mpsc,
        time::Duration,
    };

    use super::*;

    struct KillOnDrop(Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn daemon_accepts_clients_again_after_it_ran_out_of_file_descriptors() {
        let dir = TempDir::new();
        let socket = dir.path("run/daemon.sock");
        let mut daemon = KillOnDrop(
            Command::new("sh")
                .args([
                    "-c",
                    "ulimit -n 32 && exec \"$0\" daemon serve --socket \"$1\"",
                ])
                .arg(env!("CARGO_BIN_EXE_oms"))
                .arg(&socket)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );

        let mut stdout = BufReader::new(daemon.0.stdout.take().unwrap());
        let mut ready = String::new();
        stdout.read_line(&mut ready).unwrap();
        assert!(ready.contains("listening"), "daemon did not start: {ready}");

        let stderr = BufReader::new(daemon.0.stderr.take().unwrap());
        let (line_tx, line_rx) = mpsc::channel();
        thread::spawn(move || {
            for line in stderr.lines().map_while(Result::ok) {
                if line_tx.send(line).is_err() {
                    break;
                }
            }
        });

        let clients: Vec<UnixStream> = (0..64)
            .map(|_| UnixStream::connect(&socket).expect("the daemon must keep listening"))
            .collect();
        let warning = line_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the daemon must report that it cannot accept");
        assert!(warning.contains("cannot accept connections"), "{warning}");
        drop(clients);

        let ping = oms(
            &dir.0,
            [
                OsStr::new("daemon"),
                OsStr::new("ping"),
                OsStr::new("--socket"),
                socket.as_os_str(),
            ],
        );
        assert_success(&ping);
    }
}
