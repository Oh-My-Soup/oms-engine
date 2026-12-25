//! Multi-root `--add-dir` registration, `$HOME` protection, symlink rejection, `R13`
//! default-deny boundaries, and confined `fs_stat`/`fs_glob`/`fs_grep` tests.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{fs, path::Path};

use oms_contracts::{RelativeResourcePath, ResourceHandleId};
use oms_sdk::{
    HostCapProxy, HostFsEntryKind, HostFsGlobRequest, HostFsGrepRequest, HostFsReadRequest,
    HostFsStatRequest, HostFsWriteRequest, SdkError,
};
use oms_security_runtime::{
    ConfinedFsCapBroker, DEFAULT_GREP_MAX_FILE_BYTES, DEFAULT_MAX_WRITE_BYTES,
    DEFAULT_WORKSPACE_HANDLE, LiveEpochFence, MAX_GREP_TOTAL_BYTES, RootRegistrationPolicy,
};

#[tokio::test]
async fn repeatable_extra_roots_work_alongside_workspace_with_default_deny_writes() {
    let base = tempfile::tempdir().unwrap();
    let fake_home = base.path().join("home");
    let workspace = fake_home.join("project");
    let extra_docs = fake_home.join("docs");
    let extra_shared = fake_home.join("shared");
    fs::create_dir_all(workspace.join("src")).unwrap();
    fs::create_dir_all(&extra_docs).unwrap();
    fs::create_dir_all(&extra_shared).unwrap();

    fs::write(workspace.join("src/main.rs"), "fn main() { /* alpha */ }\n").unwrap();
    fs::write(extra_docs.join("guide.md"), "OMS guide beta\n").unwrap();
    fs::write(extra_shared.join("notes.txt"), "shared notes gamma\n").unwrap();

    let epochs = LiveEpochFence::initial();
    let broker = ConfinedFsCapBroker::new(epochs.clone());

    let ws_policy = RootRegistrationPolicy::with_protected_home_dir(&fake_home)
        .with_write_enabled(DEFAULT_MAX_WRITE_BYTES);
    let ws_handle = broker
        .register_workspace_root(&workspace, &ws_policy)
        .unwrap();
    assert_eq!(ws_handle.as_str(), DEFAULT_WORKSPACE_HANDLE);
    assert_eq!(broker.is_root_writable(&ws_handle), Some(true));

    // Repeatable `--add-dir` defaults to read-only (`R13` default-deny!).
    let extra_policy = RootRegistrationPolicy::with_protected_home_dir(&fake_home);
    let extra_handles = broker
        .register_extra_dirs(&[extra_docs, extra_shared], &extra_policy)
        .unwrap();
    assert_eq!(extra_handles.len(), 2);
    assert_eq!(extra_handles[0].as_str(), "extra-1");
    assert_eq!(extra_handles[1].as_str(), "extra-2");
    assert_eq!(broker.is_root_writable(&extra_handles[0]), Some(false));
    assert_eq!(broker.is_root_writable(&extra_handles[1]), Some(false));
    assert_eq!(
        broker.list_roots(),
        vec![
            ResourceHandleId::new("extra-1").unwrap(),
            ResourceHandleId::new("extra-2").unwrap(),
            ResourceHandleId::new("workspace").unwrap(),
        ]
    );

    let live = epochs.current();
    // Read across workspace and extra roots succeeds.
    let doc_read = broker
        .fs_read(HostFsReadRequest {
            root_handle: extra_handles[0].clone(),
            relative_path: RelativeResourcePath::parse("guide.md").unwrap(),
            offset: 0,
            max_bytes: 1024,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(doc_read.content, b"OMS guide beta\n");

    // Writing to read-only extra root fails closed (`R13`).
    let write_err = broker
        .fs_write(HostFsWriteRequest {
            root_handle: extra_handles[0].clone(),
            relative_path: RelativeResourcePath::parse("evil.txt").unwrap(),
            content: b"nope".to_vec(),
            create_parents: false,
            overwrite: true,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(write_err, SdkError::CapabilityDenied(_)));

    // Unregistered handle fails closed (`R13`).
    let unknown_err = broker
        .fs_read(HostFsReadRequest {
            root_handle: ResourceHandleId::new("extra-99").unwrap(),
            relative_path: RelativeResourcePath::parse("guide.md").unwrap(),
            offset: 0,
            max_bytes: 64,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(unknown_err, SdkError::CapabilityDenied(_)));

    // Confined `fs_stat`, `fs_glob`, and `fs_grep` work across roots with epoch enforcement.
    let stat = broker
        .fs_stat(HostFsStatRequest {
            root_handle: ws_handle.clone(),
            relative_path: RelativeResourcePath::parse("src/main.rs").unwrap(),
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert!(stat.exists);
    assert_eq!(stat.kind, Some(HostFsEntryKind::File));

    let glob = broker
        .fs_glob(HostFsGlobRequest {
            root_handle: ws_handle.clone(),
            relative_path: RelativeResourcePath::root(),
            pattern: "**/*.rs".to_owned(),
            max_results: 16,
            include_hidden: false,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(glob.entries.len(), 1);
    assert_eq!(glob.entries[0].relative_path.as_str(), "src/main.rs");

    let grep = broker
        .fs_grep(HostFsGrepRequest {
            root_handle: ws_handle.clone(),
            relative_path: RelativeResourcePath::root(),
            pattern: "alpha".to_owned(),
            regex: false,
            case_insensitive: false,
            path_glob: Some("*.rs".to_owned()),
            max_matches: 16,
            max_file_bytes: Some(1024 * 1024),
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(grep.matches.len(), 1);
    assert_eq!(grep.matches[0].line_number, 1);

    // Advancing lease epoch immediately rejects stale fs_stat/fs_glob/fs_grep requests!
    epochs.bump_lease().unwrap();
    let stale = broker
        .fs_stat(HostFsStatRequest {
            root_handle: ws_handle,
            relative_path: RelativeResourcePath::parse("src/main.rs").unwrap(),
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(stale, SdkError::StaleEpoch(_)));
}

#[test]
fn extra_root_registration_blocks_home_oms_state_data_dir_and_symlinks() {
    let base = tempfile::tempdir().unwrap();
    let fake_home = base.path().join("home");
    let oms_state = fake_home.join(".oms").join("agent");
    let data_dir = base.path().join("oms-data");
    let safe_dir = fake_home.join("safe-lib");
    fs::create_dir_all(&oms_state).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&safe_dir).unwrap();

    let policy = RootRegistrationPolicy::with_protected_home_dir(&fake_home)
        .with_protected_data_dir(&data_dir);
    let broker = ConfinedFsCapBroker::new(LiveEpochFence::initial());

    // Exact `$HOME` rejected.
    let err_home = broker
        .register_extra_root(
            ResourceHandleId::new("bad-home").unwrap(),
            &fake_home,
            &policy,
        )
        .unwrap_err();
    assert!(matches!(err_home, SdkError::CapabilityDenied(_)));

    // Ancestor containing `$HOME` rejected.
    let err_parent = broker
        .register_extra_root(
            ResourceHandleId::new("bad-parent").unwrap(),
            base.path(),
            &policy,
        )
        .unwrap_err();
    assert!(matches!(err_parent, SdkError::CapabilityDenied(_)));

    // `$HOME/.oms` credential/grant subtree rejected.
    let err_oms = broker
        .register_extra_root(
            ResourceHandleId::new("bad-oms").unwrap(),
            &oms_state,
            &policy,
        )
        .unwrap_err();
    assert!(matches!(err_oms, SdkError::CapabilityDenied(_)));

    // Protected `--data-dir` rejected.
    let err_data = broker
        .register_extra_root(
            ResourceHandleId::new("bad-data").unwrap(),
            &data_dir,
            &policy,
        )
        .unwrap_err();
    assert!(matches!(err_data, SdkError::CapabilityDenied(_)));

    // Atomic batch rejection: if one dir in `--add-dir` is unsafe, ZERO dirs are registered!
    let batch_err = broker
        .register_extra_dirs(&[safe_dir.clone(), fake_home.clone()], &policy)
        .unwrap_err();
    assert!(matches!(batch_err, SdkError::CapabilityDenied(_)));
    assert_eq!(broker.list_roots(), Vec::<ResourceHandleId>::new());

    // Symlink root pointing to a safe directory is still rejected fail-closed!
    #[cfg(unix)]
    {
        let link_path = base.path().join("symlink-to-safe");
        std::os::unix::fs::symlink(&safe_dir, &link_path).unwrap();
        let err_symlink = broker
            .register_extra_root(
                ResourceHandleId::new("bad-link").unwrap(),
                &link_path,
                &policy,
            )
            .unwrap_err();
        assert!(matches!(err_symlink, SdkError::CapabilityDenied(_)));
    }

    // Valid project-adjacent extra dir registers cleanly.
    broker
        .register_extra_root(ResourceHandleId::new("lib").unwrap(), &safe_dir, &policy)
        .unwrap();
    assert!(broker.has_root(&ResourceHandleId::new("lib").unwrap()));
}

#[tokio::test]
async fn fs_grep_strictly_enforces_root_max_read_bytes_and_default_grep_cap() {
    let base = tempfile::tempdir().unwrap();
    let workspace = base.path().join("ws");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("small.txt"), "needle inside small file\n").unwrap();
    fs::write(
        workspace.join("oversized.txt"),
        format!("{}needle inside large file\n", "a".repeat(256)),
    )
    .unwrap();

    let fake_home = base.path().join("isolated-home");
    fs::create_dir_all(&fake_home).unwrap();
    let epochs = LiveEpochFence::initial();
    let broker = ConfinedFsCapBroker::new(epochs.clone());
    let small_limit_policy =
        RootRegistrationPolicy::with_protected_home_dir(&fake_home).with_read_list_limits(64, 64);
    let handle = broker
        .register_workspace_root(&workspace, &small_limit_policy)
        .unwrap();
    let live = epochs.current();

    // Even when the caller requests `max_file_bytes: Some(1 MiB)` (or omits it), `fs_grep` MUST
    // clamp to `root.max_read_bytes` (64 bytes) and never scan the 280-byte file!
    for req_cap in [None, Some(1024 * 1024)] {
        let resp = broker
            .fs_grep(HostFsGrepRequest {
                root_handle: handle.clone(),
                relative_path: RelativeResourcePath::root(),
                pattern: "needle".to_owned(),
                regex: false,
                case_insensitive: false,
                path_glob: None,
                max_matches: 16,
                max_file_bytes: req_cap,
                lease_epoch: live.lease_epoch,
                policy_epoch: live.policy_epoch,
                capability_epoch: live.capability_epoch,
            })
            .await
            .unwrap();
        assert_eq!(resp.files_scanned, 1);
        assert_eq!(resp.matches.len(), 1);
        assert_eq!(resp.matches[0].relative_path.as_str(), "small.txt");
    }

    // Conversely, when `root.max_read_bytes > DEFAULT_GREP_MAX_FILE_BYTES`, `fs_grep` MUST still
    // clamp to `DEFAULT_GREP_MAX_FILE_BYTES` (1 MiB) so callers cannot scan huge files across 5,000 entries!
    let huge_dir = base.path().join("huge-ws");
    fs::create_dir_all(&huge_dir).unwrap();
    let mut big_payload = vec![b'x'; DEFAULT_GREP_MAX_FILE_BYTES + 128];
    big_payload.extend_from_slice(b"needle\n");
    fs::write(huge_dir.join("big.txt"), &big_payload).unwrap();
    let huge_policy = RootRegistrationPolicy::with_protected_home_dir(&fake_home)
        .with_read_list_limits(4 * 1024 * 1024, 64);
    let huge_handle = ResourceHandleId::new("huge").unwrap();
    broker
        .register_extra_root(huge_handle.clone(), &huge_dir, &huge_policy)
        .unwrap();
    let huge_resp = broker
        .fs_grep(HostFsGrepRequest {
            root_handle: huge_handle,
            relative_path: RelativeResourcePath::root(),
            pattern: "needle".to_owned(),
            regex: false,
            case_insensitive: false,
            path_glob: None,
            max_matches: 16,
            max_file_bytes: Some(4 * 1024 * 1024),
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(huge_resp.files_scanned, 0);
    assert_eq!(huge_resp.matches.len(), 0);
}

#[test]
fn root_validation_rejects_trailing_slash_symlinks_uncreated_protected_dirs_and_keeps_batches_atomic()
 {
    let base = tempfile::tempdir().unwrap();
    let fake_home = base.path().join("home");
    let safe_dir = fake_home.join("safe-project");
    fs::create_dir_all(&safe_dir).unwrap();

    let broker = ConfinedFsCapBroker::new(LiveEpochFence::initial());

    #[cfg(unix)]
    {
        let link_path = base.path().join("symlink-root");
        std::os::unix::fs::symlink(&safe_dir, &link_path).unwrap();
        let policy = RootRegistrationPolicy::with_protected_home_dir(&fake_home);

        // Trailing slash, repeated slashes, and trailing `/.` MUST NOT bypass symlink rejection!
        let variants = [
            std::path::PathBuf::from(format!("{}/", link_path.display())),
            std::path::PathBuf::from(format!("{}///", link_path.display())),
            link_path.join("."),
            std::path::PathBuf::from(format!("{}/./", link_path.display())),
        ];
        for (idx, candidate) in variants.iter().enumerate() {
            let err = broker
                .register_extra_root(
                    ResourceHandleId::new(format!("bad-link-variant-{idx}")).unwrap(),
                    candidate,
                    &policy,
                )
                .unwrap_err();
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "variant `{}` must be rejected as a symlink root",
                candidate.display()
            );
        }

        // Uncreated `--data-dir` under a symlinked ancestor MUST still block registering the real
        // ancestor directory (`canonicalize_existing_or_ancestor` resolves the existing prefix)!
        let real_container = fake_home.join("real-container");
        fs::create_dir_all(&real_container).unwrap();
        let alias_container = base.path().join("alias-container");
        std::os::unix::fs::symlink(&real_container, &alias_container).unwrap();
        let uncreated_data_dir = alias_container.join("future-oms-data");
        assert!(!uncreated_data_dir.exists());

        let uncreated_policy = RootRegistrationPolicy::with_protected_home_dir(&fake_home)
            .with_protected_data_dir(&uncreated_data_dir);
        let err = broker
            .register_extra_root(
                ResourceHandleId::new("overlaps-uncreated").unwrap(),
                &real_container,
                &uncreated_policy,
            )
            .unwrap_err();
        assert!(matches!(err, SdkError::CapabilityDenied(_)));
    }

    // Concurrent `register_extra_dirs` batches allocate disjoint handles atomically and never
    // leave partial batches registered when MAX_EXTRA_ROOTS would be exceeded.
    let policy = RootRegistrationPolicy::with_protected_home_dir(&fake_home);
    let mut dirs = Vec::new();
    for idx in 0..4 {
        let dir = fake_home.join(format!("extra-dir-{idx}"));
        fs::create_dir_all(&dir).unwrap();
        dirs.push(dir);
    }

    let broker_a = broker.clone();
    let broker_b = broker.clone();
    let dirs_a = dirs[..2].to_vec();
    let dirs_b = dirs[2..].to_vec();
    let policy_a = policy.clone();
    let policy_b = policy.clone();

    let handle_a =
        std::thread::spawn(move || broker_a.register_extra_dirs(&dirs_a, &policy_a).unwrap());
    let handle_b =
        std::thread::spawn(move || broker_b.register_extra_dirs(&dirs_b, &policy_b).unwrap());
    let assigned_a = handle_a.join().unwrap();
    let assigned_b = handle_b.join().unwrap();
    assert_eq!(assigned_a.len(), 2);
    assert_eq!(assigned_b.len(), 2);
    assert_eq!(broker.list_roots().len(), 4);

    // A batch that exceeds `MAX_EXTRA_ROOTS` must fail atomically with zero new roots inserted.
    let overflow_dirs: Vec<std::path::PathBuf> = (0..oms_security_runtime::MAX_EXTRA_ROOTS)
        .map(|_| safe_dir.clone())
        .collect();
    let overflow_err = broker
        .register_extra_dirs(&overflow_dirs, &policy)
        .unwrap_err();
    assert!(matches!(overflow_err, SdkError::CapabilityDenied(_)));
    assert_eq!(broker.list_roots().len(), 4);
}

/// Creates `link` to a directory, which may be missing. Returns `false` on Wine, which has no links.
#[cfg(unix)]
fn link_dir(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).unwrap();
    true
}

#[cfg(windows)]
fn link_dir(target: &Path, link: &Path) -> bool {
    if Path::new(r"C:\windows\system32\winecfg.exe").exists() {
        return false;
    }
    // A junction needs no privilege, unlike a symlink.
    let made = std::process::Command::new("cmd")
        .args(["/d", "/c", "mklink", "/j"])
        .args([link, target])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    true
}

#[test]
fn a_dangling_oms_link_protects_its_target_before_that_exists() {
    let base = tempfile::tempdir().unwrap();
    let home = base.path().join("home");
    let dotfiles = home.join("dotfiles");
    let project = home.join("project");
    fs::create_dir_all(&dotfiles).unwrap();
    fs::create_dir_all(&project).unwrap();
    if !link_dir(&dotfiles.join("oms"), &home.join(".oms")) {
        return;
    }

    let policy = RootRegistrationPolicy::with_protected_home_dir(&home);
    let broker = ConfinedFsCapBroker::new(LiveEpochFence::initial());
    let refused = broker
        .register_extra_dirs(&[dotfiles], &policy)
        .unwrap_err();
    assert!(
        matches!(refused, SdkError::CapabilityDenied(_)),
        "{refused:?}"
    );
    broker.register_extra_dirs(&[project], &policy).unwrap();
}

/// Unix follows a link with a slash behind it instead of reading it.
#[test]
fn dangling_links_with_a_trailing_slash_protect_their_target() {
    let base = tempfile::tempdir().unwrap();
    let home = base.path().join("home");
    let vault = base.path().join("vault");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&vault).unwrap();
    let second = base.path().join("second");
    let first = base.path().join("first");
    if !link_dir(&vault.join("oms"), &second) || !link_dir(&second.join(""), &first) {
        return;
    }

    for link in [second, first] {
        let policy = RootRegistrationPolicy::with_protected_home_dir(&home)
            .with_protected_data_dir(link.join(""));
        let refused = ConfinedFsCapBroker::new(LiveEpochFence::initial())
            .register_extra_dirs(std::slice::from_ref(&vault), &policy);
        assert!(
            matches!(refused, Err(SdkError::CapabilityDenied(_))),
            "{}: {refused:?}",
            link.display()
        );
    }
}

/// A writable root could replace the link, and OMS would then use another directory.
#[test]
fn a_root_must_not_contain_a_link_to_a_protected_directory() {
    let base = tempfile::tempdir().unwrap();
    let home = base.path().join("home");
    let vault = base.path().join("vault");
    let config = base.path().join("config");
    let outer = base.path().join("outer");
    for dir in [&home, &vault.join("oms"), &config, &outer] {
        fs::create_dir_all(dir).unwrap();
    }
    if !link_dir(&vault.join("oms"), &config.join("oms"))
        || !link_dir(&config, &outer.join("config"))
    {
        return;
    }

    let policy = RootRegistrationPolicy::with_protected_home_dir(&home)
        .with_protected_data_dir(outer.join("config").join("oms"));
    let broker = ConfinedFsCapBroker::new(LiveEpochFence::initial());
    for root in [vault, config, outer] {
        let refused = broker.register_extra_dirs(std::slice::from_ref(&root), &policy);
        assert!(
            matches!(refused, Err(SdkError::CapabilityDenied(_))),
            "{}: {refused:?}",
            root.display()
        );
    }
}

#[tokio::test]
async fn symlinked_oms_state_dir_and_targeted_hidden_missing_and_unreadable_searches() {
    let base = tempfile::tempdir().unwrap();
    let fake_home = base.path().join("home");
    let dotfiles_oms = fake_home.join("dotfiles").join("oms");
    let workspace = fake_home.join("repo");
    fs::create_dir_all(&dotfiles_oms).unwrap();
    fs::create_dir_all(workspace.join(".github/workflows")).unwrap();
    fs::create_dir_all(workspace.join("src")).unwrap();
    fs::write(
        workspace.join(".github/workflows/ci.yml"),
        "name: CI\nsecret_needle: yes\n",
    )
    .unwrap();
    fs::write(
        workspace.join("src/ok.rs"),
        "const NEEDLE: &str = \"secret_needle\";\n",
    )
    .unwrap();

    let policy = RootRegistrationPolicy::with_protected_home_dir(&fake_home);
    let epochs = LiveEpochFence::initial();
    let broker = ConfinedFsCapBroker::new(epochs.clone());

    // Symlinked `~/.oms -> ~/dotfiles/oms` must block registering `~/dotfiles/oms` AND `~/dotfiles`.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&dotfiles_oms, fake_home.join(".oms")).unwrap();
        let err_target = broker
            .register_extra_root(
                ResourceHandleId::new("bad-dotfiles-oms").unwrap(),
                &dotfiles_oms,
                &policy,
            )
            .unwrap_err();
        assert!(matches!(err_target, SdkError::CapabilityDenied(_)));

        let err_parent = broker
            .register_extra_root(
                ResourceHandleId::new("bad-dotfiles-parent").unwrap(),
                &fake_home.join("dotfiles"),
                &policy,
            )
            .unwrap_err();
        assert!(matches!(err_parent, SdkError::CapabilityDenied(_)));
    }

    let ws_handle = broker.register_workspace_root(&workspace, &policy).unwrap();
    let live = epochs.current();

    // Targeting `.github` explicitly MUST enter the hidden directory for both fs_glob and fs_grep!
    let hidden_glob = broker
        .fs_glob(HostFsGlobRequest {
            root_handle: ws_handle.clone(),
            relative_path: RelativeResourcePath::parse(".github").unwrap(),
            pattern: "**/*.yml".to_owned(),
            max_results: 16,
            include_hidden: false,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(hidden_glob.entries.len(), 1);
    assert_eq!(
        hidden_glob.entries[0].relative_path.as_str(),
        ".github/workflows/ci.yml"
    );

    let hidden_grep = broker
        .fs_grep(HostFsGrepRequest {
            root_handle: ws_handle.clone(),
            relative_path: RelativeResourcePath::parse(".github").unwrap(),
            pattern: "secret_needle".to_owned(),
            regex: false,
            case_insensitive: false,
            path_glob: None,
            max_matches: 16,
            max_file_bytes: None,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(hidden_grep.matches.len(), 1);
    assert_eq!(
        hidden_grep.matches[0].relative_path.as_str(),
        ".github/workflows/ci.yml"
    );

    // Non-existent relative_path MUST return SdkError::NotFound instead of empty Ok!
    let missing_glob = broker
        .fs_glob(HostFsGlobRequest {
            root_handle: ws_handle.clone(),
            relative_path: RelativeResourcePath::parse("does/not/exist").unwrap(),
            pattern: "*.rs".to_owned(),
            max_results: 16,
            include_hidden: false,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(missing_glob, SdkError::NotFound(_)));

    let missing_grep = broker
        .fs_grep(HostFsGrepRequest {
            root_handle: ws_handle.clone(),
            relative_path: RelativeResourcePath::parse("does/not/exist").unwrap(),
            pattern: "secret_needle".to_owned(),
            regex: false,
            case_insensitive: false,
            path_glob: None,
            max_matches: 16,
            max_file_bytes: None,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(missing_grep, SdkError::NotFound(_)));

    // Unreadable file in workspace MUST be skipped and counted instead of aborting fs_grep!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unreadable = workspace.join("src/unreadable.rs");
        fs::write(&unreadable, "const HIDDEN: &str = \"secret_needle\";\n").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

        let grep_resp = broker
            .fs_grep(HostFsGrepRequest {
                root_handle: ws_handle,
                relative_path: RelativeResourcePath::parse("src").unwrap(),
                pattern: "secret_needle".to_owned(),
                regex: false,
                case_insensitive: false,
                path_glob: None,
                max_matches: 16,
                max_file_bytes: None,
                lease_epoch: live.lease_epoch,
                policy_epoch: live.policy_epoch,
                capability_epoch: live.capability_epoch,
            })
            .await
            .unwrap();
        // Restore mode so tempdir cleanup always succeeds.
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(grep_resp.matches.len(), 1);
        assert_eq!(grep_resp.matches[0].relative_path.as_str(), "src/ok.rs");
        assert!(
            grep_resp.skipped_entries >= 1,
            "unreadable file must be counted in skipped_entries"
        );
    }
}

#[tokio::test]
async fn system_home_protection_refuses_all_shared_and_program_oms_data_and_config_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = RootRegistrationPolicy::with_system_home_protection().unwrap();
    // Verify the system policy explicitly covers all 3 canonical directory names (`oms`,
    // `oms-v2`, `oms-next`) under every resolved config_home/data_home base.
    for base in [
        oms_platform_user::config_home(),
        oms_platform_user::data_home(),
    ]
    .into_iter()
    .flatten()
    {
        for dir_name in oms_platform_user::oms_dir_names() {
            let expected = base.join(dir_name);
            assert!(
                policy.protected_data_dirs.contains(&expected),
                "system policy must protect `{}`",
                expected.display()
            );
        }
    }

    // Exercise actual refusal of `oms`, `oms-v2`, and `oms-next` under synthetic XDG homes.
    let home = tmp.path().join("home");
    let config_home = home.join(".config");
    let data_home = home.join(".local/share");
    let mut synthetic_policy = RootRegistrationPolicy::with_protected_home_dir(&home);
    for base in [&config_home, &data_home] {
        for dir_name in oms_platform_user::oms_dir_names() {
            let dir = base.join(dir_name);
            fs::create_dir_all(&dir).unwrap();
            synthetic_policy = synthetic_policy.with_protected_data_dir(&dir);
        }
    }

    let broker = ConfinedFsCapBroker::new(LiveEpochFence::initial());
    for base in [&config_home, &data_home] {
        for dir_name in oms_platform_user::oms_dir_names() {
            let candidate = base.join(dir_name);
            let err = broker
                .register_workspace_root(&candidate, &synthetic_policy)
                .unwrap_err();
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "registering protected OMS dir `{}` must be denied, got {err:?}",
                candidate.display()
            );
        }
    }
}

#[tokio::test]
async fn fs_grep_counts_oversized_files_ignores_gitignore_warnings_handles_unicode_and_long_lines()
{
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Invalid .gitignore rule must NOT inflate `skipped_entries` (no file was skipped!).
    fs::write(ws.join(".gitignore"), "[unclosed-bracket\n").unwrap();
    // Oversized file (128 bytes when max_file_bytes = 64).
    fs::write(ws.join("big.txt"), format!("needle {}\n", "x".repeat(120))).unwrap();
    // Unicode case-insensitive line where lowercase length differs (İ U+0130 is 2 bytes;
    // `to_lowercase()` expands it to `i\u{0307}` = 3 bytes, which previously shifted `column`!).
    let unicode_line = "İ_prefix_NEEDLE_suffix";
    fs::write(ws.join("unicode.txt"), format!("{unicode_line}\n")).unwrap();
    // Match past byte 2,048 on a single long line must slice around the match!
    let long_prefix = "a".repeat(2_500);
    let long_line = format!("{long_prefix}FAR_NEEDLE_END");
    fs::write(ws.join("long.txt"), format!("{long_line}\n")).unwrap();

    let fence = LiveEpochFence::initial();
    let broker = ConfinedFsCapBroker::new(fence.clone());
    let policy = RootRegistrationPolicy::with_protected_home_dir(&home);
    let ws_handle = broker.register_workspace_root(&ws, &policy).unwrap();
    let live = fence.current();

    // 1. Single-file grep against an oversized file reports `skipped_entries == 1`!
    let single_big = broker
        .fs_grep(HostFsGrepRequest {
            root_handle: ws_handle.clone(),
            relative_path: RelativeResourcePath::parse("big.txt").unwrap(),
            pattern: "needle".to_owned(),
            regex: false,
            case_insensitive: false,
            path_glob: None,
            max_matches: 16,
            max_file_bytes: Some(64),
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(single_big.files_scanned, 0);
    assert_eq!(single_big.skipped_entries, 1);

    // 2. Directory grep skips `big.txt` (1), ignores `.gitignore` invalid-rule warning (0),
    //    and reports exact byte column in `unicode.txt`!
    let walk_unicode = broker
        .fs_grep(HostFsGrepRequest {
            root_handle: ws_handle.clone(),
            relative_path: RelativeResourcePath::root(),
            pattern: "needle".to_owned(),
            regex: false,
            case_insensitive: true,
            path_glob: Some("*.txt".to_owned()),
            max_matches: 16,
            max_file_bytes: Some(64),
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    // Both `big.txt` (128 bytes) and `long.txt` (>2500 bytes) exceeded 64 bytes -> skipped == 2.
    assert_eq!(walk_unicode.skipped_entries, 2);
    assert_eq!(walk_unicode.matches.len(), 1);
    let hit = &walk_unicode.matches[0];
    assert_eq!(hit.relative_path.as_str(), "unicode.txt");
    let expected_col = unicode_line.find("NEEDLE").unwrap();
    assert_eq!(hit.column, Some(u32::try_from(expected_col).unwrap()));
    assert!(!hit.line_truncated);
    assert!(
        hit.line_text
            .get(expected_col..)
            .unwrap()
            .starts_with("NEEDLE")
    );

    // 3. Long line (>2048 bytes before match) slices around the match with valid adjusted column
    //    and sets `line_truncated == true`!
    let long_resp = broker
        .fs_grep(HostFsGrepRequest {
            root_handle: ws_handle,
            relative_path: RelativeResourcePath::parse("long.txt").unwrap(),
            pattern: "FAR_NEEDLE_END".to_owned(),
            regex: false,
            case_insensitive: false,
            path_glob: None,
            max_matches: 16,
            max_file_bytes: Some(8_192),
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(long_resp.matches.len(), 1);
    let long_hit = &long_resp.matches[0];
    let col = long_hit.column.unwrap() as usize;
    assert!(long_hit.line_truncated);
    assert!(
        long_hit
            .line_text
            .get(col..)
            .unwrap()
            .starts_with("FAR_NEEDLE_END"),
        "long line slice must contain the match at `column`: col={col}, text={}",
        long_hit.line_text
    );
}

#[tokio::test]
async fn fs_grep_marks_multibyte_utf8_line_truncated_even_when_slice_is_shorter_than_byte_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // 7-byte ASCII prefix + 680 * 3-byte Korean chars = 2,047 bytes (untruncated).
    let exact_untruncated_korean = format!("needle {}", "한".repeat(680));
    assert_eq!(exact_untruncated_korean.len(), 2_047);
    // 7-byte ASCII prefix + 681 * 3-byte Korean chars = 2,050 bytes -> cut at char boundary 2,047
    // bytes (< 2,048), so byte-length heuristics alone would miss truncation without `line_truncated`.
    let truncated_korean = format!("needle {}", "한".repeat(681));
    assert_eq!(truncated_korean.len(), 2_050);
    // Exact 2,048-byte ASCII line is NOT truncated.
    let exact_cap_ascii = format!("needle {}", "a".repeat(2_041));
    assert_eq!(exact_cap_ascii.len(), 2_048);

    fs::write(
        ws.join("utf8_lines.txt"),
        format!("{exact_untruncated_korean}\n{truncated_korean}\n{exact_cap_ascii}\n"),
    )
    .unwrap();

    let fence = LiveEpochFence::initial();
    let broker = ConfinedFsCapBroker::new(fence.clone());
    let policy = RootRegistrationPolicy::with_protected_home_dir(&home);
    let ws_handle = broker.register_workspace_root(&ws, &policy).unwrap();
    let live = fence.current();

    let resp = broker
        .fs_grep(HostFsGrepRequest {
            root_handle: ws_handle,
            relative_path: RelativeResourcePath::parse("utf8_lines.txt").unwrap(),
            pattern: "needle".to_owned(),
            regex: false,
            case_insensitive: false,
            path_glob: None,
            max_matches: 16,
            max_file_bytes: Some(16_384),
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();

    assert_eq!(resp.matches.len(), 3);

    // Line 1: 2,047-byte Korean line fits cleanly -> `line_truncated == false`.
    assert_eq!(resp.matches[0].line_number, 1);
    assert_eq!(resp.matches[0].line_text.len(), 2_047);
    assert!(!resp.matches[0].line_truncated);

    // Line 2: 2,050-byte Korean line cut on UTF-8 boundary to 2,047 bytes -> `line_truncated == true`.
    assert_eq!(resp.matches[1].line_number, 2);
    assert_eq!(resp.matches[1].line_text.len(), 2_047);
    assert!(resp.matches[1].line_truncated);

    // Line 3: exact 2,048-byte ASCII line fits cleanly -> `line_truncated == false`.
    assert_eq!(resp.matches[2].line_number, 3);
    assert_eq!(resp.matches[2].line_text.len(), 2_048);
    assert!(!resp.matches[2].line_truncated);
}

/// Every file is one byte below the limit for one file, so the total limit is reached within the
/// last one.
#[tokio::test]
async fn fs_grep_stops_before_a_file_that_exceeds_the_total_limit() {
    let base = tempfile::tempdir().unwrap();
    let fake_home = base.path().join("home");
    let workspace = base.path().join("ws");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    let file_bytes = u64::try_from(DEFAULT_GREP_MAX_FILE_BYTES).unwrap() - 1;
    let fitting_files = MAX_GREP_TOTAL_BYTES / file_bytes;
    for index in 0..=fitting_files {
        let file = fs::File::create(workspace.join(format!("{index}.bin"))).unwrap();
        file.set_len(file_bytes).unwrap();
    }

    let epochs = LiveEpochFence::initial();
    let broker = ConfinedFsCapBroker::new(epochs.clone());
    let policy = RootRegistrationPolicy::with_protected_home_dir(&fake_home)
        .with_read_list_limits(DEFAULT_GREP_MAX_FILE_BYTES, 64);
    let root_handle = broker.register_workspace_root(&workspace, &policy).unwrap();
    let live = epochs.current();
    let found = broker
        .fs_grep(HostFsGrepRequest {
            root_handle,
            relative_path: RelativeResourcePath::root(),
            pattern: "needle".to_owned(),
            regex: false,
            case_insensitive: false,
            path_glob: None,
            max_matches: 16,
            max_file_bytes: None,
            lease_epoch: live.lease_epoch,
            policy_epoch: live.policy_epoch,
            capability_epoch: live.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(found.files_scanned, fitting_files);
    assert!(found.truncated);
}
