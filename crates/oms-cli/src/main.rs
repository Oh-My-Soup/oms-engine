//! `oms` — Command-line interface for OMS v2 signed module store, profiles,
//! and durable session execution (RFC-0001 v5 §5 & §7 Phase 1E).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Phase 1 store policy (`R20`): remote mutable stores (`http://`, `https://`, remote git)
//!   fail closed via `StoreConfig::from_source` + `StoreManager::install_from_store_config`.
//! - Context-bound local Host Grant Store (`R21`, `B5`): grants are stored strictly outside
//!   project repositories and never transfer across contexts. The default data directory shares
//!   `~/.local/share/oms/grants.sqlite` with `oms-next`. Any other one has its own `grants.sqlite`.
//! - Confined native module execution (`R18`, `R22`): loaded modules run under fail-closed
//!   Linux Landlock + seccomp-BPF confinement mediated exclusively through `ConfinedFsCapBroker`.
//! - Credential isolation (`R19`, `B5`): provider API keys live solely inside
//!   `ScopedHttpCredentialBroker` bound to the endpoint's canonical origin with
//!   `RedirectPolicy::DenyAll`, and are scrubbed via `StreamingLiteralRedactor`.

#![forbid(unsafe_code)]
#![expect(clippy::print_stderr, reason = "command line output")]

mod cli_args;
mod daemon_socket;
mod env_key_provider;
mod event_printer;
mod interrupt;
mod openai_provider;
mod prompt_worker;
mod redaction;
mod retention_flush;
mod run;
mod session_choice;
mod tui;
mod workspace_policy;

use std::{
    io::{self, Write},
    process::ExitCode,
    time::Duration,
};

use clap::Parser;
use oms_admin::{
    build_commands::{self, BuildProfileRequest},
    daemon_commands,
    grant_commands::{self, GrantRequest, RevokeRequest},
    marketplace_commands::{self, ImportMarketplaceRequest},
    oci_commands::{self, InstallOciRequest},
    profile_commands,
    session_commands::{self, ImportV3Summary},
    session_move_commands::{self, MoveDatabasePaths, MoveRequest, RecoverMoveRequest},
    store_commands::{self, InitDevRequest, InstallRequest, PublishDevRequest},
    terminal_text::{clean_terminal_text, escape_json_controls},
    tuf_commands::{self, InstallTufRequest, PublishTufRequest},
};

use crate::{
    cli_args::{
        BuildProfileArgs, BuildSubcommands, Cli, Commands, DaemonCommands, ProfileCommands,
        SessionCommands, StoreCommands, TuiArgs,
    },
    run::cmd_run,
    tui::cmd_tui,
};

/// Longest wait for tasks and blocked calls after a command ended.
const RUNTIME_SHUTDOWN_LIMIT: Duration = Duration::from_secs(1);

type CliResult<T> = Result<T, String>;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let json_output = cli.json;
    let res = rt.block_on(dispatch(cli));
    // Dropping the runtime instead would wait without limit for a blocked call, such as a DNS
    // lookup.
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_LIMIT);

    let Err(msg) = res else {
        return ExitCode::SUCCESS;
    };
    // The message can repeat text from a file, a module or a server.
    let report = if json_output {
        escape_json_controls(&serde_json::json!({ "error": msg }).to_string())
    } else {
        format!("error: {}", clean_terminal_text(&msg))
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "stderr may be closed, and the exit code still reports the failure"
    )]
    let _ = writeln!(io::stderr(), "{report}");
    ExitCode::FAILURE
}

async fn dispatch(cli: Cli) -> CliResult<()> {
    let json_output = cli.json;
    match cli.command {
        None => Box::pin(cmd_tui(TuiArgs::default())).await,
        Some(Commands::Tui(args)) => Box::pin(cmd_tui(args)).await,
        Some(Commands::Store { command }) => dispatch_store(&command, json_output).await,
        Some(Commands::Profile { command }) => match command {
            ProfileCommands::Show(args) => profile_commands::show(
                &args.data_dir,
                &args.context,
                "OMS Profile Summary:",
                json_output,
            ),
        },
        Some(Commands::Session { command }) => dispatch_session(&command, json_output),
        Some(Commands::Daemon { command }) => match command {
            DaemonCommands::Serve(args) => {
                daemon_commands::serve_with_options(
                    &args.socket,
                    args.state_db.as_deref(),
                    args.idle_timeout_ms,
                    json_output,
                )
                .await
            }
            DaemonCommands::Ping(args) => daemon_commands::ping(&args.socket, json_output).await,
        },
        Some(Commands::Build(args)) => dispatch_build(args, json_output),
        Some(Commands::Run(args)) => Box::pin(cmd_run(args, json_output)).await,
    }
}

async fn dispatch_store(command: &StoreCommands, json_output: bool) -> CliResult<()> {
    match command {
        StoreCommands::InitDev(args) => {
            let request = InitDevRequest {
                store_dir: &args.store_dir,
                key_out: &args.key_out,
                pubkey_out: &args.pubkey_out,
                trust_root: &args.trust_root,
            };
            store_commands::init_dev(&request, json_output)
        }
        StoreCommands::PublishDev(args) => {
            let request = PublishDevRequest {
                store_dir: &args.store_dir,
                key_file: &args.key_file,
                trust_root: &args.trust_root,
                manifest: &args.manifest,
                binary: &args.binary,
                target: args.target.as_deref(),
            };
            store_commands::publish_dev(&request, json_output)
        }
        StoreCommands::PublishTuf(args) => {
            let request = PublishTufRequest {
                repo_dir: &args.repo_dir,
                trust_root: &args.trust_root,
                key_out: &args.key_out,
                pubkey_out: &args.pubkey_out,
                bootstrap_out: &args.bootstrap_out,
                manifest: &args.manifest,
                binary: &args.binary,
                target: args.target.as_deref(),
                key_in: args.key_in.as_deref(),
                threshold: args.threshold,
                expires_in_secs: args.expires_in_secs,
                metadata_version: args.metadata_version,
            };
            tuf_commands::publish_tuf(&request, json_output)
        }
        StoreCommands::Grant(args) => {
            let request = GrantRequest {
                data_dir: &args.data_dir,
                store_root: args.store_root.as_deref(),
                pubkey: args.pubkey.as_deref(),
                repo_url: args.repo_url.as_deref(),
                bootstrap_root: args.bootstrap_root.as_deref(),
                offline: args.offline,
                trust_root: &args.trust_root,
                module_id: &args.module,
                version: args.version.as_deref(),
                context: &args.context,
            };
            grant_commands::grant(&request, json_output).await
        }
        StoreCommands::Revoke(args) => {
            let request = RevokeRequest {
                data_dir: &args.data_dir,
                module_id: &args.module,
                context: &args.context,
            };
            grant_commands::revoke(&request, json_output)
        }
        StoreCommands::Install(args) => {
            let request = InstallRequest {
                module_id: &args.module_id,
                data_dir: &args.data_dir,
                store_root: &args.store_root,
                pubkey: &args.pubkey,
                trust_root: &args.trust_root,
                version: args.version.as_deref(),
                context: &args.context,
                allow_ungranted: args.allow_ungranted,
            };
            store_commands::install(&request, json_output).await
        }
        StoreCommands::InstallTuf(args) => {
            let request = InstallTufRequest {
                module_id: &args.module_id,
                data_dir: &args.data_dir,
                repo_url: &args.repo_url,
                bootstrap_root: &args.bootstrap_root,
                trust_root: &args.trust_root,
                offline: args.offline,
                version: args.version.as_deref(),
                context: &args.context,
                allow_ungranted: args.allow_ungranted,
            };
            tuf_commands::install_tuf(&request, json_output).await
        }
        StoreCommands::InstallOci(args) => {
            let request = InstallOciRequest {
                oci_ref: &args.oci_ref,
                attestation_file: &args.attestation_file,
                trust_root_id: &args.trust_root_id,
                public_key_hex: &args.public_key_hex,
                data_dir: &args.data_dir,
                project_dir: args.project_dir.as_deref(),
                context: args.context.as_deref(),
                allow_ungranted: args.allow_ungranted,
            };
            oci_commands::install_oci(&request, json_output).await
        }
        StoreCommands::ImportMarketplace(args) => {
            let request = ImportMarketplaceRequest {
                plugin_dir: &args.plugin_dir,
                store_dir: &args.store_dir,
                secret_key_file: &args.secret_key_file,
                publisher_id: args.publisher_id.as_deref(),
                trust_root_id: args.trust_root_id.as_deref(),
                plugin_name: args.plugin_name.as_deref(),
            };
            marketplace_commands::import_marketplace(&request, json_output)
        }
        StoreCommands::Verify(args) => {
            store_commands::verify(&args.module_id, &args.data_dir, &args.context, json_output)
        }
    }
}

fn dispatch_session(command: &SessionCommands, json_output: bool) -> CliResult<()> {
    match command {
        SessionCommands::ImportV3(args) => session_commands::import_v3(
            &args.data_dir,
            &args.jsonl,
            args.session_id,
            ImportV3Summary::WithEntryCounts,
            json_output,
        ),
        SessionCommands::ExportV4(args) => session_commands::export_v4(
            &args.data_dir,
            args.session_id,
            args.out.as_deref(),
            json_output,
        ),
        SessionCommands::ImportV4(args) => {
            session_commands::import_v4(&args.data_dir, &args.jsonl, json_output)
        }
        SessionCommands::Move(args) => {
            let request = MoveRequest {
                databases: MoveDatabasePaths {
                    source_db: &args.source_db,
                    dest_db: &args.dest_db,
                    coordinator_db: &args.coordinator_db,
                },
                session_id: args.session_id,
                tx_id: args.tx_id,
                source_node_id: args.source_node_id,
                dest_node_id: args.dest_node_id,
                new_writer_id: args.new_writer_id,
                reserve_error: "failed to reserve a 2PC move transaction ID",
            };
            session_move_commands::move_session(&request, json_output)
        }
        SessionCommands::RecoverMove(args) => {
            let request = RecoverMoveRequest {
                databases: MoveDatabasePaths {
                    source_db: &args.source_db,
                    dest_db: &args.dest_db,
                    coordinator_db: &args.coordinator_db,
                },
                tx_id: args.tx_id,
                fallback_writer_id: args.fallback_writer_id,
            };
            session_move_commands::recover_move(&request, json_output)
        }
    }
}

fn dispatch_build(args: BuildProfileArgs, json_output: bool) -> CliResult<()> {
    if let Some(BuildSubcommands::ComputeTcbDigest(sub)) = args.subcommand {
        return build_commands::compute_tcb_digest(&sub.crate_dir, json_output);
    }
    if let Some(ref crate_dir) = args.compute_tcb_digest {
        return build_commands::compute_tcb_digest(crate_dir, json_output);
    }

    let profile = args.profile.ok_or_else(|| {
        "missing required `--profile <PATH>` (or run `oms build compute-tcb-digest --crate-dir <DIR>`)".to_owned()
    })?;
    let output_dir = args.output_dir.ok_or_else(|| {
        "missing required `--output-dir <DIR>` for `oms build --profile`".to_owned()
    })?;
    let request = BuildProfileRequest {
        profile: &profile,
        output_dir: &output_dir,
        tcb_opt_in: args.tcb_opt_in.as_deref(),
        compile: args.compile,
        release: args.release,
        cargo_target_dir: args.cargo_target_dir,
        signing_key_file: args.signing_key_file.as_deref(),
    };
    build_commands::build_profile(request, json_output)
}
