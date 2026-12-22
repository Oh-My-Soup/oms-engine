//! Starts a staged module in confinement and compares its handshake with the signed target.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use oms_confinement::{ConfinementPolicy, spawn_confined};
use oms_contracts::{ConnectionEpoch, ContractSlot, ToolDescriptor, TrustClass};
use oms_sdk::{DenyAllHostCapProxy, RpcToolClient, default_handshake_info};
use oms_wire::{WireDeadlines, WireLimits, trust_class_to_wire};

use super::{component_check::check_tool_ids, layout::StoreManager, module_stderr::ModuleStderr};
use crate::{error::StoreError, trust::SignedTargetEntry};

impl StoreManager {
    /// Step 7 (`R18`, `R22`): Spawn the staged binary under strict fail-closed OS confinement
    /// with ZERO `read_only_paths`, ZERO `read_write_paths`, `allow_network = false`,
    /// `allow_subprocess = false`, and a deny-all `HostCapProxy`, verify Protobuf `Hello` +
    /// `list_tools()`, then cleanly tear down and kill the process tree.
    pub(super) async fn run_confined_handshake_smoke_test(
        &self,
        staged_entrypoint: &Path,
        target: &SignedTargetEntry,
    ) -> Result<Vec<ToolDescriptor>, StoreError> {
        let auth_domain = format!(
            "oms-store-smoke:{}:{}:{}",
            target.store_trust_root_id,
            target.module_id,
            target.artifact_digest.as_hex()
        );

        let policy = ConfinementPolicy::new(staged_entrypoint, auth_domain)
            .with_artifact_digest(target.artifact_digest.as_hex())
            .with_allow_network(false)
            .with_allow_subprocess(false);

        debug_assert_eq!(policy.read_only_paths, [] as [PathBuf; 0]);
        debug_assert_eq!(policy.read_write_paths, [] as [PathBuf; 0]);
        debug_assert!(!policy.allow_network);
        debug_assert!(!policy.allow_subprocess);

        let mut child = spawn_confined(&policy, std::iter::empty::<&str>())?;
        let stderr = child.take_stderr().map(ModuleStderr::read);

        let limits = WireLimits::default();
        let deadlines = WireDeadlines {
            handshake_deadline: self.handshake_timeout,
            write_deadline: Duration::from_secs(5),
            invocation_deadline: self.handshake_timeout,
            callback_deadline: Duration::from_secs(2),
            cancel_deadline: Duration::from_secs(2),
        };
        let host_info = default_handshake_info(
            "oms-store-installer",
            env!("CARGO_PKG_VERSION"),
            TrustClass::TrustedStatic,
            &[ContractSlot::Tool],
            &limits,
        );

        let missing = |stream: &str| {
            StoreError::ConfinementHandshakeFailed(format!("the module has no piped {stream}"))
        };
        let smoke_result: Result<Vec<ToolDescriptor>, StoreError> =
            match tokio::time::timeout(self.handshake_timeout, async {
                let client = RpcToolClient::connect(
                    child.take_stdout().ok_or_else(|| missing("stdout"))?,
                    child.take_stdin().ok_or_else(|| missing("stdin"))?,
                    ConnectionEpoch::initial(),
                    host_info,
                    Arc::new(DenyAllHostCapProxy::new(
                        "host filesystem access is unconditionally denied during confined install smoke-test",
                    )),
                    limits,
                    deadlines,
                )
                .await
                .map_err(|error| {
                    StoreError::ConfinementHandshakeFailed(format!("RPC handshake failed: {error}"))
                })?;

                let peer = client.peer_info().clone();
                if peer.module_id != target.module_id.as_str() {
                    client.shutdown();
                    return Err(StoreError::ConfinementHandshakeFailed(format!(
                        "peer module_id '{}' does not match signed target '{}'",
                        peer.module_id, target.module_id
                    )));
                }
                if peer.module_version != target.version.to_string() {
                    client.shutdown();
                    return Err(StoreError::ConfinementHandshakeFailed(format!(
                        "peer module_version '{}' does not match signed target '{}'",
                        peer.module_version, target.version
                    )));
                }
                let expected_trust_wire = trust_class_to_wire(target.trust_class) as i32;
                if peer.trust_class != expected_trust_wire {
                    client.shutdown();
                    return Err(StoreError::ConfinementHandshakeFailed(format!(
                        "peer trust_class {} does not match signed target {:?}",
                        peer.trust_class, target.trust_class
                    )));
                }

                let tools = client.list_tools().await.map_err(|error| {
                    StoreError::ConfinementHandshakeFailed(format!("tool.list RPC failed: {error}"))
                })?;

                client.shutdown();
                drop(client);

                check_tool_ids(&tools)?;
                Ok(tools)
            })
            .await
            {
                Ok(res) => res,
                Err(_) => Err(StoreError::ConfinementHandshakeFailed(format!(
                    "confined handshake exceeded timeout of {:?}",
                    self.handshake_timeout
                ))),
            };

        // Always terminate the entire confined process tree and reap cleanly.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort teardown; the smoke-test result is what decides the install, and dropping `child` retries an unfinished kill"
        )]
        let _ = child.kill_tree().await;

        let last_lines = match stderr {
            Some(stderr) if smoke_result.is_err() => stderr.last_lines().await,
            _ => String::new(),
        };
        smoke_result.map_err(|error| match error {
            StoreError::ConfinementHandshakeFailed(reason) if !last_lines.is_empty() => {
                StoreError::ConfinementHandshakeFailed(format!(
                    "{reason}; last error output of the module:\n{last_lines}"
                ))
            }
            other => other,
        })
    }
}
