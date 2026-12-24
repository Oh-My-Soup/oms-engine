//! Starts the process of a confined module and connects to it.

use std::{
    ffi::OsString,
    path::Path,
    sync::{Arc, Mutex as StdMutex, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use oms_confinement::{ConfinedChild, ConfinementPolicy, spawn_confined};
use oms_contracts::{
    ApprovalSeverity, ArtifactDigest, AuthorizationDomain, ConnectionEpoch, ContractSlot,
    ModuleIdentity, ModuleInstanceId, ToolDescriptor, TrustClass,
};
use oms_kernel::KernelError;
use oms_sdk::{HostCapProxy, RpcToolClient, default_handshake_info};
use oms_store::tools_exceeding_capabilities;
use oms_wire::{WireDeadlines, WireLimits};
use tokio::sync::Mutex;

use super::{
    confined_process::ConfinedRpcToolHandle,
    module_grant::ModuleGrant,
    supervision::{StderrTail, supervise},
};
use crate::error::RuntimeError;

/// The last connection epoch that this process gave to a module. All tool hosts of the process
/// share it, because no two connections may have the same epoch.
static LAST_CONNECTION_EPOCH: StdMutex<u64> = StdMutex::new(0);

/// A connection epoch that no earlier connection used. It starts from the clock, so that a new
/// host process does not repeat the epochs of the one before it.
fn fresh_connection_epoch() -> Result<ConnectionEpoch, RuntimeError> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        });
    let mut last = LAST_CONNECTION_EPOCH
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let next = last
        .checked_add(1)
        .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?
        // Epoch 1 is what a module assumes that was told nothing.
        .max(now_ms.max(2));
    *last = next;
    Ok(ConnectionEpoch::new(next))
}

/// What to start, and what it may do.
pub(super) struct ModuleLaunch {
    pub(super) instance_id: ModuleInstanceId,
    pub(super) identity: ModuleIdentity,
    pub(super) authorization_domain: AuthorizationDomain,
    pub(super) policy: ConfinementPolicy,
    pub(super) args: Vec<OsString>,
    pub(super) host_caps: Arc<dyn HostCapProxy>,
    pub(super) grant: Arc<ModuleGrant>,
    pub(super) deadlines: WireDeadlines,
}

impl ModuleLaunch {
    /// Spawn the process, connect, check that it is the module it should be and that its tools
    /// stay within the grant, and start its supervisor. A module that fails is killed.
    pub(super) async fn start(mut self) -> Result<ConfinedRpcToolHandle, RuntimeError> {
        let connection_epoch = fresh_connection_epoch()?;
        let mut args = std::mem::take(&mut self.args);
        args.push(OsString::from("--connection-epoch"));
        args.push(OsString::from(connection_epoch.as_u64().to_string()));

        let sandbox_severity = sandbox_severity(&self.policy);
        let sandbox_has_fs_access = sandbox_has_fs_access(&self.policy);
        let mut child = spawn_confined(&self.policy, args)?;
        let applied_confinement = child.applied_confinement().clone();
        let stderr = Arc::new(StderrTail::default());
        if let Some(pipe) = child.take_stderr() {
            tokio::spawn(Arc::clone(&stderr).drain(pipe));
        }

        let (client, discovered_tools) = match self.connect(&mut child, connection_epoch).await {
            Ok(connected) => connected,
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the connect error is returned, and dropping child retries a failed kill"
                )]
                let _ = child.kill_tree().await;
                return Err(error);
            }
        };

        let child = Arc::new(Mutex::new(child));
        tokio::spawn(supervise(
            Arc::clone(client.endpoint()),
            Arc::clone(&child),
            Arc::clone(&self.grant),
        ));

        Ok(ConfinedRpcToolHandle {
            instance_id: self.instance_id,
            connection_epoch,
            identity: self.identity,
            authorization_domain: self.authorization_domain,
            client,
            child,
            discovered_tools,
            applied_confinement,
            grant: self.grant,
            stderr,
            sandbox_severity,
            sandbox_has_fs_access,
        })
    }

    async fn connect(
        &self,
        child: &mut ConfinedChild,
        connection_epoch: ConnectionEpoch,
    ) -> Result<(Arc<RpcToolClient>, Vec<ToolDescriptor>), RuntimeError> {
        let limits = WireLimits::default();
        let host_info = default_handshake_info(
            "oms-runtime",
            env!("CARGO_PKG_VERSION"),
            TrustClass::TrustedStatic,
            &[ContractSlot::Tool],
            &limits,
        );
        let missing = |stream: &str| {
            RuntimeError::Internal(format!("the confined module has no piped {stream}"))
        };
        let client = RpcToolClient::connect(
            child.take_stdout().ok_or_else(|| missing("stdout"))?,
            child.take_stdin().ok_or_else(|| missing("stdin"))?,
            connection_epoch,
            host_info,
            Arc::clone(&self.host_caps),
            limits,
            self.deadlines.clone(),
        )
        .await?;
        client.verify_identity(
            self.identity.module_id.as_str(),
            &self.identity.version.to_string(),
            TrustClass::ConfinedNative,
        )?;
        let tools = client.list_tools().await?;
        if tools.iter().any(|tool| tool.tool_id.trim().is_empty()) {
            return Err(RuntimeError::InvalidArgument(
                "confined tool_id must not be empty".to_owned(),
            ));
        }
        let tools = self.limit_tools(tools)?;
        Ok((Arc::new(client), tools))
    }

    /// Refuse tools that ask for more than the grant, and give the others the limits of the grant.
    /// Without a verified grant the tools keep what they ask for, and every call that needs any
    /// of it is denied.
    fn limit_tools(
        &self,
        mut tools: Vec<ToolDescriptor>,
    ) -> Result<Vec<ToolDescriptor>, RuntimeError> {
        if !self.grant.is_verified() {
            return Ok(tools);
        }
        tools_exceeding_capabilities(&tools, self.grant.capabilities())?;
        for tool in &mut tools {
            tool.required_capabilities = self.grant.limit_all(&tool.required_capabilities);
        }
        Ok(tools)
    }
}

/// Severity of what the sandbox lets the process do without asking the host. It does not matter
/// what the tools of the module say about themselves.
fn sandbox_severity(policy: &ConfinementPolicy) -> ApprovalSeverity {
    if policy.allow_subprocess {
        ApprovalSeverity::High
    } else if policy.allow_network || !policy.read_write_paths.is_empty() {
        ApprovalSeverity::Medium
    } else {
        ApprovalSeverity::Low
    }
}

/// Whether the OS sandbox directly mounts any filesystem paths without broker mediation.
fn sandbox_has_fs_access(policy: &ConfinementPolicy) -> bool {
    !policy.read_only_paths.is_empty()
        || !policy.read_write_paths.is_empty()
        || !policy.executable_paths.is_empty()
}

/// The policy that every confined module starts from: no network, no child processes and no
/// files (RFC-0001 §4.3).
pub(super) fn base_policy(
    entrypoint_path: &Path,
    artifact_digest: &ArtifactDigest,
    authorization_domain: &AuthorizationDomain,
) -> ConfinementPolicy {
    ConfinementPolicy::new(entrypoint_path, authorization_domain.as_str())
        .with_artifact_digest(artifact_digest.as_hex())
        .with_allow_network(false)
        .with_allow_subprocess(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_connection_epoch_is_new_and_never_the_default_one() {
        let first = fresh_connection_epoch().unwrap().as_u64();
        let second = fresh_connection_epoch().unwrap().as_u64();
        assert!(first > 1);
        assert!(second > first);
    }

    #[test]
    fn severity_follows_what_the_sandbox_allows() {
        let domain = AuthorizationDomain::new("test").unwrap();
        let digest = ArtifactDigest::sha256_of(b"program");
        let policy = || base_policy(Path::new("/bin/true"), &digest, &domain);
        assert_eq!(sandbox_severity(&policy()), ApprovalSeverity::Low);
        assert_eq!(
            sandbox_severity(&policy().with_read_write_path("/tmp")),
            ApprovalSeverity::Medium
        );
        assert_eq!(
            sandbox_severity(&policy().with_allow_network(true)),
            ApprovalSeverity::Medium
        );
        assert_eq!(
            sandbox_severity(&policy().with_allow_subprocess(true)),
            ApprovalSeverity::High
        );
        assert!(!sandbox_has_fs_access(&policy()));
        assert!(sandbox_has_fs_access(&policy().with_read_only_path("/tmp")));
        assert!(sandbox_has_fs_access(
            &policy().with_read_write_path("/tmp")
        ));
        assert!(sandbox_has_fs_access(
            &policy().with_executable_paths([std::path::PathBuf::from("/tmp")])
        ));
    }
}
