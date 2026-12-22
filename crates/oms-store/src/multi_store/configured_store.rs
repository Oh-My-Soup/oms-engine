//! The stores that the resolver knows, and how each one is verified.

use oms_contracts::StoreTrustRootId;
use serde::{Deserialize, Serialize};

use crate::{
    trust::{SignedTargetEntry, TrustedStoreRoot},
    tuf::{TufRemoteStoreConfig, TufStateStore},
};

pub(super) const AUTO_PRIORITY_SENTINEL: u32 = u32::MAX;

/// Priority tier category of a configured store (`local`, `official`, `soup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreTier {
    /// Local pinned & Ed25519-signed store (`local`).
    Local,
    /// Official curated TUF remote repository (`official`).
    Official,
    /// Community / third-party ecosystem TUF remote repository (`soup`).
    Soup,
}

/// Concrete verification backend for a [`ConfiguredStore`].
#[derive(Debug, Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "public variant fields; boxing them would break callers that build or match them"
)]
pub enum ConfiguredStoreBackend {
    /// Local Ed25519-signed store directory (`store-index.json` + `store-index.sig`).
    LocalSigned(TrustedStoreRoot),
    /// Phase 2 HTTP(S) / offline TUF remote repository backed by [`TufStateStore`].
    RemoteTuf {
        config: TufRemoteStoreConfig,
        state_store: TufStateStore,
    },
    /// Pre-evaluated or static target catalog (supports deterministic multi-store policy tests,
    /// including `trust_verified: false` adversarial trust-failure simulations).
    StaticCatalog {
        trust_root_id: StoreTrustRootId,
        trust_verified: bool,
        targets: Vec<SignedTargetEntry>,
    },
}

/// Named store entry registered inside [`MultiStoreResolver`].
///
/// [`MultiStoreResolver`]: super::MultiStoreResolver
#[derive(Debug, Clone)]
pub struct ConfiguredStore {
    pub alias: String,
    pub tier: StoreTier,
    pub priority: u32,
    pub backend: ConfiguredStoreBackend,
}

impl ConfiguredStore {
    /// Construct an `official` tier TUF remote store entry.
    pub fn official_tuf(
        alias: impl Into<String>,
        config: TufRemoteStoreConfig,
        state_store: TufStateStore,
    ) -> Self {
        Self {
            alias: alias.into(),
            tier: StoreTier::Official,
            priority: AUTO_PRIORITY_SENTINEL,
            backend: ConfiguredStoreBackend::RemoteTuf {
                config,
                state_store,
            },
        }
    }

    /// Construct a `soup` (community / third-party) tier TUF remote store entry.
    pub fn soup_tuf(
        alias: impl Into<String>,
        config: TufRemoteStoreConfig,
        state_store: TufStateStore,
    ) -> Self {
        Self {
            alias: alias.into(),
            tier: StoreTier::Soup,
            priority: AUTO_PRIORITY_SENTINEL,
            backend: ConfiguredStoreBackend::RemoteTuf {
                config,
                state_store,
            },
        }
    }

    /// Construct a `local` tier Ed25519-signed store entry.
    pub fn local_signed(alias: impl Into<String>, root: TrustedStoreRoot) -> Self {
        Self {
            alias: alias.into(),
            tier: StoreTier::Local,
            priority: AUTO_PRIORITY_SENTINEL,
            backend: ConfiguredStoreBackend::LocalSigned(root),
        }
    }

    /// Construct a static / pre-evaluated store catalog entry.
    pub fn static_catalog(
        alias: impl Into<String>,
        tier: StoreTier,
        trust_root_id: StoreTrustRootId,
        trust_verified: bool,
        targets: Vec<SignedTargetEntry>,
    ) -> Self {
        Self {
            alias: alias.into(),
            tier,
            priority: AUTO_PRIORITY_SENTINEL,
            backend: ConfiguredStoreBackend::StaticCatalog {
                trust_root_id,
                trust_verified,
                targets,
            },
        }
    }

    /// Assign an explicit numeric priority (`0` = highest precedence).
    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }
}
