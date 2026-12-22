//! Loads the bytes that prompt contributions refer to.

use std::collections::HashMap;

use oms_contracts::BlobRef;
use oms_memory_local::LocalMemorySystem;
use oms_sdk::SdkError;
use oms_storage_sqlite::{SqliteSessionStore, UNSCOPED_BLOB_SCOPE};

/// Resolves raw bytes referenced by [`oms_contracts::PromptContribution::content_ref`]
/// during [`PromptPlanner::plan`].
///
/// [`PromptPlanner::plan`]: oms_memory_local::PromptPlanner::plan
pub trait ContributionBlobLoader: Send + Sync {
    fn load_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError>;
}

impl ContributionBlobLoader for LocalMemorySystem {
    fn load_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        self.load_contribution_bytes(blob_ref)
    }
}

impl ContributionBlobLoader for SqliteSessionStore {
    fn load_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        self.load_blob_scoped(blob_ref, UNSCOPED_BLOB_SCOPE)
    }
}

/// Simple in-memory [`ContributionBlobLoader`] for tests and custom memory backends.
#[derive(Debug, Default, Clone)]
pub struct InMemoryBlobLoader {
    blobs: HashMap<BlobRef, Vec<u8>>,
}

impl InMemoryBlobLoader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, blob_ref: BlobRef, bytes: Vec<u8>) {
        self.blobs.insert(blob_ref, bytes);
    }
}

impl ContributionBlobLoader for InMemoryBlobLoader {
    fn load_bytes(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        self.blobs
            .get(blob_ref)
            .cloned()
            .ok_or_else(|| SdkError::NotFound(format!("in-memory blob `{blob_ref}` not found")))
    }
}
