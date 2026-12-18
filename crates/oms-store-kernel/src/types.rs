use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

/// Typed error surface for `oms-store-kernel` (TUF, lexical archive policy, and budgets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreKernelError {
    /// Initial bootstrap root metadata is malformed (version 0, threshold 0, insufficient/duplicate keys).
    InvalidBootstrapRoot,
    /// Current root version reached `u64::MAX` and cannot rotate further.
    RootVersionOverflow,
    /// Candidate root version is not strictly `old_root.version + 1` (rollback or skipped step).
    RootVersionMismatch,
    /// Candidate new root metadata has threshold 0, fewer keys than threshold, or duplicate key IDs.
    InvalidNewRootMetadata,
    /// Fewer than `old_root.threshold` valid signatures from old root keys.
    InsufficientOldRootSignatures,
    /// Fewer than `new_root.threshold` valid signatures from new root keys.
    InsufficientNewRootSignatures,
    /// Fewer than required role threshold valid signatures.
    InsufficientRoleSignatures,
    /// Current trusted root metadata has expired (`now >= root.expires_at`).
    RootExpired,
    /// Candidate or prerequisite role metadata has expired (`now >= expires_at`; freeze protection).
    MetadataExpired,
    /// Timestamp metadata version regressed below persisted high-water mark (rollback attack).
    TimestampRollback,
    /// Snapshot verification attempted before an accepted verified Timestamp exists.
    MissingVerifiedTimestamp,
    /// Snapshot version does not match `accepted_timestamp.snapshot_version` (mix-and-match attack).
    SnapshotVersionMismatch,
    /// Snapshot metadata version regressed below persisted high-water mark (rollback attack).
    SnapshotRollback,
    /// Targets verification attempted before an accepted verified Snapshot exists.
    MissingVerifiedSnapshot,
    /// Targets version does not match `accepted_snapshot.targets_version` (mix-and-match attack).
    TargetsVersionMismatch,
    /// Targets metadata version regressed below persisted high-water mark (rollback attack).
    TargetsRollback,
    /// Computed artifact digest does not match authenticated `targets.target_digest`.
    ArtifactDigestMismatch,
    /// Archive path has zero components.
    EmptyPath,
    /// Archive path exceeds `MAX_DEPTH`.
    PathDepthExceeded,
    /// An archive path component is empty.
    EmptyComponent,
    /// An archive path component exceeds `MAX_COMPONENT_LEN`.
    ComponentTooLong,
    /// An archive path component is `.` or `..` (lexical traversal hazard).
    DotComponent,
    /// An archive path component contains `/`, `\`, or `\0` (separator or NUL injection).
    ForbiddenPathByte,
    /// An archive path component matches a built-in or caller-supplied reserved metadata name.
    ReservedPathName,
    /// Archive entry count limit (`max_entries`) reached or exceeded.
    ArchiveEntryLimitExceeded,
    /// Archive total decompressed byte limit (`max_total_bytes`) exceeded or would overflow.
    ArchiveByteBudgetExceeded,
    /// Duplicate normalized archive path hash detected (case/normalization collision attack).
    DuplicateNormalizedPath,
}

/// 256-bit cryptographic digest / identifier (e.g., SHA-256) represented as four `u64` words.
#[derive(Debug, Clone, Copy)]
pub struct Digest256 {
    pub w0: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
}

impl Digest256 {
    pub const fn new(w0: u64, w1: u64, w2: u64, w3: u64) -> (res: Self)
        ensures
            res == (Digest256 { w0, w1, w2, w3 }),
    {
        Digest256 { w0, w1, w2, w3 }
    }

    pub const fn zero() -> (res: Self)
        ensures
            res == (Digest256 { w0: 0, w1: 0, w2: 0, w3: 0 }),
    {
        Digest256 { w0: 0, w1: 0, w2: 0, w3: 0 }
    }

    pub const fn from_u64(v: u64) -> (res: Self)
        ensures
            res == (Digest256 { w0: v, w1: 0, w2: 0, w3: 0 }),
    {
        Digest256 { w0: v, w1: 0, w2: 0, w3: 0 }
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> (res: Self) {
        let w0 = ((bytes[0] as u64) << 56)
            | ((bytes[1] as u64) << 48)
            | ((bytes[2] as u64) << 40)
            | ((bytes[3] as u64) << 32)
            | ((bytes[4] as u64) << 24)
            | ((bytes[5] as u64) << 16)
            | ((bytes[6] as u64) << 8)
            | (bytes[7] as u64);
        let w1 = ((bytes[8] as u64) << 56)
            | ((bytes[9] as u64) << 48)
            | ((bytes[10] as u64) << 40)
            | ((bytes[11] as u64) << 32)
            | ((bytes[12] as u64) << 24)
            | ((bytes[13] as u64) << 16)
            | ((bytes[14] as u64) << 8)
            | (bytes[15] as u64);
        let w2 = ((bytes[16] as u64) << 56)
            | ((bytes[17] as u64) << 48)
            | ((bytes[18] as u64) << 40)
            | ((bytes[19] as u64) << 32)
            | ((bytes[20] as u64) << 24)
            | ((bytes[21] as u64) << 16)
            | ((bytes[22] as u64) << 8)
            | (bytes[23] as u64);
        let w3 = ((bytes[24] as u64) << 56)
            | ((bytes[25] as u64) << 48)
            | ((bytes[26] as u64) << 40)
            | ((bytes[27] as u64) << 32)
            | ((bytes[28] as u64) << 24)
            | ((bytes[29] as u64) << 16)
            | ((bytes[30] as u64) << 8)
            | (bytes[31] as u64);
        Digest256 { w0, w1, w2, w3 }
    }

    pub fn equals(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.w0 == other.w0 && self.w1 == other.w1 && self.w2 == other.w2 && self.w3 == other.w3
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for Digest256 {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for Digest256 {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.equals(other)
    }
}

impl Eq for Digest256 {}

/// 9-permission capability set mirroring `oms-kernel::CapFlags` (RFC-0001 §4.3, §5.2).
#[derive(Debug, Clone, Copy)]
pub struct StoreCapFlags {
    pub fs_read: bool,
    pub fs_write: bool,
    pub process_spawn: bool,
    pub network_connect: bool,
    pub secret_use: bool,
    pub session_read: bool,
    pub session_append: bool,
    pub artifact_read: bool,
    pub delegate: bool,
}

impl StoreCapFlags {
    pub const BIT_FS_READ: u16 = 1u16 << 0;
    pub const BIT_FS_WRITE: u16 = 1u16 << 1;
    pub const BIT_PROCESS_SPAWN: u16 = 1u16 << 2;
    pub const BIT_NETWORK_CONNECT: u16 = 1u16 << 3;
    pub const BIT_SECRET_USE: u16 = 1u16 << 4;
    pub const BIT_SESSION_READ: u16 = 1u16 << 5;
    pub const BIT_SESSION_APPEND: u16 = 1u16 << 6;
    pub const BIT_ARTIFACT_READ: u16 = 1u16 << 7;
    pub const BIT_DELEGATE: u16 = 1u16 << 8;

    pub open spec fn empty_spec() -> Self {
        StoreCapFlags {
            fs_read: false,
            fs_write: false,
            process_spawn: false,
            network_connect: false,
            secret_use: false,
            session_read: false,
            session_append: false,
            artifact_read: false,
            delegate: false,
        }
    }

    pub open spec fn all_spec() -> Self {
        StoreCapFlags {
            fs_read: true,
            fs_write: true,
            process_spawn: true,
            network_connect: true,
            secret_use: true,
            session_read: true,
            session_append: true,
            artifact_read: true,
            delegate: true,
        }
    }

    pub const fn empty() -> (res: Self)
        ensures
            res == StoreCapFlags::empty_spec(),
    {
        StoreCapFlags {
            fs_read: false,
            fs_write: false,
            process_spawn: false,
            network_connect: false,
            secret_use: false,
            session_read: false,
            session_append: false,
            artifact_read: false,
            delegate: false,
        }
    }

    pub const fn all() -> (res: Self)
        ensures
            res == StoreCapFlags::all_spec(),
    {
        StoreCapFlags {
            fs_read: true,
            fs_write: true,
            process_spawn: true,
            network_connect: true,
            secret_use: true,
            session_read: true,
            session_append: true,
            artifact_read: true,
            delegate: true,
        }
    }

    pub open spec fn subset_of_spec(self, other: Self) -> bool {
        &&& (self.fs_read ==> other.fs_read)
        &&& (self.fs_write ==> other.fs_write)
        &&& (self.process_spawn ==> other.process_spawn)
        &&& (self.network_connect ==> other.network_connect)
        &&& (self.secret_use ==> other.secret_use)
        &&& (self.session_read ==> other.session_read)
        &&& (self.session_append ==> other.session_append)
        &&& (self.artifact_read ==> other.artifact_read)
        &&& (self.delegate ==> other.delegate)
    }

    pub open spec fn intersect_spec(self, other: Self) -> Self {
        StoreCapFlags {
            fs_read: self.fs_read && other.fs_read,
            fs_write: self.fs_write && other.fs_write,
            process_spawn: self.process_spawn && other.process_spawn,
            network_connect: self.network_connect && other.network_connect,
            secret_use: self.secret_use && other.secret_use,
            session_read: self.session_read && other.session_read,
            session_append: self.session_append && other.session_append,
            artifact_read: self.artifact_read && other.artifact_read,
            delegate: self.delegate && other.delegate,
        }
    }

    pub fn subset_of(&self, other: &Self) -> (res: bool)
        ensures
            res == self.subset_of_spec(*other),
    {
        (!self.fs_read || other.fs_read)
            && (!self.fs_write || other.fs_write)
            && (!self.process_spawn || other.process_spawn)
            && (!self.network_connect || other.network_connect)
            && (!self.secret_use || other.secret_use)
            && (!self.session_read || other.session_read)
            && (!self.session_append || other.session_append)
            && (!self.artifact_read || other.artifact_read)
            && (!self.delegate || other.delegate)
    }

    pub fn intersect(&self, other: &Self) -> (res: Self)
        ensures
            res == self.intersect_spec(*other),
            res.subset_of_spec(*self),
            res.subset_of_spec(*other),
    {
        StoreCapFlags {
            fs_read: self.fs_read && other.fs_read,
            fs_write: self.fs_write && other.fs_write,
            process_spawn: self.process_spawn && other.process_spawn,
            network_connect: self.network_connect && other.network_connect,
            secret_use: self.secret_use && other.secret_use,
            session_read: self.session_read && other.session_read,
            session_append: self.session_append && other.session_append,
            artifact_read: self.artifact_read && other.artifact_read,
            delegate: self.delegate && other.delegate,
        }
    }

    pub fn to_bitmask(&self) -> (res: u16) {
        let mut mask: u16 = 0;
        if self.fs_read { mask = mask | Self::BIT_FS_READ; }
        if self.fs_write { mask = mask | Self::BIT_FS_WRITE; }
        if self.process_spawn { mask = mask | Self::BIT_PROCESS_SPAWN; }
        if self.network_connect { mask = mask | Self::BIT_NETWORK_CONNECT; }
        if self.secret_use { mask = mask | Self::BIT_SECRET_USE; }
        if self.session_read { mask = mask | Self::BIT_SESSION_READ; }
        if self.session_append { mask = mask | Self::BIT_SESSION_APPEND; }
        if self.artifact_read { mask = mask | Self::BIT_ARTIFACT_READ; }
        if self.delegate { mask = mask | Self::BIT_DELEGATE; }
        mask
    }

    pub fn from_bitmask(mask: u16) -> (res: Self) {
        StoreCapFlags {
            fs_read: (mask & Self::BIT_FS_READ) != 0,
            fs_write: (mask & Self::BIT_FS_WRITE) != 0,
            process_spawn: (mask & Self::BIT_PROCESS_SPAWN) != 0,
            network_connect: (mask & Self::BIT_NETWORK_CONNECT) != 0,
            secret_use: (mask & Self::BIT_SECRET_USE) != 0,
            session_read: (mask & Self::BIT_SESSION_READ) != 0,
            session_append: (mask & Self::BIT_SESSION_APPEND) != 0,
            artifact_read: (mask & Self::BIT_ARTIFACT_READ) != 0,
            delegate: (mask & Self::BIT_DELEGATE) != 0,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for StoreCapFlags {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for StoreCapFlags {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.fs_read == other.fs_read
            && self.fs_write == other.fs_write
            && self.process_spawn == other.process_spawn
            && self.network_connect == other.network_connect
            && self.secret_use == other.secret_use
            && self.session_read == other.session_read
            && self.session_append == other.session_append
            && self.artifact_read == other.artifact_read
            && self.delegate == other.delegate
    }
}

impl Eq for StoreCapFlags {}

} // verus!
