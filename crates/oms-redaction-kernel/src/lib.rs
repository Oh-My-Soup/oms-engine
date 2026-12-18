#![forbid(unsafe_code)]

pub mod multi;
pub mod proof;
pub mod single;

pub use multi::{
    LiteralRule, VerifiedMultiLiteralRedactor, redact_multi_whole_exec,
};
#[cfg(verus_only)]
pub use multi::{spec_best_match, spec_best_match_prefix, spec_redact_multi_whole};
pub use single::{
    RedactionKernelError, VerifiedLiteralRedactor, redact_whole_exec,
};
#[cfg(verus_only)]
pub use single::{
    replacement_is_delimited_for, seq_contains, seq_is_prefix, seq_starts_with, spec_redact_whole,
};
