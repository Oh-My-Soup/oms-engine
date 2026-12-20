#![forbid(unsafe_code)]

pub mod belief;
pub mod proof;
pub mod reward;
pub mod types;

pub use belief::{
    BeliefEntry, BeliefEpoch, BeliefId, BeliefLedgerState, BeliefStatus, MAX_CONFIDENCE_BP,
    SubjectSlotHash,
};
pub use reward::{
    DEFAULT_RRF_K, MAX_VOICE_WEIGHT_BP, NUM_POLYPHONIC_VOICES, RRF_SCALE, RewardCounter,
    SCORE_SCALE, fuse_five_voices, rrf_term,
};
#[cfg(verus_only)]
pub use reward::{
    conservative_reward_score_bp_spec, fuse_five_voices_spec, rrf_optional_voice_spec,
    rrf_term_spec, smoothed_empirical_rate_bp_spec, uncertainty_penalty_bp_spec,
    valid_five_voice_inputs_spec, valid_reward_params_spec,
};
pub use types::MnemopiKernelError;
