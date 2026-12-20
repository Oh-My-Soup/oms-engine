#![forbid(unsafe_code)]

pub mod proof;
pub mod scalar;
pub mod shake;
pub mod types;

pub use scalar::{
    MAX_CAPTURE_H, MAX_CAPTURE_W, checked_ring_slot_index, fit_capture_dimensions,
    fit_standard_capture_dimensions, map_model_point_to_native, ring_slot_index,
};
#[cfg(verus_only)]
pub use scalar::{project_coord_1d_spec, ring_slot_index_spec};
pub use shake::{
    ShakeSpanItem, ShakeStage, find_valid_middle_cut, fits_hysteresis_budget,
    is_valid_exchange_cut, select_minimal_shake_stage, should_trigger_shake, stage_cost,
    validate_span_items,
};
#[cfg(verus_only)]
pub use shake::{
    all_items_valid_spec, fits_hysteresis_budget_spec, is_valid_exchange_cut_spec,
    protected_tokens_spec, should_trigger_shake_spec, stage_cost_spec,
};
pub use types::CompactionKernelError;
