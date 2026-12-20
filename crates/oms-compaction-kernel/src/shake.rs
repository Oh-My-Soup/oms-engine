use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::cmp::PartialEqSpecImpl;

pub use crate::types::CompactionKernelError;

verus! {

/// Progressive 4-stage `ShakeCompaction` overlay aggressiveness hierarchy
/// (`Stage0None` through `Stage4AggressiveTailOnly`, RFC-0001 §4.4 Slot 5, §7 Phase 4).
#[derive(Debug, Clone, Copy)]
pub enum ShakeStage {
    /// Stage 0: No compaction applied; retain 100% of `base_tokens`.
    Stage0None,
    /// Stage 1: Prune old/superseded bulky tool outputs (`stage1_tokens`).
    Stage1PruneOldToolOutputs,
    /// Stage 2: Fold intermediate thinking/reasoning traces (`stage2_tokens`).
    Stage2FoldThinkingTraces,
    /// Stage 3: Summarize middle conversation span into compact stub pairs (`stage3_tokens`).
    Stage3SummarizeMiddleSpan,
    /// Stage 4: Aggressive tail-only compaction retaining 100% of `protected` items and dropping unprotected items.
    Stage4AggressiveTailOnly,
}

impl ShakeStage {
    /// Pure specification rank (`0..=4`) ordering stages from least aggressive (`0`) to most aggressive (`4`).
    pub open spec fn rank_spec(self) -> nat {
        match self {
            ShakeStage::Stage0None => 0,
            ShakeStage::Stage1PruneOldToolOutputs => 1,
            ShakeStage::Stage2FoldThinkingTraces => 2,
            ShakeStage::Stage3SummarizeMiddleSpan => 3,
            ShakeStage::Stage4AggressiveTailOnly => 4,
        }
    }

    /// Checked runtime aggressiveness rank (`0..=4`).
    pub const fn rank(self) -> (res: u8)
        ensures
            (res as nat) == self.rank_spec(),
            res <= 4,
    {
        match self {
            ShakeStage::Stage0None => 0,
            ShakeStage::Stage1PruneOldToolOutputs => 1,
            ShakeStage::Stage2FoldThinkingTraces => 2,
            ShakeStage::Stage3SummarizeMiddleSpan => 3,
            ShakeStage::Stage4AggressiveTailOnly => 4,
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ShakeStage {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ShakeStage {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        match (self, other) {
            (ShakeStage::Stage0None, ShakeStage::Stage0None) => true,
            (
                ShakeStage::Stage1PruneOldToolOutputs,
                ShakeStage::Stage1PruneOldToolOutputs,
            ) => true,
            (
                ShakeStage::Stage2FoldThinkingTraces,
                ShakeStage::Stage2FoldThinkingTraces,
            ) => true,
            (
                ShakeStage::Stage3SummarizeMiddleSpan,
                ShakeStage::Stage3SummarizeMiddleSpan,
            ) => true,
            (
                ShakeStage::Stage4AggressiveTailOnly,
                ShakeStage::Stage4AggressiveTailOnly,
            ) => true,
            _ => false,
        }
    }
}

impl Eq for ShakeStage {}

/// Per-item token cost profile and constraint metadata for `ShakeCompaction`.
#[derive(Debug, Clone, Copy)]
pub struct ShakeSpanItem {
    pub turn_idx: usize,
    /// Non-zero ID links atomic `ToolCall <-> ToolResult` exchange pairs that must never be split;
    /// `0` denotes a standalone ungrouped turn item.
    pub exchange_group_id: u64,
    /// When `true` (e.g., pinned system instructions or active recent tail), item must retain
    /// 100% of `base_tokens` across every compaction stage.
    pub protected: bool,
    pub base_tokens: u64,
    pub stage1_tokens: u64,
    pub stage2_tokens: u64,
    pub stage3_tokens: u64,
}

impl ShakeSpanItem {
    /// Structural cost-hierarchy invariant for a single [`ShakeSpanItem`]:
    /// `stage3_tokens <= stage2_tokens <= stage1_tokens <= base_tokens`
    /// and `protected ==> stage3_tokens == base_tokens`.
    pub open spec fn inv(self) -> bool {
        &&& self.stage3_tokens <= self.stage2_tokens
        &&& self.stage2_tokens <= self.stage1_tokens
        &&& self.stage1_tokens <= self.base_tokens
        &&& (self.protected ==> self.stage3_tokens == self.base_tokens)
    }

    /// Pure specification of retained token cost for `self` under `stage`.
    pub open spec fn cost_at_stage_spec(self, stage: ShakeStage) -> u64 {
        match stage {
            ShakeStage::Stage0None => self.base_tokens,
            ShakeStage::Stage1PruneOldToolOutputs => self.stage1_tokens,
            ShakeStage::Stage2FoldThinkingTraces => self.stage2_tokens,
            ShakeStage::Stage3SummarizeMiddleSpan => self.stage3_tokens,
            ShakeStage::Stage4AggressiveTailOnly => {
                if self.protected {
                    self.base_tokens
                } else {
                    0
                }
            }
        }
    }

    /// Checked runtime validator matching `self.inv()`.
    pub const fn check_inv(&self) -> (res: bool)
        ensures
            res == self.inv(),
    {
        self.stage3_tokens <= self.stage2_tokens
            && self.stage2_tokens <= self.stage1_tokens
            && self.stage1_tokens <= self.base_tokens
            && (!self.protected || self.stage3_tokens == self.base_tokens)
    }

    /// Checked runtime token cost for `self` at `stage`.
    pub const fn cost_at_stage(&self, stage: ShakeStage) -> (res: u64)
        ensures
            res == self.cost_at_stage_spec(stage),
            self.inv() && self.protected ==> res == self.base_tokens,
            self.inv() ==> res <= self.base_tokens,
    {
        match stage {
            ShakeStage::Stage0None => self.base_tokens,
            ShakeStage::Stage1PruneOldToolOutputs => self.stage1_tokens,
            ShakeStage::Stage2FoldThinkingTraces => self.stage2_tokens,
            ShakeStage::Stage3SummarizeMiddleSpan => self.stage3_tokens,
            ShakeStage::Stage4AggressiveTailOnly => {
                if self.protected {
                    self.base_tokens
                } else {
                    0
                }
            }
        }
    }
}

#[cfg(verus_only)]
impl PartialEqSpecImpl for ShakeSpanItem {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &Self) -> bool {
        *self == *other
    }
}

impl PartialEq for ShakeSpanItem {
    fn eq(&self, other: &Self) -> (res: bool)
        ensures
            res == (*self == *other),
    {
        self.turn_idx == other.turn_idx
            && self.exchange_group_id == other.exchange_group_id
            && self.protected == other.protected
            && self.base_tokens == other.base_tokens
            && self.stage1_tokens == other.stage1_tokens
            && self.stage2_tokens == other.stage2_tokens
            && self.stage3_tokens == other.stage3_tokens
    }
}

impl Eq for ShakeSpanItem {}

// ============================================================================
// Span Cost & Monotonicity Specifications + Lemmas
// ============================================================================

/// Pure specification: every [`ShakeSpanItem`] in `items` satisfies `item.inv()`.
pub open spec fn all_items_valid_spec(items: Seq<ShakeSpanItem>) -> bool {
    forall|i: int| #![trigger items[i]] 0 <= i < items.len() ==> items[i].inv()
}

/// Checked runtime validator verifying `all_items_valid_spec(items@)`.
pub fn validate_span_items(items: &[ShakeSpanItem]) -> (res: bool)
    ensures
        res == all_items_valid_spec(items@),
{
    let len = items.len();
    let mut idx: usize = 0;
    while idx < len
        invariant
            len == items@.len(),
            0 <= idx <= len,
            forall|k: int| #![trigger items@[k]] 0 <= k < (idx as int) ==> items@[k].inv(),
        decreases len - idx,
    {
        if !items[idx].check_inv() {
            return false;
        }
        idx = idx + 1;
    }
    true
}

/// Pure specification: total retained token cost across `items` at `stage`.
pub open spec fn stage_cost_spec(items: Seq<ShakeSpanItem>, stage: ShakeStage) -> nat
    decreases items.len(),
{
    if items.len() == 0 {
        0
    } else {
        stage_cost_spec(items.drop_last(), stage) + (items.last().cost_at_stage_spec(stage) as nat)
    }
}

/// Pure specification: total `base_tokens` across `protected == true` items in `items`.
pub open spec fn protected_tokens_spec(items: Seq<ShakeSpanItem>) -> nat
    decreases items.len(),
{
    if items.len() == 0 {
        0
    } else {
        let last = items.last();
        let add: nat = if last.protected { last.base_tokens as nat } else { 0 };
        protected_tokens_spec(items.drop_last()) + add
    }
}

/// Per-item stage monotonicity and protected-token preservation lemma.
pub proof fn lemma_item_cost_monotonic_and_protected(
    item: ShakeSpanItem,
    s_prev: ShakeStage,
    s_next: ShakeStage,
)
    requires
        item.inv(),
        s_prev.rank_spec() <= s_next.rank_spec(),
    ensures
        item.cost_at_stage_spec(s_next) <= item.cost_at_stage_spec(s_prev),
        item.protected ==> (
            item.cost_at_stage_spec(s_prev) == item.base_tokens
            && item.cost_at_stage_spec(s_next) == item.base_tokens
        ),
{
}

/// Prefix monotonicity of `stage_cost_spec`: a prefix `items[0..k]` never costs more than `items`.
pub proof fn lemma_stage_cost_prefix_le(
    items: Seq<ShakeSpanItem>,
    k: int,
    stage: ShakeStage,
)
    requires
        0 <= k <= items.len(),
    ensures
        stage_cost_spec(items.subrange(0, k), stage) <= stage_cost_spec(items, stage),
    decreases items.len() - k,
{
    if k == items.len() {
        assert(items.subrange(0, k) =~= items);
    } else {
        lemma_stage_cost_prefix_le(items, k + 1, stage);
        let sub_next = items.subrange(0, k + 1);
        assert(sub_next.drop_last() =~= items.subrange(0, k));
    }
}

/// **4-Stage Monotonic Cost Reduction Lemma**:
/// Across any valid slice of [`ShakeSpanItem`]s, advancing from `s_prev` to `s_next`
/// (`s_prev.rank_spec() <= s_next.rank_spec()`) never increases total token cost.
pub proof fn lemma_stage_cost_monotonic(
    items: Seq<ShakeSpanItem>,
    s_prev: ShakeStage,
    s_next: ShakeStage,
)
    requires
        all_items_valid_spec(items),
        s_prev.rank_spec() <= s_next.rank_spec(),
    ensures
        stage_cost_spec(items, s_next) <= stage_cost_spec(items, s_prev),
    decreases items.len(),
{
    if items.len() > 0 {
        let prefix = items.drop_last();
        assert forall|i: int| #![trigger prefix[i]] 0 <= i < prefix.len() implies prefix[i].inv() by {
            assert(prefix[i] == items[i]);
        };
        lemma_stage_cost_monotonic(prefix, s_prev, s_next);
        assert(items.last() == items[items.len() - 1]);
        lemma_item_cost_monotonic_and_protected(items.last(), s_prev, s_next);
    }
}

/// **Protected Span Token Floor Lemma**:
/// Under `all_items_valid_spec(items)`, every `stage` retains at least `protected_tokens_spec(items)`,
/// and `Stage4AggressiveTailOnly` retains *exactly* `protected_tokens_spec(items)`.
pub proof fn lemma_protected_tokens_preserved_across_stages(
    items: Seq<ShakeSpanItem>,
    stage: ShakeStage,
)
    requires
        all_items_valid_spec(items),
    ensures
        protected_tokens_spec(items) <= stage_cost_spec(items, stage),
        stage_cost_spec(items, ShakeStage::Stage4AggressiveTailOnly) == protected_tokens_spec(items),
    decreases items.len(),
{
    if items.len() > 0 {
        let prefix = items.drop_last();
        assert forall|i: int| #![trigger prefix[i]] 0 <= i < prefix.len() implies prefix[i].inv() by {
            assert(prefix[i] == items[i]);
        };
        lemma_protected_tokens_preserved_across_stages(prefix, stage);
        assert(items.last() == items[items.len() - 1]);
    }
}

/// Compute checked total token cost of `items` under `stage` with zero `u64` overflow.
pub fn stage_cost(
    items: &[ShakeSpanItem],
    stage: ShakeStage,
) -> (res: Result<u64, CompactionKernelError>)
    ensures
        stage_cost_spec(items@, stage) > (u64::MAX as nat) ==>
            res == Err::<u64, CompactionKernelError>(CompactionKernelError::TokenOverflow),
        stage_cost_spec(items@, stage) <= (u64::MAX as nat) ==> (
            res.is_ok()
            && (res.unwrap() as nat) == stage_cost_spec(items@, stage)
        ),
{
    let len = items.len();
    let mut total: u64 = 0;
    let mut idx: usize = 0;

    proof {
        assert(items@.subrange(0, 0) =~= Seq::<ShakeSpanItem>::empty());
    }

    while idx < len
        invariant
            len == items@.len(),
            0 <= idx <= len,
            (total as nat) == stage_cost_spec(items@.subrange(0, idx as int), stage),
        decreases len - idx,
    {
        let item_cost: u64 = items[idx].cost_at_stage(stage);
        proof {
            let sub_next = items@.subrange(0, (idx + 1) as int);
            assert(sub_next.drop_last() =~= items@.subrange(0, idx as int));
            assert(sub_next.last() == items@[idx as int]);
        }
        if item_cost > u64::MAX - total {
            proof {
                lemma_stage_cost_prefix_le(items@, (idx + 1) as int, stage);
            }
            return Err(CompactionKernelError::TokenOverflow);
        }
        total = total + item_cost;
        idx = idx + 1;
    }

    proof {
        assert(items@.subrange(0, len as int) =~= items@);
    }
    Ok(total)
}

// ============================================================================
// Widened 80% Hysteresis Non-Oscillation & Minimal-Stage Selection
// ============================================================================

/// Pure specification: trigger compaction iff `total_tokens > context_limit`.
pub open spec fn should_trigger_shake_spec(total_tokens: u64, context_limit: u64) -> bool {
    total_tokens > context_limit
}

/// Pure specification: 80% hysteresis acceptance threshold (`5 * retained_tokens <= 4 * context_limit`).
pub open spec fn fits_hysteresis_budget_spec(retained_tokens: nat, context_limit: nat) -> bool {
    5 * retained_tokens <= 4 * context_limit
}

/// Checked runtime compaction trigger predicate (`total_tokens > context_limit`).
pub const fn should_trigger_shake(total_tokens: u64, context_limit: u64) -> (res: bool)
    ensures
        res == should_trigger_shake_spec(total_tokens, context_limit),
{
    total_tokens > context_limit
}

/// Checked runtime 80% hysteresis predicate evaluated via widened `u128` integer multiplication
/// (`5 * retained_tokens <= 4 * context_limit`) with zero floats and zero overflow.
pub fn fits_hysteresis_budget(retained_tokens: u64, context_limit: u64) -> (res: bool)
    ensures
        res == fits_hysteresis_budget_spec(retained_tokens as nat, context_limit as nat),
{
    proof {
        assert((retained_tokens as nat) * 5 <= (u128::MAX as nat)) by (nonlinear_arith)
            requires
                (retained_tokens as nat) <= (u64::MAX as nat);
        assert((context_limit as nat) * 4 <= (u128::MAX as nat)) by (nonlinear_arith)
            requires
                (context_limit as nat) <= (u64::MAX as nat);
    }
    (retained_tokens as u128) * 5u128 <= (context_limit as u128) * 4u128
}

/// **Widened 80% Hysteresis Non-Oscillation Lemma**:
/// Any `retained_tokens` satisfying `5 * retained_tokens <= 4 * context_limit` satisfies
/// `retained_tokens <= context_limit` (and `< context_limit` whenever `context_limit > 0`),
/// guaranteeing `should_trigger_shake(retained_tokens, context_limit) == false` (zero thrashing!).
pub proof fn lemma_hysteresis_non_oscillation(retained_tokens: u64, context_limit: u64)
    requires
        fits_hysteresis_budget_spec(retained_tokens as nat, context_limit as nat),
    ensures
        !should_trigger_shake_spec(retained_tokens, context_limit),
        retained_tokens <= context_limit,
        context_limit > 0 ==> retained_tokens < context_limit,
{
    assert(retained_tokens <= context_limit) by (nonlinear_arith)
        requires
            5 * (retained_tokens as nat) <= 4 * (context_limit as nat);
    if context_limit > 0 {
        assert(retained_tokens < context_limit) by (nonlinear_arith)
            requires
                context_limit > 0,
                5 * (retained_tokens as nat) <= 4 * (context_limit as nat);
    }
}

/// Select the **minimal (least aggressive)** [`ShakeStage`] `S` whose retained token cost meets
/// the 80% hysteresis ceiling (`5 * stage_cost(items, S) <= 4 * context_limit`):
/// - Preserves maximum transcript fidelity (`forall prev < S: 5 * stage_cost(items, prev) > 4 * context_limit`),
/// - Guarantees `!should_trigger_shake(retained_tokens, context_limit)` immediately after compaction,
/// - Returns `Err(CompactionKernelError::BudgetInfeasible)` iff even `Stage4AggressiveTailOnly`
///   (`protected` spans alone) exceeds the 80% ceiling.
pub fn select_minimal_shake_stage(
    items: &[ShakeSpanItem],
    context_limit: u64,
) -> (res: Result<(ShakeStage, u64), CompactionKernelError>)
    ensures
        !all_items_valid_spec(items@) ==>
            res == Err::<(ShakeStage, u64), CompactionKernelError>(
                CompactionKernelError::InvalidSpanItemHierarchy,
            ),
        (all_items_valid_spec(items@)
            && stage_cost_spec(items@, ShakeStage::Stage0None) > (u64::MAX as nat)) ==>
            res == Err::<(ShakeStage, u64), CompactionKernelError>(
                CompactionKernelError::TokenOverflow,
            ),
        (all_items_valid_spec(items@)
            && stage_cost_spec(items@, ShakeStage::Stage0None) <= (u64::MAX as nat)
            && fits_hysteresis_budget_spec(
                protected_tokens_spec(items@),
                context_limit as nat,
            )) ==> res.is_ok(),
        res.is_ok() ==> {
            let (stage, retained_tokens) = res.unwrap();
            &&& all_items_valid_spec(items@)
            &&& (retained_tokens as nat) == stage_cost_spec(items@, stage)
            &&& fits_hysteresis_budget_spec(retained_tokens as nat, context_limit as nat)
            &&& !should_trigger_shake_spec(retained_tokens, context_limit)
            &&& protected_tokens_spec(items@) <= (retained_tokens as nat)
            &&& (forall|prev: ShakeStage| #![trigger prev.rank_spec()]
                prev.rank_spec() < stage.rank_spec()
                    ==> !fits_hysteresis_budget_spec(
                        stage_cost_spec(items@, prev),
                        context_limit as nat,
                    ))
        },
        res == Err::<(ShakeStage, u64), CompactionKernelError>(
            CompactionKernelError::BudgetInfeasible,
        ) ==> (
            all_items_valid_spec(items@)
            && !fits_hysteresis_budget_spec(
                protected_tokens_spec(items@),
                context_limit as nat,
            )
            && (forall|s: ShakeStage| #![trigger stage_cost_spec(items@, s)]
                !fits_hysteresis_budget_spec(
                    stage_cost_spec(items@, s),
                    context_limit as nat,
                ))
        ),
{
    if !validate_span_items(items) {
        return Err(CompactionKernelError::InvalidSpanItemHierarchy);
    }

    let c0 = match stage_cost(items, ShakeStage::Stage0None) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if fits_hysteresis_budget(c0, context_limit) {
        proof {
            lemma_hysteresis_non_oscillation(c0, context_limit);
            lemma_protected_tokens_preserved_across_stages(items@, ShakeStage::Stage0None);
        }
        return Ok((ShakeStage::Stage0None, c0));
    }

    proof {
        lemma_stage_cost_monotonic(
            items@,
            ShakeStage::Stage0None,
            ShakeStage::Stage1PruneOldToolOutputs,
        );
    }
    let c1 = stage_cost(items, ShakeStage::Stage1PruneOldToolOutputs).unwrap();
    if fits_hysteresis_budget(c1, context_limit) {
        proof {
            lemma_hysteresis_non_oscillation(c1, context_limit);
            lemma_protected_tokens_preserved_across_stages(
                items@,
                ShakeStage::Stage1PruneOldToolOutputs,
            );
            assert forall|prev: ShakeStage| #![trigger prev.rank_spec()]
                prev.rank_spec() < ShakeStage::Stage1PruneOldToolOutputs.rank_spec()
                implies !fits_hysteresis_budget_spec(
                    stage_cost_spec(items@, prev),
                    context_limit as nat,
                ) by
            {
                match prev {
                    ShakeStage::Stage0None => {}
                    _ => {}
                }
            };
        }
        return Ok((ShakeStage::Stage1PruneOldToolOutputs, c1));
    }

    proof {
        lemma_stage_cost_monotonic(
            items@,
            ShakeStage::Stage1PruneOldToolOutputs,
            ShakeStage::Stage2FoldThinkingTraces,
        );
    }
    let c2 = stage_cost(items, ShakeStage::Stage2FoldThinkingTraces).unwrap();
    if fits_hysteresis_budget(c2, context_limit) {
        proof {
            lemma_hysteresis_non_oscillation(c2, context_limit);
            lemma_protected_tokens_preserved_across_stages(
                items@,
                ShakeStage::Stage2FoldThinkingTraces,
            );
            assert forall|prev: ShakeStage| #![trigger prev.rank_spec()]
                prev.rank_spec() < ShakeStage::Stage2FoldThinkingTraces.rank_spec()
                implies !fits_hysteresis_budget_spec(
                    stage_cost_spec(items@, prev),
                    context_limit as nat,
                ) by
            {
                match prev {
                    ShakeStage::Stage0None | ShakeStage::Stage1PruneOldToolOutputs => {}
                    _ => {}
                }
            };
        }
        return Ok((ShakeStage::Stage2FoldThinkingTraces, c2));
    }

    proof {
        lemma_stage_cost_monotonic(
            items@,
            ShakeStage::Stage2FoldThinkingTraces,
            ShakeStage::Stage3SummarizeMiddleSpan,
        );
    }
    let c3 = stage_cost(items, ShakeStage::Stage3SummarizeMiddleSpan).unwrap();
    if fits_hysteresis_budget(c3, context_limit) {
        proof {
            lemma_hysteresis_non_oscillation(c3, context_limit);
            lemma_protected_tokens_preserved_across_stages(
                items@,
                ShakeStage::Stage3SummarizeMiddleSpan,
            );
            assert forall|prev: ShakeStage| #![trigger prev.rank_spec()]
                prev.rank_spec() < ShakeStage::Stage3SummarizeMiddleSpan.rank_spec()
                implies !fits_hysteresis_budget_spec(
                    stage_cost_spec(items@, prev),
                    context_limit as nat,
                ) by
            {
                match prev {
                    ShakeStage::Stage0None
                    | ShakeStage::Stage1PruneOldToolOutputs
                    | ShakeStage::Stage2FoldThinkingTraces => {}
                    _ => {}
                }
            };
        }
        return Ok((ShakeStage::Stage3SummarizeMiddleSpan, c3));
    }

    proof {
        lemma_stage_cost_monotonic(
            items@,
            ShakeStage::Stage3SummarizeMiddleSpan,
            ShakeStage::Stage4AggressiveTailOnly,
        );
    }
    let c4 = stage_cost(items, ShakeStage::Stage4AggressiveTailOnly).unwrap();
    if fits_hysteresis_budget(c4, context_limit) {
        proof {
            lemma_hysteresis_non_oscillation(c4, context_limit);
            lemma_protected_tokens_preserved_across_stages(
                items@,
                ShakeStage::Stage4AggressiveTailOnly,
            );
            assert forall|prev: ShakeStage| #![trigger prev.rank_spec()]
                prev.rank_spec() < ShakeStage::Stage4AggressiveTailOnly.rank_spec()
                implies !fits_hysteresis_budget_spec(
                    stage_cost_spec(items@, prev),
                    context_limit as nat,
                ) by
            {
                match prev {
                    ShakeStage::Stage0None
                    | ShakeStage::Stage1PruneOldToolOutputs
                    | ShakeStage::Stage2FoldThinkingTraces
                    | ShakeStage::Stage3SummarizeMiddleSpan => {}
                    ShakeStage::Stage4AggressiveTailOnly => {}
                }
            };
        }
        return Ok((ShakeStage::Stage4AggressiveTailOnly, c4));
    }

    proof {
        lemma_protected_tokens_preserved_across_stages(
            items@,
            ShakeStage::Stage4AggressiveTailOnly,
        );
        assert forall|s: ShakeStage| #![trigger stage_cost_spec(items@, s)]
            !fits_hysteresis_budget_spec(
                stage_cost_spec(items@, s),
                context_limit as nat,
            ) by
        {
            match s {
                ShakeStage::Stage0None
                | ShakeStage::Stage1PruneOldToolOutputs
                | ShakeStage::Stage2FoldThinkingTraces
                | ShakeStage::Stage3SummarizeMiddleSpan
                | ShakeStage::Stage4AggressiveTailOnly => {}
            }
        };
    }

    Err(CompactionKernelError::BudgetInfeasible)
}

// ============================================================================
// Atomic Tool-Exchange Preservation (`ToolCall <-> ToolResult` Non-Splitting)
// ============================================================================

/// Pure specification: cut index `cut_idx` (`0 <= cut_idx <= items.len()`) never splits ANY two
/// items in `items` (adjacent or interleaved!) sharing a non-zero `exchange_group_id`.
pub open spec fn is_valid_exchange_cut_spec(items: Seq<ShakeSpanItem>, cut_idx: int) -> bool {
    &&& 0 <= cut_idx <= items.len()
    &&& forall|i: int, j: int|
        #![trigger items[i], items[j]]
        0 <= i < cut_idx && cut_idx <= j < items.len() && items[i].exchange_group_id != 0
            ==> items[i].exchange_group_id != items[j].exchange_group_id
}

/// Checked runtime predicate verifying `is_valid_exchange_cut_spec(items@, cut_idx as int)`.
pub fn is_valid_exchange_cut(items: &[ShakeSpanItem], cut_idx: usize) -> (res: bool)
    ensures
        res == is_valid_exchange_cut_spec(items@, cut_idx as int),
{
    let len = items.len();
    if cut_idx > len {
        return false;
    }

    let mut i: usize = 0;
    while i < cut_idx
        invariant
            len == items@.len(),
            cut_idx <= len,
            0 <= i <= cut_idx,
            forall|p: int, q: int|
                #![trigger items@[p], items@[q]]
                0 <= p < (i as int)
                    && (cut_idx as int) <= q < (len as int)
                    && items@[p].exchange_group_id != 0
                    ==> items@[p].exchange_group_id != items@[q].exchange_group_id,
        decreases cut_idx - i,
    {
        let gid = items[i].exchange_group_id;
        if gid != 0 {
            let mut j: usize = cut_idx;
            while j < len
                invariant
                    len == items@.len(),
                    0 <= i < cut_idx,
                    cut_idx <= j <= len,
                    gid == items@[i as int].exchange_group_id,
                    gid != 0,
                    forall|q: int|
                        #![trigger items@[q]]
                        (cut_idx as int) <= q < (j as int)
                            ==> items@[i as int].exchange_group_id != items@[q].exchange_group_id,
                decreases len - j,
            {
                if gid == items[j].exchange_group_id {
                    return false;
                }
                j = j + 1;
            }
        }
        i = i + 1;
    }

    true
}

/// Locate an atomic middle-span cut index within `[min_cut, max_cut]` starting at `desired_cut`
/// (scanning forward `[desired_cut..=max_cut]`, then backward `(min_cut..desired_cut)`),
/// proving **Atomic Tool-Exchange Preservation**:
/// - Never splits ANY pair of items `(i < cut, j >= cut)` sharing a non-zero `exchange_group_id`.
/// - Returns `Err(CompactionKernelError::NoAtomicCutInBounds)` only when no valid atomic cut
///   exists anywhere in `[min_cut, max_cut]`.
pub fn find_valid_middle_cut(
    items: &[ShakeSpanItem],
    min_cut: usize,
    desired_cut: usize,
    max_cut: usize,
) -> (res: Result<usize, CompactionKernelError>)
    ensures
        (min_cut > desired_cut || desired_cut > max_cut || max_cut > items@.len()) ==>
            res == Err::<usize, CompactionKernelError>(CompactionKernelError::InvalidCutBounds),
        (min_cut <= desired_cut
            && desired_cut <= max_cut
            && max_cut <= items@.len()
            && (exists|c: int|
                #![trigger is_valid_exchange_cut_spec(items@, c)]
                (min_cut as int) <= c <= (max_cut as int)
                    && is_valid_exchange_cut_spec(items@, c))) ==> res.is_ok(),
        res.is_ok() ==> {
            let cut = res.unwrap();
            &&& min_cut <= cut
            &&& cut <= max_cut
            &&& max_cut <= items@.len()
            &&& is_valid_exchange_cut_spec(items@, cut as int)
            &&& (forall|i: int, j: int|
                #![trigger items@[i], items@[j]]
                0 <= i < (cut as int)
                    && (cut as int) <= j < items@.len()
                    && items@[i].exchange_group_id != 0
                    ==> items@[i].exchange_group_id != items@[j].exchange_group_id)
        },
        res == Err::<usize, CompactionKernelError>(CompactionKernelError::NoAtomicCutInBounds) ==> (
            min_cut <= desired_cut
            && desired_cut <= max_cut
            && max_cut <= items@.len()
            && (forall|c: int|
                #![trigger is_valid_exchange_cut_spec(items@, c)]
                (min_cut as int) <= c <= (max_cut as int)
                    ==> !is_valid_exchange_cut_spec(items@, c))
        ),
{
    let len = items.len();
    if min_cut > desired_cut || desired_cut > max_cut || max_cut > len {
        return Err(CompactionKernelError::InvalidCutBounds);
    }

    // 1. Scan forward from desired_cut up to max_cut (overflow-free even at usize::MAX).
    let mut cand: usize = desired_cut;
    let mut done: bool = false;
    while !done
        invariant
            len == items@.len(),
            min_cut <= desired_cut,
            desired_cut <= cand <= max_cut,
            max_cut <= len,
            forall|c: int|
                #![trigger is_valid_exchange_cut_spec(items@, c)]
                (desired_cut as int) <= c < (cand as int)
                    ==> !is_valid_exchange_cut_spec(items@, c),
            done ==> (forall|c: int|
                #![trigger is_valid_exchange_cut_spec(items@, c)]
                (desired_cut as int) <= c <= (max_cut as int)
                    ==> !is_valid_exchange_cut_spec(items@, c)),
        decreases (if done { 0int } else { (max_cut - cand + 1) as int }),
    {
        if is_valid_exchange_cut(items, cand) {
            return Ok(cand);
        }
        if cand == max_cut {
            proof {
                assert forall|c: int|
                    #![trigger is_valid_exchange_cut_spec(items@, c)]
                    (desired_cut as int) <= c <= (max_cut as int)
                    implies !is_valid_exchange_cut_spec(items@, c) by
                {
                    if c < (max_cut as int) {
                        assert(!is_valid_exchange_cut_spec(items@, c));
                    } else {
                        assert(c == (cand as int));
                        assert(!is_valid_exchange_cut_spec(items@, cand as int));
                    }
                };
            }
            done = true;
        } else {
            cand = cand + 1;
        }
    }

    // 2. Scan backward from desired_cut - 1 down to min_cut (underflow-free even at 0).
    let mut rev_cand: usize = desired_cut;
    while rev_cand > min_cut
        invariant
            len == items@.len(),
            min_cut <= rev_cand <= desired_cut,
            desired_cut <= max_cut <= len,
            forall|c: int|
                #![trigger is_valid_exchange_cut_spec(items@, c)]
                (rev_cand as int) <= c <= (max_cut as int)
                    ==> !is_valid_exchange_cut_spec(items@, c),
        decreases rev_cand - min_cut,
    {
        rev_cand = rev_cand - 1;
        if is_valid_exchange_cut(items, rev_cand) {
            return Ok(rev_cand);
        }
    }

    Err(CompactionKernelError::NoAtomicCutInBounds)
}

} // verus!
