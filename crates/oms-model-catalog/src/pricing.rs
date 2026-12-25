//! Exact USD/million-token pricing representation and checked `u128` micro-USD calculator
//! (`CS-36`).
//!
//! One micro-USD equals `$0.000001` (`1_000_000` micro-USD = `$1.00`). Every rate is converted
//! into validated integer micro-USD per million tokens (`u64`) and basis-point long-context
//! multipliers (`10_000` bps = `1.0x`) so billing arithmetic never accumulates floating-point
//! rounding drift or overflows silently.

use std::fmt;

use oms_contracts::TokenUsage;
use serde::{Deserialize, Serialize};

use crate::error::CatalogError;

/// Number of micro-USD in one US dollar (`10^6`).
pub const MICRO_USD_PER_USD: u128 = 1_000_000;

/// Token pricing denominator (`1_000_000` tokens = 1 `MTok`).
pub const TOKENS_PER_MILLION: u128 = 1_000_000;

/// Basis-point denominator for long-context multipliers (`10_000` bps = `1.0x`).
pub const MULTIPLIER_BPS_DENOM: u128 = 10_000;

/// Hard upper bound on any single USD-per-million-token rate to guarantee overflow-free integer
/// fixed-point conversion (`$1_000_000 / MTok`).
const MAX_USD_PER_MTOK: f64 = 1_000_000.0;

/// Hard upper bound on a long-context multiplier (`100.0x`).
const MAX_LONG_CONTEXT_MULTIPLIER: f64 = 100.0;

/// USD-per-million-token rate card for one catalog model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelPricing {
    /// Uncached prompt input USD per 1,000,000 tokens.
    #[serde(default)]
    pub input_usd_per_mtok: f64,
    /// Completion / reasoning output USD per 1,000,000 tokens.
    #[serde(default)]
    pub output_usd_per_mtok: f64,
    /// Prompt cache read USD per 1,000,000 tokens.
    #[serde(default)]
    pub cache_read_usd_per_mtok: f64,
    /// Prompt cache write / creation USD per 1,000,000 tokens.
    #[serde(default)]
    pub cache_write_usd_per_mtok: f64,
    /// Optional prompt-token threshold above which [`Self::long_context_multiplier`] applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_context_threshold: Option<u64>,
    /// Optional multiplier applied to token rates when total prompt input exceeds
    /// [`Self::long_context_threshold`] (e.g. `2.0` for 2x long-context pricing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_context_multiplier: Option<f64>,
}

impl ModelPricing {
    /// Construct a flat rate card in USD per million tokens.
    pub const fn new(
        input_usd_per_mtok: f64,
        output_usd_per_mtok: f64,
        cache_read_usd_per_mtok: f64,
        cache_write_usd_per_mtok: f64,
    ) -> Self {
        Self {
            input_usd_per_mtok,
            output_usd_per_mtok,
            cache_read_usd_per_mtok,
            cache_write_usd_per_mtok,
            long_context_threshold: None,
            long_context_multiplier: None,
        }
    }

    /// Construct a zero-cost rate card (e.g. local Ollama models).
    pub const fn free() -> Self {
        Self::new(0.0, 0.0, 0.0, 0.0)
    }

    /// Attach a long-context threshold and rate multiplier.
    pub const fn with_long_context(mut self, threshold_tokens: u64, multiplier: f64) -> Self {
        self.long_context_threshold = Some(threshold_tokens);
        self.long_context_multiplier = Some(multiplier);
        self
    }

    /// Validate that all rates and long-context parameters are finite, non-negative, and bounded.
    pub fn validate(&self) -> Result<(), CatalogError> {
        let _ = usd_per_mtok_to_micro("input_usd_per_mtok", self.input_usd_per_mtok)?;
        let _ = usd_per_mtok_to_micro("output_usd_per_mtok", self.output_usd_per_mtok)?;
        let _ = usd_per_mtok_to_micro("cache_read_usd_per_mtok", self.cache_read_usd_per_mtok)?;
        let _ = usd_per_mtok_to_micro("cache_write_usd_per_mtok", self.cache_write_usd_per_mtok)?;

        match (self.long_context_threshold, self.long_context_multiplier) {
            (None, None) => Ok(()),
            (Some(threshold), Some(multiplier)) => {
                if threshold == 0 {
                    return Err(CatalogError::InvalidArgument(
                        "long_context_threshold must be > 0".to_owned(),
                    ));
                }
                let _ = multiplier_to_bps(multiplier)?;
                Ok(())
            }
            _ => Err(CatalogError::InvalidArgument(
                "long_context_threshold and long_context_multiplier must be set together"
                    .to_owned(),
            )),
        }
    }

    /// Returns `true` when all four USD rates are zero.
    pub fn is_zero_cost(&self) -> bool {
        self.input_usd_per_mtok == 0.0
            && self.output_usd_per_mtok == 0.0
            && self.cache_read_usd_per_mtok == 0.0
            && self.cache_write_usd_per_mtok == 0.0
    }
}

/// Exact micro-USD cost breakdown computed by [`PricingCalculator`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostBreakdown {
    pub input_micro_usd: u128,
    pub output_micro_usd: u128,
    pub cache_read_micro_usd: u128,
    pub cache_write_micro_usd: u128,
    pub total_micro_usd: u128,
    pub long_context_applied: bool,
}

impl CostBreakdown {
    /// Convert [`Self::total_micro_usd`] into a display floating-point USD figure.
    #[expect(
        clippy::cast_precision_loss,
        reason = "display-only conversion from exact integer micro-USD total"
    )]
    pub fn total_usd(&self) -> f64 {
        (self.total_micro_usd as f64) / (MICRO_USD_PER_USD as f64)
    }

    /// Format [`Self::total_micro_usd`] as an exact decimal USD string (`$0.000000`) without
    /// floating-point rounding drift.
    pub fn format_usd(&self) -> String {
        let dollars = self.total_micro_usd / MICRO_USD_PER_USD;
        let micros = self.total_micro_usd % MICRO_USD_PER_USD;
        format!("${dollars}.{micros:06}")
    }

    /// Accumulate another [`CostBreakdown`] using checked `u128` addition (`CS-36`).
    pub fn checked_add(self, other: Self) -> Result<Self, CatalogError> {
        let input_micro_usd = checked_add_u128(self.input_micro_usd, other.input_micro_usd)?;
        let output_micro_usd = checked_add_u128(self.output_micro_usd, other.output_micro_usd)?;
        let cache_read_micro_usd =
            checked_add_u128(self.cache_read_micro_usd, other.cache_read_micro_usd)?;
        let cache_write_micro_usd =
            checked_add_u128(self.cache_write_micro_usd, other.cache_write_micro_usd)?;
        let total_micro_usd = checked_add_u128(self.total_micro_usd, other.total_micro_usd)?;
        Ok(Self {
            input_micro_usd,
            output_micro_usd,
            cache_read_micro_usd,
            cache_write_micro_usd,
            total_micro_usd,
            long_context_applied: self.long_context_applied || other.long_context_applied,
        })
    }
}

impl fmt::Display for CostBreakdown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_usd())
    }
}

/// Checked `u128` micro-USD cost calculator (`CS-36`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PricingCalculator;

impl PricingCalculator {
    /// Compute exact micro-USD costs for `usage` under `pricing`.
    ///
    /// In OMS [`TokenUsage`], `cached_input_tokens` is the cached subset of `input_tokens`;
    /// uncached prompt tokens are `input_tokens.saturating_sub(cached_input_tokens)` and
    /// cached prompt reads are `cached_input_tokens.min(input_tokens)`.
    pub fn calculate(
        usage: TokenUsage,
        pricing: &ModelPricing,
    ) -> Result<CostBreakdown, CatalogError> {
        Self::calculate_with_cache_write(usage, 0, pricing)
    }

    /// Compute exact micro-USD costs when `pricing` is known, returning `Ok(None)` for models
    /// whose rate card is unknown instead of silently reporting `$0.00`.
    pub fn calculate_optional(
        usage: TokenUsage,
        pricing: Option<&ModelPricing>,
    ) -> Result<Option<CostBreakdown>, CatalogError> {
        pricing.map(|rate| Self::calculate(usage, rate)).transpose()
    }

    /// Compute exact micro-USD costs for `usage` plus optional `cache_write_tokens`
    /// (for providers such as Anthropic that bill cache-creation writes separately).
    ///
    /// When `pricing.long_context_threshold` is set and total prompt tokens
    /// (`input_tokens + cache_write_tokens`) strictly exceeds the threshold, every rate leg
    /// is scaled by `long_context_multiplier` using exact basis-point integer arithmetic.
    pub fn calculate_with_cache_write(
        usage: TokenUsage,
        cache_write_tokens: u64,
        pricing: &ModelPricing,
    ) -> Result<CostBreakdown, CatalogError> {
        pricing.validate()?;

        let input_rate = usd_per_mtok_to_micro("input_usd_per_mtok", pricing.input_usd_per_mtok)?;
        let output_rate =
            usd_per_mtok_to_micro("output_usd_per_mtok", pricing.output_usd_per_mtok)?;
        let cache_read_rate =
            usd_per_mtok_to_micro("cache_read_usd_per_mtok", pricing.cache_read_usd_per_mtok)?;
        let cache_write_rate =
            usd_per_mtok_to_micro("cache_write_usd_per_mtok", pricing.cache_write_usd_per_mtok)?;

        let total_prompt_tokens = u128::from(usage.input_tokens)
            .checked_add(u128::from(cache_write_tokens))
            .ok_or_else(|| CatalogError::PricingOverflow("prompt token count overflow".into()))?;

        let (multiplier_bps, long_context_applied) = match (
            pricing.long_context_threshold,
            pricing.long_context_multiplier,
        ) {
            (Some(threshold), Some(multiplier)) if total_prompt_tokens > u128::from(threshold) => {
                (multiplier_to_bps(multiplier)?, true)
            }
            _ => (MULTIPLIER_BPS_DENOM, false),
        };

        let cached_read_tokens = usage.cached_input_tokens.min(usage.input_tokens);
        let uncached_input_tokens = usage.input_tokens.saturating_sub(cached_read_tokens);

        let input_micro_usd = leg_micro_usd(uncached_input_tokens, input_rate, multiplier_bps)?;
        let output_micro_usd = leg_micro_usd(usage.output_tokens, output_rate, multiplier_bps)?;
        let cache_read_micro_usd =
            leg_micro_usd(cached_read_tokens, cache_read_rate, multiplier_bps)?;
        let cache_write_micro_usd =
            leg_micro_usd(cache_write_tokens, cache_write_rate, multiplier_bps)?;

        let subtotal_io = checked_add_u128(input_micro_usd, output_micro_usd)?;
        let subtotal_cache = checked_add_u128(cache_read_micro_usd, cache_write_micro_usd)?;
        let total_micro_usd = checked_add_u128(subtotal_io, subtotal_cache)?;

        Ok(CostBreakdown {
            input_micro_usd,
            output_micro_usd,
            cache_read_micro_usd,
            cache_write_micro_usd,
            total_micro_usd,
            long_context_applied,
        })
    }

    /// Estimate uncached input cost in exact micro-USD for `prompt_tokens`.
    pub fn estimate_input_micro_usd(
        prompt_tokens: u64,
        pricing: &ModelPricing,
    ) -> Result<u128, CatalogError> {
        let breakdown = Self::calculate(
            TokenUsage {
                input_tokens: prompt_tokens,
                output_tokens: 0,
                cached_input_tokens: 0,
                reasoning_tokens: 0,
            },
            pricing,
        )?;
        Ok(breakdown.input_micro_usd)
    }
}

fn usd_per_mtok_to_micro(field: &str, usd_per_mtok: f64) -> Result<u128, CatalogError> {
    if !usd_per_mtok.is_finite() || usd_per_mtok < 0.0 || usd_per_mtok > MAX_USD_PER_MTOK {
        return Err(CatalogError::InvalidArgument(format!(
            "pricing field `{field}` must be finite in 0.0..={MAX_USD_PER_MTOK}, got {usd_per_mtok}"
        )));
    }
    let scaled = (usd_per_mtok * 1_000_000.0).round();
    if !scaled.is_finite() || scaled < 0.0 {
        return Err(CatalogError::PricingOverflow(format!(
            "pricing field `{field}` overflowed micro-USD conversion"
        )));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "scaled is validated finite and within 0..=1e12, well below u128::MAX"
    )]
    Ok(scaled as u128)
}

fn multiplier_to_bps(multiplier: f64) -> Result<u128, CatalogError> {
    if !multiplier.is_finite() || multiplier < 1.0 || multiplier > MAX_LONG_CONTEXT_MULTIPLIER {
        return Err(CatalogError::InvalidArgument(format!(
            "long_context_multiplier must be finite in 1.0..={MAX_LONG_CONTEXT_MULTIPLIER}, got {multiplier}"
        )));
    }
    let scaled = (multiplier * 10_000.0).round();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "scaled is validated finite and within 10_000..=1_000_000"
    )]
    Ok(scaled as u128)
}

/// Compute `round_half_up(tokens * rate_micro_usd_per_mtok * multiplier_bps / (1_000_000 * 10_000))`
/// using strictly checked `u128` arithmetic (`CS-36`).
fn leg_micro_usd(
    tokens: u64,
    rate_micro_usd_per_mtok: u128,
    multiplier_bps: u128,
) -> Result<u128, CatalogError> {
    if tokens == 0 || rate_micro_usd_per_mtok == 0 {
        return Ok(0);
    }
    let denom = TOKENS_PER_MILLION
        .checked_mul(MULTIPLIER_BPS_DENOM)
        .ok_or_else(|| CatalogError::PricingOverflow("pricing denominator overflow".into()))?;
    let numerator = u128::from(tokens)
        .checked_mul(rate_micro_usd_per_mtok)
        .and_then(|product| product.checked_mul(multiplier_bps))
        .ok_or_else(|| CatalogError::PricingOverflow("pricing multiplication overflow".into()))?;
    let rounded = numerator
        .checked_add(denom / 2)
        .ok_or_else(|| CatalogError::PricingOverflow("pricing rounding overflow".into()))?;
    Ok(rounded / denom)
}

fn checked_add_u128(left: u128, right: u128) -> Result<u128, CatalogError> {
    left.checked_add(right)
        .ok_or_else(|| CatalogError::PricingOverflow("micro-USD accumulation overflow".into()))
}
