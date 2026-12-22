//! Timestamps in JSONL v3 lines.

use serde_json::Value;

use super::error::JsonlMigrationError;

pub(super) fn parse_optional_timestamp_field(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    line_no: usize,
) -> Result<Option<u64>, JsonlMigrationError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            if let Some(whole_ms) = n.as_u64() {
                Ok(Some(whole_ms))
            } else if let Some(float_ms) = n.as_f64() {
                if float_ms.is_finite() && float_ms >= 0.0 {
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "the value is finite and non-negative, and dropping fractional milliseconds is intended"
                    )]
                    let ms = float_ms as u64;
                    Ok(Some(ms))
                } else {
                    Err(JsonlMigrationError::InvalidFormat {
                        line: line_no,
                        reason: format!("invalid numeric timestamp `{n}` in `{field}`"),
                    })
                }
            } else {
                Err(JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: format!("invalid numeric timestamp `{n}` in `{field}`"),
                })
            }
        }
        Some(Value::String(text)) => {
            if let Ok(raw_ms) = text.parse::<u64>() {
                return Ok(Some(raw_ms));
            }
            parse_iso8601_to_unix_ms(text).map(Some).ok_or_else(|| {
                JsonlMigrationError::InvalidFormat {
                    line: line_no,
                    reason: format!("invalid ISO-8601 timestamp `{text}` in `{field}`"),
                }
            })
        }
        Some(other) => Err(JsonlMigrationError::InvalidFormat {
            line: line_no,
            reason: format!("timestamp `{field}` must be string or number, got `{other}`"),
        }),
    }
}

/// Pure-Rust RFC-3339 / ISO-8601 timestamp parser returning milliseconds since Unix epoch.
fn parse_iso8601_to_unix_ms(raw: &str) -> Option<u64> {
    let text = raw.trim();
    if text.len() < 19 {
        return None;
    }
    let [
        _,
        _,
        _,
        _,
        b'-',
        _,
        _,
        b'-',
        _,
        _,
        b'T' | b't' | b' ',
        _,
        _,
        b':',
        _,
        _,
        b':',
        ..,
    ] = text.as_bytes()
    else {
        return None;
    };

    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: u32 = text.get(5..7)?.parse().ok()?;
    let day: u32 = text.get(8..10)?.parse().ok()?;
    let hour: u32 = text.get(11..13)?.parse().ok()?;
    let minute: u32 = text.get(14..16)?.parse().ok()?;
    let second: u32 = text.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut rest = text.get(19..)?;
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digit_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            return None;
        }
        let (frac, after_frac) = after_dot.split_at_checked(digit_len)?;
        let mut ms_val: i64 = 0;
        for i in 0..3 {
            ms_val *= 10;
            if let Some(&digit) = frac.as_bytes().get(i) {
                ms_val += i64::from(digit - b'0');
            }
        }
        millis = ms_val;
        rest = after_frac;
    }

    let offset_seconds: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("Z") {
        0
    } else {
        let (sign, tz): (i64, &str) = if let Some(east) = rest.strip_prefix('+') {
            (1, east)
        } else {
            (-1, rest.strip_prefix('-')?)
        };
        let (tz_h, tz_m): (u32, u32) = if tz.len() == 5 && tz.as_bytes().get(2) == Some(&b':') {
            (tz.get(0..2)?.parse().ok()?, tz.get(3..5)?.parse().ok()?)
        } else if tz.len() == 4 {
            (tz.get(0..2)?.parse().ok()?, tz.get(2..4)?.parse().ok()?)
        } else {
            return None;
        };
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        sign * (i64::from(tz_h) * 3600 + i64::from(tz_m) * 60)
    };

    let days = days_from_civil(year, month, day);
    let clamped_sec = second.min(59);
    let day_seconds = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(clamped_sec);
    let utc_seconds = days
        .checked_mul(86_400)?
        .checked_add(day_seconds)?
        .checked_sub(offset_seconds)?;
    let utc_ms = utc_seconds.checked_mul(1_000)?.checked_add(millis)?;
    u64::try_from(utc_ms).ok()
}

/// Howard Hinnant's exact Gregorian civil-date to Unix epoch day count algorithm.
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let month_i64 = month as i64;
    let day_i64 = day as i64;
    let y = year - if month_i64 <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month_i64 + if month_i64 > 2 { -3 } else { 9 }) + 2) / 5 + day_i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
