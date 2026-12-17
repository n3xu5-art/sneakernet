//! The clock, and the date as a person writes it.

use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds from the Unix epoch to the DTN epoch (2000-01-01T00:00:00Z).
const DTN_EPOCH_UNIX_MS: u64 = 946_684_800_000;
/// Milliseconds in a day.
pub const DAY_MS: u64 = 86_400_000;

/// Seconds since 1970 now; 0 if the clock is before 1970.
pub fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Milliseconds of DTN time now; `None` before the year 2000.
pub fn dtn_now_ms() -> Option<u64> {
    let ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()?;
    ms.checked_sub(DTN_EPOCH_UNIX_MS)
}

/// Whether a bundle made on `day` (whole days since 2000-01-01) that lives `lifetime_ms` has run out at `now_ms` of DTN time.
pub fn run_out(day: u64, lifetime_ms: u64, now_ms: u64) -> bool {
    now_ms >= day.saturating_mul(DAY_MS).saturating_add(lifetime_ms)
}

/// The UTC date of `unix` seconds as `YYYY-MM-DD` (the civil calendar, by days since 1970).
pub fn date(unix: i64) -> String {
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = if month_part < 10 { month_part + 3 } else { month_part - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(1_797_379_200), "2026-12-16");
        assert_eq!(date(1_797_379_199), "2026-12-15");
    }

    #[test]
    fn lifetimes() {
        assert!(!run_out(9846, 2_592_000_000, 9846 * DAY_MS));
        assert!(!run_out(9846, 2_592_000_000, 9846 * DAY_MS + 2_592_000_000 - 1));
        assert!(run_out(9846, 2_592_000_000, 9846 * DAY_MS + 2_592_000_000));
    }
}
