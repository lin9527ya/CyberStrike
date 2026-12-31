//! Heartbeat work-window policy ported from internal/hbpolicy. Parses specs
//! like "Mon-Fri 09:00-19:00 Asia/Shanghai" and computes whether polling is
//! active and how long until the next active window.

use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, Datelike, Days, NaiveDate, TimeZone, Timelike, Utc};
use chrono_tz::Tz;

pub const MAX_SPEC_LEN: usize = 128;
pub const MAX_SLEEP_SEC: u32 = 86400;
pub const MAX_JITTER_PCT: u32 = 90;
pub const MAX_LONG_TAIL_PCT: u32 = 400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    days: [bool; 7],
    ranges: Vec<(i64, i64)>,
    tz: Tz,
    raw: String,
}

fn weekday_index(name: &str) -> Result<usize, String> {
    match name.trim().to_lowercase().as_str() {
        "sun" => Ok(0),
        "mon" => Ok(1),
        "tue" => Ok(2),
        "wed" => Ok(3),
        "thu" => Ok(4),
        "fri" => Ok(5),
        "sat" => Ok(6),
        other => Err(format!("invalid weekday {other:?}")),
    }
}

fn parse_days(token: &str) -> Result<[bool; 7], String> {
    let mut days = [false; 7];
    if token == "*" {
        days.fill(true);
        return Ok(days);
    }
    for raw in token.split(',') {
        let part = raw.trim();
        if part.is_empty() {
            return Err("empty weekday in work window".into());
        }
        if part == "*" {
            return Err("\"*\" must be used alone as the day list".into());
        }
        if let Some((from, to)) = part.split_once('-') {
            let a = weekday_index(from)?;
            let b = weekday_index(to)?;
            if a > b {
                return Err(format!("weekday range {part:?} wraps past Sunday"));
            }
            for d in a..=b {
                days[d] = true;
            }
        } else {
            days[weekday_index(part)?] = true;
        }
    }
    Ok(days)
}

fn parse_clock(token: &str, allow_end_of_day: bool) -> Result<i64, String> {
    let t = token.trim();
    let Some((hs, ms)) = t.split_once(':') else {
        return Err(format!("bad clock {t:?} (want HH:MM)"));
    };
    if hs.is_empty() || hs.len() > 2 || ms.len() != 2 {
        return Err(format!("bad clock {t:?} (want HH:MM)"));
    }
    let hour: i64 = hs.parse().map_err(|_| format!("bad clock {t:?} (want HH:MM)"))?;
    let minute: i64 = ms.parse().map_err(|_| format!("bad clock {t:?} (want HH:MM)"))?;
    if !(0..=59).contains(&minute) {
        return Err(format!("bad clock {t:?} (want HH:MM)"));
    }
    if hour == 24 && minute == 0 {
        if allow_end_of_day {
            return Ok(24 * 60);
        }
        return Err("24:00 is only allowed as a range end".into());
    }
    if !(0..=23).contains(&hour) {
        return Err(format!("bad clock {t:?} (want HH:MM)"));
    }
    Ok(hour * 60 + minute)
}

fn parse_ranges(token: &str) -> Result<Vec<(i64, i64)>, String> {
    let mut ranges = Vec::new();
    for raw in token.split(',') {
        let part = raw.trim();
        if part.is_empty() {
            return Err("empty time range in work window".into());
        }
        let Some((from, to)) = part.split_once('-') else {
            return Err(format!("invalid time range {part:?} (want HH:MM-HH:MM)"));
        };
        let start = parse_clock(from, false).map_err(|e| format!("invalid time range {part:?}: {e}"))?;
        let end = parse_clock(to, true).map_err(|e| format!("invalid time range {part:?}: {e}"))?;
        if end <= start {
            return Err(format!(
                "time range {part:?} must end after it starts (overnight ranges are not supported)"
            ));
        }
        ranges.push((start, end));
    }
    ranges.sort_by_key(|r| r.0);
    let mut merged: Vec<(i64, i64)> = Vec::new();
    for r in ranges {
        if let Some(last) = merged.last_mut() {
            if r.0 <= last.1 {
                if r.1 > last.1 {
                    last.1 = r.1;
                }
                continue;
            }
        }
        merged.push(r);
    }
    Ok(merged)
}

pub fn parse_window(spec: &str) -> Result<Option<Window>, String> {
    let raw = spec.split_whitespace().collect::<Vec<_>>().join(" ");
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() > MAX_SPEC_LEN {
        return Err(format!(
            "work window is too long ({} > {MAX_SPEC_LEN} characters)",
            raw.len()
        ));
    }
    let fields: Vec<&str> = raw.split(' ').collect();
    if fields.len() < 2 || fields.len() > 3 {
        return Err(
            "work window must look like \"Mon-Fri 09:00-19:00 Asia/Shanghai\" (timezone optional)".into(),
        );
    }
    let days = parse_days(fields[0])?;
    let ranges = parse_ranges(fields[1])?;
    let tz = if fields.len() == 3 {
        Tz::from_str(fields[2]).map_err(|_| format!("unknown work window timezone {:?}", fields[2]))?
    } else {
        chrono_tz::UTC
    };
    Ok(Some(Window { days, ranges, tz, raw }))
}

impl Window {
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    fn local_weekday_index(local: &DateTime<Tz>) -> usize {
        local.weekday().num_days_from_sunday() as usize
    }

    pub fn active(&self, now: DateTime<Utc>) -> bool {
        let local = now.with_timezone(&self.tz);
        if !self.days[Self::local_weekday_index(&local)] {
            return false;
        }
        let minute = local.hour() as i64 * 60 + local.minute() as i64;
        self.ranges.iter().any(|&(s, e)| minute >= s && minute < e)
    }

    pub fn next_start(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        if self.active(now) {
            return now;
        }
        let local = now.with_timezone(&self.tz);
        let mut date: NaiveDate = local.date_naive();
        for _ in 0..8 {
            let idx = date.weekday().num_days_from_sunday() as usize;
            if self.days[idx] {
                for &(start, _end) in &self.ranges {
                    let naive = date.and_hms_opt((start / 60) as u32, (start % 60) as u32, 0).unwrap();
                    let cand_local = match self.tz.from_local_datetime(&naive) {
                        chrono::LocalResult::Single(dt) => Some(dt),
                        chrono::LocalResult::Ambiguous(a, _b) => Some(a),
                        chrono::LocalResult::None => None,
                    };
                    if let Some(c) = cand_local {
                        let cand_utc = c.with_timezone(&Utc);
                        if cand_utc > now {
                            return cand_utc;
                        }
                    }
                }
            }
            date = date.checked_add_days(Days::new(1)).unwrap_or(date);
        }
        now
    }

    pub fn off_window_gap(&self, now: DateTime<Utc>) -> Duration {
        if self.active(now) {
            return Duration::ZERO;
        }
        let gap = self.next_start(now) - now;
        if gap.num_milliseconds() <= 0 {
            Duration::ZERO
        } else {
            gap.to_std().unwrap_or(Duration::ZERO)
        }
    }
}

/// next_idle_sleep returns the idle wait before the next poll: inside the work
/// window (or with no window) the jittered base sleep, outside it a single
/// wait until the next window opens (at least one second).
pub fn next_idle_sleep(now: DateTime<Utc>, base: Duration, window: Option<&Window>) -> Duration {
    let Some(w) = window else { return base };
    if w.active(now) {
        return base;
    }
    let gap = w.off_window_gap(now);
    if gap < Duration::from_secs(1) {
        Duration::from_secs(1)
    } else {
        gap
    }
}
