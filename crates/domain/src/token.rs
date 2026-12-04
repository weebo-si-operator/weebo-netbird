//! D11: when the operator renews its own token. NetBird's personal access
//! tokens last 365 days at most and can't be extended: a new one is
//! created, written to the instance's token Secret, the old one deleted.

/// The lifetime of a token the operator creates, in days (NetBird's
/// maximum).
pub const LIFETIME_DAYS: u32 = 365;
/// The longest `renewBefore` (`8736h`, a day under the lifetime): a
/// longer one would find every new token already due and renew it on
/// every reconcile. The CRD's CEL rule says the same.
pub const MAX_RENEW_BEFORE_SECS: i64 = (LIFETIME_DAYS as i64 - 1) * 24 * 3600;
/// Below this, a renewal that failed (or is disabled) shows
/// `TokenExpiringSoon`.
pub const WARN_BEFORE_SECS: i64 = 14 * 24 * 3600;

/// The token's state at `now` (unix seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Nothing to do.
    Fine,
    /// Inside `renew_before`: renew now.
    Renew,
}

pub fn due(expires_at: i64, now: i64, renew_before_secs: i64) -> Due {
    if expires_at.saturating_sub(now) <= renew_before_secs {
        Due::Renew
    } else {
        Due::Fine
    }
}

/// Whether the token is close enough to its end to warn.
pub fn expiring_soon(expires_at: i64, now: i64) -> bool {
    expires_at.saturating_sub(now) <= WARN_BEFORE_SECS
}

/// A Go-style duration as the CRD spells `renewBefore`: `720h`, `30m`,
/// `1h30m`, `45s`.
pub fn parse_duration(value: &str) -> Result<i64, String> {
    let mut total: i64 = 0;
    let mut digits = String::new();
    for c in value.trim().chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit: i64 = match c {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return Err(format!("duration {value:?}: unknown unit {c:?} (h, m, s)")),
        };
        let n: i64 = digits
            .parse()
            .map_err(|_| format!("duration {value:?}: a number must precede {c:?}"))?;
        digits.clear();
        total = n
            .checked_mul(unit)
            .and_then(|s| total.checked_add(s))
            .ok_or_else(|| format!("duration {value:?} is too long"))?;
    }
    if !digits.is_empty() || total == 0 {
        return Err(format!(
            "duration {value:?}: expected e.g. 720h, 30m, 1h30m"
        ));
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86400;

    #[test]
    fn renewed_inside_the_window_only() {
        let now = 1_000_000_000;
        assert_eq!(due(now + 40 * DAY, now, 30 * DAY), Due::Fine);
        assert_eq!(due(now + 30 * DAY, now, 30 * DAY), Due::Renew);
        assert_eq!(due(now - DAY, now, 30 * DAY), Due::Renew);
        assert!(!expiring_soon(now + 20 * DAY, now));
        assert!(expiring_soon(now + 13 * DAY, now));
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("720h"), Ok(720 * 3600));
        assert_eq!(parse_duration("1h30m"), Ok(5400));
        assert_eq!(parse_duration("45s"), Ok(45));
        assert!(parse_duration("30d").is_err());
        assert!(parse_duration("h").is_err());
        assert!(parse_duration("12").is_err());
        assert!(parse_duration("0h").is_err());
        assert_eq!(parse_duration("8736h"), Ok(MAX_RENEW_BEFORE_SECS));
    }
}
