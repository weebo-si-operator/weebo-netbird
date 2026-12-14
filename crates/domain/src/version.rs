//! D13: the NetBird versions this operator release was tested against.
//! NetBird's API has no stability guarantee (D1): widening the range
//! needs a pass of the contract and live tests on the new release.

/// The lowest supported version, inclusive.
pub const MIN: (u64, u64, u64) = (0, 84, 0);
/// The first unsupported version.
pub const MAX_EXCLUSIVE: (u64, u64, u64) = (0, 86, 0);
/// The version the live suite runs (`task test:live-netbird`).
pub const TESTED: &str = "0.85.1";

/// `0.84.1` (a leading `v` allowed, a suffix after `-` ignored).
pub fn parse(version: &str) -> Option<(u64, u64, u64)> {
    let core = version.trim().trim_start_matches('v');
    let core = core.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    let v = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(v)
}

/// `Err` with why when `version` is outside `MIN..MAX_EXCLUSIVE`.
pub fn check(version: &str) -> Result<(), String> {
    let range = format!(
        "{}.{}.{} to {}.{}.{} (exclusive)",
        MIN.0, MIN.1, MIN.2, MAX_EXCLUSIVE.0, MAX_EXCLUSIVE.1, MAX_EXCLUSIVE.2
    );
    match parse(version) {
        Some(v) if v >= MIN && v < MAX_EXCLUSIVE => Ok(()),
        Some(_) => Err(format!(
            "NetBird {version} is outside the range this operator supports, {range}"
        )),
        None => Err(format!(
            "NetBird reports version {version:?}, not a release; supported: {range}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tested_release_is_supported() {
        assert_eq!(check(TESTED), Ok(()));
        assert_eq!(check("v0.84.9"), Ok(()));
        assert_eq!(check("0.85.0"), Ok(()));
        assert!(check("0.86.0").unwrap_err().contains("outside"));
        assert!(check("0.83.2").is_err());
        assert!(check("development").unwrap_err().contains("not a release"));
        assert_eq!(parse("0.84.1-rc.1"), Some((0, 84, 1)));
        assert_eq!(parse("0.84"), None);
    }
}
