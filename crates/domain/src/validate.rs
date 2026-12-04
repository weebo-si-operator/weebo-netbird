//! Spec checks NetBird would refuse with a `422` (or worse, accept): run by
//! the admission webhook and again by the reconcilers, so a refused CR
//! reads the same reason either side.

use std::net::IpAddr;

/// An IPv4 or IPv6 prefix, `100.64.0.0/16` or `::/0`.
pub fn cidr(value: &str) -> Result<(), String> {
    let (ip, len) = value
        .split_once('/')
        .ok_or_else(|| format!("{value:?} is not a CIDR (address/prefix)"))?;
    let ip: IpAddr = ip
        .parse()
        .map_err(|_| format!("{value:?}: {ip:?} is not an IP address"))?;
    let len: u8 = len
        .parse()
        .map_err(|_| format!("{value:?}: {len:?} is not a prefix length"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if len > max {
        return Err(format!("{value:?}: prefix length over {max}"));
    }
    Ok(())
}

/// A network resource's address: an IP, a CIDR or a domain (`*.` allowed).
pub fn resource_address(value: &str) -> Result<(), String> {
    if value.contains('/') {
        return cidr(value);
    }
    if value.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    domain_name(value.strip_prefix("*.").unwrap_or(value))
        .map_err(|e| format!("address {value:?}: not an IP, a CIDR nor a domain ({e})"))
}

/// A DNS name: labels of letters, digits and `-`, dot-separated.
pub fn domain_name(value: &str) -> Result<(), String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    let ok = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if ok {
        Ok(())
    } else {
        Err(format!("{value:?} is not a domain name"))
    }
}

/// A rule port: one number, `1..65535`.
pub fn port(value: &str) -> Result<(), String> {
    match value.parse::<u16>() {
        Ok(p) if p >= 1 => Ok(()),
        _ => Err(format!("port {value:?} is not in 1..65535")),
    }
}

pub fn port_range(start: u16, end: u16) -> Result<(), String> {
    if start == 0 || start > end {
        return Err(format!("port range {start}-{end}: start must be 1..=end"));
    }
    Ok(())
}

/// Exactly one of two exclusive fields.
pub fn exactly_one(a: (&str, bool), b: (&str, bool)) -> Result<(), String> {
    match (a.1, b.1) {
        (true, false) | (false, true) => Ok(()),
        (true, true) => Err(format!("{} and {} are exclusive", a.0, b.0)),
        (false, false) => Err(format!("one of {} or {} is required", a.0, b.0)),
    }
}

/// A route's `networkId` (NetBird's HA identifier): 1 to 40 characters.
pub fn network_id(value: &str) -> Result<(), String> {
    let n = value.chars().count();
    if (1..=40).contains(&n) {
        Ok(())
    } else {
        Err(format!("networkId {value:?} must be 1 to 40 characters"))
    }
}

/// A nameserver group serves every domain (`primary`) or listed domains,
/// never both, never neither.
pub fn nameserver_scope(primary: bool, domains: &[String]) -> Result<(), String> {
    match (primary, domains.is_empty()) {
        (true, false) => Err("primary and domains are exclusive".into()),
        (false, true) => Err("a nameserver group is primary or lists domains".into()),
        _ => Ok(()),
    }
}

/// Why the connection to an instance's `url` leaks its token, `None` when
/// it doesn't: plain `http://`, or TLS verification off, towards a host
/// outside the cluster (`localhost`, a bare service name, `*.svc` and
/// `*.svc.cluster.local` stay inside).
pub fn insecure_connection(url: &str, insecure_skip_verify: bool) -> Option<String> {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host_port.split(':').next().unwrap_or_default(),
    }
    .to_ascii_lowercase();
    let local = !host.contains('.')
        || host.ends_with(".svc")
        || host.ends_with(".svc.cluster.local")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if local {
        return None;
    }
    if scheme.eq_ignore_ascii_case("http") {
        Some(format!(
            "{url} is plain HTTP: the token crosses the network in clear"
        ))
    } else if insecure_skip_verify {
        Some(format!(
            "tls.insecureSkipVerify is on for {host}: anyone on the path can read the token (trust its CA with tls.caSecretRef)"
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidrs() {
        for ok in ["100.64.0.0/16", "0.0.0.0/0", "::/0", "fd00:10:244::/56"] {
            assert_eq!(cidr(ok), Ok(()), "{ok}");
        }
        for bad in ["100.64.0.0", "100.64.0.0/33", "::/129", "x/8", "10.0.0.0/a"] {
            assert!(cidr(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn resource_addresses() {
        for ok in [
            "rustfs-svc.s3.svc.cluster.local",
            "*.example.com",
            "10.0.0.1",
            "10.0.0.0/24",
        ] {
            assert_eq!(resource_address(ok), Ok(()), "{ok}");
        }
        for bad in ["", "a b", "-x.example", "10.0.0.0/40"] {
            assert!(resource_address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ports() {
        assert_eq!(port("9000"), Ok(()));
        assert!(port("0").is_err());
        assert!(port("65536").is_err());
        assert!(port("80-90").is_err());
        assert_eq!(port_range(8000, 8100), Ok(()));
        assert!(port_range(8100, 8000).is_err());
    }

    #[test]
    fn exclusive_pairs() {
        assert_eq!(exactly_one(("network", true), ("domains", false)), Ok(()));
        assert!(exactly_one(("network", true), ("domains", true)).is_err());
        assert!(exactly_one(("peer", false), ("peerGroups", false)).is_err());
        assert_eq!(nameserver_scope(true, &[]), Ok(()));
        assert!(nameserver_scope(true, &["a".into()]).is_err());
        assert!(nameserver_scope(false, &[]).is_err());
        assert!(network_id(&"x".repeat(41)).is_err());
    }

    #[test]
    fn insecure_connections_outside_the_cluster() {
        for local in [
            "http://netbird-management",
            "http://netbird.vpn.svc:80/api",
            "http://netbird.vpn.svc.cluster.local",
            "http://localhost:8080",
            "http://127.0.0.1",
            "http://[::1]:80",
        ] {
            assert_eq!(insecure_connection(local, true), None, "{local}");
        }
        assert_eq!(
            insecure_connection("https://netbird.example.com", false),
            None
        );
        assert!(insecure_connection("http://netbird.example.com", false).is_some());
        assert!(insecure_connection("HTTP://user@NetBird.Example.com:80/", false).is_some());
        assert!(
            insecure_connection("https://netbird.example.com", true)
                .is_some_and(|w| w.contains("insecureSkipVerify"))
        );
    }
}
