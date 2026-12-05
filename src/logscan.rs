//! Detect SSH brute-force attempts in an `auth.log` / `journalctl -u ssh` style log.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, PartialEq)]
pub struct IpStats {
    pub failures: u32,
    pub users: BTreeSet<String>,
}

#[derive(Debug, PartialEq)]
pub struct Finding {
    pub ip: String,
    pub failures: u32,
    pub users: Vec<String>,
}

/// Extract (user, ip) from a failed-login line, if it is one.
pub fn parse_line(line: &str) -> Option<(String, String)> {
    // "Failed password for root from 1.2.3.4 port 22 ssh2"
    // "Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
    // "Invalid user test from 1.2.3.4 port 22"
    let rest = if let Some(i) = line.find("Failed password for ") {
        &line[i + "Failed password for ".len()..]
    } else {
        let i = line.find("Invalid user ")?;
        &line[i + "Invalid user ".len()..]
    };
    let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
    let (user, after) = rest.split_once(" from ")?;
    let ip = after.split_whitespace().next()?;
    if !looks_like_ip(ip) || user.trim().is_empty() {
        return None;
    }
    Some((user.trim().to_string(), ip.to_string()))
}

fn looks_like_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

pub fn scan(log: &str) -> BTreeMap<String, IpStats> {
    let mut map: BTreeMap<String, IpStats> = BTreeMap::new();
    for line in log.lines() {
        if let Some((user, ip)) = parse_line(line) {
            let st = map.entry(ip).or_default();
            st.failures += 1;
            st.users.insert(user);
        }
    }
    map
}

/// IPs with at least `threshold` failures, worst first.
pub fn findings(stats: &BTreeMap<String, IpStats>, threshold: u32) -> Vec<Finding> {
    let mut v: Vec<Finding> = stats
        .iter()
        .filter(|(_, s)| s.failures >= threshold)
        .map(|(ip, s)| Finding {
            ip: ip.clone(),
            failures: s.failures,
            users: s.users.iter().cloned().collect(),
        })
        .collect();
    v.sort_by(|a, b| b.failures.cmp(&a.failures).then(a.ip.cmp(&b.ip)));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
Dec  5 10:00:01 host sshd[1]: Failed password for root from 203.0.113.9 port 40001 ssh2
Dec  5 10:00:03 host sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 40002 ssh2
Dec  5 10:00:05 host sshd[1]: Invalid user test from 203.0.113.9 port 40003
Dec  5 10:01:00 host sshd[2]: Failed password for bob from 198.51.100.7 port 5000 ssh2
Dec  5 10:02:00 host sshd[3]: Accepted password for alice from 192.0.2.1 port 22 ssh2
Dec  5 10:03:00 host sshd[4]: Failed password for root from 2001:db8::1 port 22 ssh2
random noise line
";

    #[test]
    fn parses_variants() {
        assert_eq!(
            parse_line("x: Failed password for root from 1.2.3.4 port 22 ssh2"),
            Some(("root".into(), "1.2.3.4".into()))
        );
        assert_eq!(
            parse_line("x: Failed password for invalid user admin from 1.2.3.4 port 22"),
            Some(("admin".into(), "1.2.3.4".into()))
        );
        assert_eq!(
            parse_line("x: Invalid user test from 5.6.7.8 port 1"),
            Some(("test".into(), "5.6.7.8".into()))
        );
    }

    #[test]
    fn ignores_success_and_noise() {
        assert_eq!(
            parse_line("Accepted password for alice from 1.1.1.1 port 22"),
            None
        );
        assert_eq!(parse_line("hello"), None);
        assert_eq!(
            parse_line("Failed password for root from not-an-ip port 22"),
            None
        );
    }

    #[test]
    fn counts_and_ranks() {
        let stats = scan(SAMPLE);
        assert_eq!(stats["203.0.113.9"].failures, 3);
        assert_eq!(stats["2001:db8::1"].failures, 1);
        let f = findings(&stats, 2);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].ip, "203.0.113.9");
        assert_eq!(f[0].users, vec!["admin", "root", "test"]);
        assert_eq!(findings(&stats, 1).len(), 3);
    }
}
