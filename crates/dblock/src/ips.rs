//! IP addresses seen in DNS answers for social domains (pure bookkeeping).
//!
//! - Dedicated-IP domains: their IPs stay in the permanent pf table while the
//!   domain is blocked (also blocks hard-coded IPs and open sessions).
//! - Every social domain: IPs seen in the last `CUT_LOOKBACK_SECS` are cut for
//!   `CUT_SECS` when the domain becomes blocked, so open connections drop.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

pub const MAX_IPS: usize = 20_000;
pub const CUT_LOOKBACK_SECS: i64 = 600;
pub const CUT_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    domain: String,
    dedicated: bool,
    last_seen: i64,
}

#[derive(Debug, Clone, Default)]
pub struct SeenIps {
    map: HashMap<IpAddr, Seen>,
}

impl SeenIps {
    /// Records answer IPs for catalog `domain` (ignores 0.0.0.0/::/loopback).
    pub fn record(&mut self, domain: &str, dedicated: bool, ips: &[IpAddr], now: i64) {
        for ip in ips {
            if ip.is_unspecified() || ip.is_loopback() {
                continue;
            }
            if self.map.len() >= MAX_IPS && !self.map.contains_key(ip) {
                continue;
            }
            self.map.insert(
                *ip,
                Seen {
                    domain: domain.to_string(),
                    dedicated,
                    last_seen: now,
                },
            );
        }
    }

    /// Permanent table: dedicated-IP addresses of blocked domains.
    pub fn blocked_ips(&self, blocked: &BTreeSet<String>) -> BTreeSet<IpAddr> {
        self.map
            .iter()
            .filter(|(_, s)| s.dedicated && blocked.contains(&s.domain))
            .map(|(ip, _)| *ip)
            .collect()
    }

    /// Transient cut: shared-IP addresses recently seen for newly blocked domains.
    pub fn cut_candidates(&self, newly_blocked: &BTreeSet<String>, now: i64) -> Vec<IpAddr> {
        let mut v: Vec<IpAddr> = self
            .map
            .iter()
            .filter(|(_, s)| {
                !s.dedicated
                    && newly_blocked.contains(&s.domain)
                    && now - s.last_seen <= CUT_LOOKBACK_SECS
            })
            .map(|(ip, _)| *ip)
            .collect();
        v.sort();
        v
    }

    /// Day rollover: forget everything except what keeps a blocked domain blocked.
    pub fn prune(&mut self, blocked: &BTreeSet<String>) {
        self.map
            .retain(|_, s| s.dedicated && blocked.contains(&s.domain));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn records_and_filters_special_addresses() {
        let mut s = SeenIps::default();
        s.record(
            "fbcdn.net",
            true,
            &[ip("1.2.3.4"), ip("0.0.0.0"), ip("::"), ip("127.0.0.1")],
            0,
        );
        assert_eq!(s.len(), 1);
        assert_eq!(s.blocked_ips(&set(&["fbcdn.net"])), [ip("1.2.3.4")].into());
        assert!(s.blocked_ips(&set(&["x.com"])).is_empty());
    }

    #[test]
    fn cap_keeps_known_entries_updatable() {
        let mut s = SeenIps::default();
        for i in 0..MAX_IPS as u32 {
            s.record(
                "a.com",
                false,
                &[IpAddr::from((0x0b00_0000 + i).to_be_bytes())],
                0,
            );
        }
        assert_eq!(s.len(), MAX_IPS);
        s.record("a.com", false, &[ip("250.0.0.1")], 0);
        assert_eq!(s.len(), MAX_IPS);
        s.record(
            "b.com",
            true,
            &[IpAddr::from(0x0b00_0005u32.to_be_bytes())],
            1,
        );
        assert_eq!(s.blocked_ips(&set(&["b.com"])).len(), 1);
    }

    #[test]
    fn cut_only_recent_shared_ips_of_newly_blocked() {
        let mut s = SeenIps::default();
        s.record("reddit.com", false, &[ip("10.0.0.1")], 1000);
        s.record(
            "reddit.com",
            false,
            &[ip("10.0.0.2")],
            1000 - CUT_LOOKBACK_SECS - 1,
        );
        s.record("youtube.com", false, &[ip("10.0.0.3")], 1000);
        s.record("x.com", true, &[ip("10.0.0.4")], 1000);
        let c = s.cut_candidates(&set(&["reddit.com", "x.com"]), 1000);
        assert_eq!(c, vec![ip("10.0.0.1")]);
        let c = s.cut_candidates(&set(&["reddit.com"]), 1000 + CUT_LOOKBACK_SECS);
        assert_eq!(c, vec![ip("10.0.0.1")]);
    }

    #[test]
    fn prune_keeps_only_blocking_entries() {
        let mut s = SeenIps::default();
        s.record("x.com", true, &[ip("10.0.0.4")], 0);
        s.record("t.co", true, &[ip("10.0.0.5")], 0);
        s.record("reddit.com", false, &[ip("10.0.0.1")], 0);
        s.prune(&set(&["x.com", "reddit.com"]));
        assert_eq!(s.len(), 1);
        assert_eq!(s.blocked_ips(&set(&["x.com"])), [ip("10.0.0.4")].into());
    }
}
