//! IPs seen in DNS answers for dedicated-IP social domains (pure bookkeeping).
//! While such a domain is blocked its IPs stay in the pf table, which also
//! blocks hard-coded IPs and sessions that were already open.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

pub const MAX_IPS: usize = 20_000;

#[derive(Debug, Clone, Default)]
pub struct SeenIps {
    /// ip -> catalog domain.
    map: HashMap<IpAddr, String>,
}

impl SeenIps {
    /// Records answer IPs for catalog `domain` (ignores 0.0.0.0/::/loopback).
    pub fn record(&mut self, domain: &str, ips: &[IpAddr]) {
        for ip in ips {
            if ip.is_unspecified() || ip.is_loopback() {
                continue;
            }
            if self.map.len() >= MAX_IPS && !self.map.contains_key(ip) {
                continue;
            }
            self.map.insert(*ip, domain.to_string());
        }
    }

    /// pf table contents: recorded IPs of blocked domains.
    pub fn blocked_ips(&self, blocked: &BTreeSet<String>) -> BTreeSet<IpAddr> {
        self.map
            .iter()
            .filter(|(_, d)| blocked.contains(*d))
            .map(|(ip, _)| *ip)
            .collect()
    }

    /// Day rollover: forget IPs that no longer keep anything blocked.
    pub fn prune(&mut self, blocked: &BTreeSet<String>) {
        self.map.retain(|_, d| blocked.contains(d));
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
            &[ip("1.2.3.4"), ip("0.0.0.0"), ip("::"), ip("127.0.0.1")],
        );
        assert_eq!(s.len(), 1);
        assert_eq!(s.blocked_ips(&set(&["fbcdn.net"])), [ip("1.2.3.4")].into());
        assert!(s.blocked_ips(&set(&["x.com"])).is_empty());
    }

    #[test]
    fn cap_keeps_known_entries_updatable() {
        let mut s = SeenIps::default();
        for i in 0..MAX_IPS as u32 {
            s.record("a.com", &[IpAddr::from((0x0b00_0000 + i).to_be_bytes())]);
        }
        assert_eq!(s.len(), MAX_IPS);
        s.record("a.com", &[ip("250.0.0.1")]);
        assert_eq!(s.len(), MAX_IPS);
        s.record("b.com", &[IpAddr::from(0x0b00_0005u32.to_be_bytes())]);
        assert_eq!(s.blocked_ips(&set(&["b.com"])).len(), 1);
    }

    #[test]
    fn prune_keeps_only_blocking_entries() {
        let mut s = SeenIps::default();
        s.record("x.com", &[ip("10.0.0.4")]);
        s.record("t.co", &[ip("10.0.0.5")]);
        s.prune(&set(&["x.com"]));
        assert_eq!(s.len(), 1);
        assert_eq!(s.blocked_ips(&set(&["x.com"])), [ip("10.0.0.4")].into());
    }
}
