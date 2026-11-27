//! System DNS settings: point every enabled network service at 127.0.0.1,
//! remember the originals (persisted, survives crashes) and restore them.

use super::System;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

pub const LOOPBACK_DNS: &str = "127.0.0.1";
pub const FALLBACK_UPSTREAMS: [&str; 2] = ["1.1.1.1", "9.9.9.9"];

/// Original DNS servers per service (empty = automatic / "Empty").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsBackup {
    pub originals: BTreeMap<String, Vec<String>>,
    /// True while DNS points at us; on startup it signals a crash.
    pub overridden: bool,
}

pub fn parse_services(out: &str) -> Vec<String> {
    out.lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(String::from)
        .collect()
}

pub fn parse_dns_servers(out: &str) -> Vec<String> {
    if out.contains("There aren't any DNS Servers") {
        return vec![];
    }
    out.lines()
        .map(str::trim)
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .map(String::from)
        .collect()
}

fn is_loopback(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok_and(|i| i.is_loopback())
}

fn set_dns(sys: &dyn System, service: &str, servers: &[String]) -> bool {
    let mut args = vec!["-setdnsservers", service];
    if servers.is_empty() {
        args.push("Empty");
    } else {
        args.extend(servers.iter().map(String::as_str));
    }
    sys.exec("networksetup", &args).is_some_and(|o| o.ok)
}

/// Points every enabled service at 127.0.0.1. Originals are recorded in
/// `backup` and handed to `persist` BEFORE the system is changed. Existing
/// originals are never overwritten (crash recovery). Safe to repeat.
pub fn assert_override(
    sys: &dyn System,
    backup: &mut DnsBackup,
    mut persist: impl FnMut(&DnsBackup),
) {
    let Some(list) = sys.query("networksetup", &["-listallnetworkservices"]) else {
        return;
    };
    for svc in parse_services(&list.stdout) {
        let Some(out) = sys.query("networksetup", &["-getdnsservers", &svc]) else {
            continue;
        };
        let current = parse_dns_servers(&out.stdout);
        let pointed_at_us = current == [LOOPBACK_DNS];
        if !backup.originals.contains_key(&svc) {
            let orig = current
                .iter()
                .filter(|s| !is_loopback(s))
                .cloned()
                .collect();
            backup.originals.insert(svc.clone(), orig);
        }
        if pointed_at_us && backup.overridden {
            continue;
        }
        backup.overridden = true;
        persist(backup);
        if !pointed_at_us && set_dns(sys, &svc, &[LOOPBACK_DNS.to_string()]) {
            crate::log!("DNS de «{svc}» → 127.0.0.1");
        }
    }
}

/// Restores the recorded originals and clears the backup.
pub fn restore(sys: &dyn System, backup: &mut DnsBackup) {
    for (svc, servers) in &backup.originals {
        set_dns(sys, svc, servers);
    }
    *backup = DnsBackup::default();
}

/// Upstream servers: original manual servers, else resolv.conf, else the
/// DHCP-provided server, plus fixed fallbacks. Never loopback.
pub fn discover_upstreams(
    sys: &dyn System,
    backup: &DnsBackup,
    resolv_conf: &str,
) -> Vec<SocketAddr> {
    let mut list: Vec<String> = backup.originals.values().flatten().cloned().collect();
    if list.is_empty() {
        list = resolv_conf
            .lines()
            .filter_map(|l| l.trim().strip_prefix("nameserver"))
            .map(|s| s.trim().to_string())
            .filter(|s| !is_loopback(s))
            .collect();
    }
    if list.is_empty() {
        list = dhcp_dns(sys);
    }
    list.extend(FALLBACK_UPSTREAMS.iter().map(|s| s.to_string()));
    let mut seen = BTreeSet::new();
    list.into_iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && seen.insert(*ip))
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

fn dhcp_dns(sys: &dyn System) -> Vec<String> {
    let Some(r) = sys.query("route", &["-n", "get", "default"]) else {
        return vec![];
    };
    let Some(iface) = r.stdout.lines().find_map(|l| {
        l.trim()
            .strip_prefix("interface:")
            .map(|s| s.trim().to_string())
    }) else {
        return vec![];
    };
    sys.query("ipconfig", &["getoption", &iface, "domain_name_server"])
        .map(|o| o.stdout.split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::fake::Fake;

    fn fake(services: &[(&str, &[&str])]) -> Fake {
        let f = Fake::default();
        for (s, v) in services {
            f.dns
                .lock()
                .unwrap()
                .insert(s.to_string(), v.iter().map(|x| x.to_string()).collect());
        }
        f
    }

    #[test]
    fn parsing() {
        let s = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\nThunderbolt Bridge\n";
        assert_eq!(parse_services(s), vec!["Wi-Fi", "Thunderbolt Bridge"]);
        assert!(parse_dns_servers("There aren't any DNS Servers set on Wi-Fi.\n").is_empty());
        assert_eq!(
            parse_dns_servers("1.1.1.1\n8.8.8.8\n"),
            vec!["1.1.1.1", "8.8.8.8"]
        );
    }

    #[test]
    fn override_saves_then_restores() {
        let f = fake(&[("Wi-Fi", &[]), ("Ethernet", &["8.8.8.8"])]);
        let mut b = DnsBackup::default();
        let mut persisted = 0;
        assert_override(&f, &mut b, |_| persisted += 1);
        assert!(persisted > 0);
        assert!(b.overridden);
        assert_eq!(f.dns.lock().unwrap()["Wi-Fi"], vec!["127.0.0.1"]);
        assert_eq!(b.originals["Ethernet"], vec!["8.8.8.8"]);
        restore(&f, &mut b);
        assert!(f.dns.lock().unwrap()["Wi-Fi"].is_empty());
        assert_eq!(f.dns.lock().unwrap()["Ethernet"], vec!["8.8.8.8"]);
        assert_eq!(b, DnsBackup::default());
    }

    #[test]
    fn reassert_does_not_touch_already_overridden() {
        let f = fake(&[("Wi-Fi", &["1.1.1.1"])]);
        let mut b = DnsBackup::default();
        assert_override(&f, &mut b, |_| {});
        let n = f.calls.lock().unwrap().len();
        assert_override(&f, &mut b, |_| {});
        assert_eq!(f.calls.lock().unwrap().len(), n);
        // User changes it back: re-asserted, original kept.
        f.dns
            .lock()
            .unwrap()
            .insert("Wi-Fi".into(), vec!["9.9.9.9".into()]);
        assert_override(&f, &mut b, |_| {});
        assert_eq!(f.dns.lock().unwrap()["Wi-Fi"], vec!["127.0.0.1"]);
        assert_eq!(b.originals["Wi-Fi"], vec!["1.1.1.1"]);
    }

    #[test]
    fn upstreams_prefer_originals_and_skip_loopback() {
        let f = Fake::default();
        let mut b = DnsBackup::default();
        b.originals.insert(
            "Wi-Fi".into(),
            vec!["192.168.1.1".into(), "127.0.0.1".into()],
        );
        b.originals.insert(
            "Ethernet".into(),
            vec!["192.168.1.1".into(), "1.1.1.1".into()],
        );
        let u = discover_upstreams(&f, &b, "nameserver 127.0.0.1\n");
        let ips: Vec<String> = u.iter().map(|a| a.ip().to_string()).collect();
        assert_eq!(ips, vec!["192.168.1.1", "1.1.1.1", "9.9.9.9"]);
        let u = discover_upstreams(
            &f,
            &DnsBackup::default(),
            "nameserver 127.0.0.1\nnameserver 10.0.0.1\n",
        );
        assert_eq!(u[0].ip().to_string(), "10.0.0.1");
        assert_eq!(u.len(), 3);
    }
}
