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
/// Returns whether every change succeeded and whether anything changed.
pub fn assert_override(
    sys: &dyn System,
    backup: &mut DnsBackup,
    mut persist: impl FnMut(&DnsBackup),
) -> Outcome {
    let mut res = Outcome {
        ok: true,
        changed: false,
    };
    let Some(list) = sys.query("networksetup", &["-listallnetworkservices"]) else {
        return res;
    };
    for svc in parse_services(&list.stdout) {
        let Some(out) = sys.query("networksetup", &["-getdnsservers", &svc]) else {
            continue;
        };
        let current = parse_dns_servers(&out.stdout);
        let pointed_at_us = current == [LOOPBACK_DNS];
        if pointed_at_us && !backup.originals.contains_key(&svc) {
            // Not set by us (or state was lost): leave it alone.
            continue;
        }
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
        if !pointed_at_us {
            if set_dns(sys, &svc, &[LOOPBACK_DNS.to_string()]) {
                crate::log!("DNS de «{svc}» → 127.0.0.1");
                res.changed = true;
            } else {
                res.ok = false;
            }
        }
    }
    res
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub ok: bool,
    pub changed: bool,
}

/// After an uninstall with lost state: a service left at exactly 127.0.0.1
/// would have no internet, so it goes back to automatic. (Only for
/// `dblockd --restore`; the running daemon never resets what it didn't set.)
pub fn reset_orphans(sys: &dyn System) {
    let Some(list) = sys.query("networksetup", &["-listallnetworkservices"]) else {
        return;
    };
    for svc in parse_services(&list.stdout) {
        let current = sys
            .query("networksetup", &["-getdnsservers", &svc])
            .map(|o| parse_dns_servers(&o.stdout));
        if current.is_some_and(|c| c == [LOOPBACK_DNS]) {
            set_dns(sys, &svc, &[]);
        }
    }
}

/// Resolvers from `scutil --dns` (the main section, not the scoped one).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolvers {
    /// Resolvers without a domain: what normal lookups use.
    pub default: Vec<IpAddr>,
    /// Domain-scoped resolvers (e.g. VPN split-DNS), excluding mDNS.
    pub supplemental: Vec<IpAddr>,
}

impl Resolvers {
    /// True when normal lookups would reach something other than us.
    pub fn bypassed(&self) -> bool {
        self.default.iter().any(|ip| !ip.is_loopback())
    }
}

fn scutil_field<'a>(block: &'a str, name: &'static str) -> impl Iterator<Item = String> + 'a {
    block.lines().filter_map(move |l| {
        let (k, v) = l.split_once(':')?;
        k.trim().starts_with(name).then(|| v.trim().to_string())
    })
}

pub fn parse_scutil_dns(out: &str) -> Resolvers {
    let mut r = Resolvers::default();
    for block in out
        .split("DNS configuration (for scoped queries)")
        .next()
        .unwrap_or("")
        .split("resolver #")
        .skip(1)
    {
        let field = |name: &'static str| scutil_field(block, name);
        if field("options").any(|v| v.contains("mdns")) {
            continue;
        }
        let ips = field("nameserver").filter_map(|v| v.parse::<IpAddr>().ok());
        if field("domain").next().is_some() {
            r.supplemental.extend(ips);
        } else {
            r.default.extend(ips);
        }
    }
    r
}

/// Restores the recorded originals and clears the backup.
pub fn restore(sys: &dyn System, backup: &mut DnsBackup) {
    for (svc, servers) in &backup.originals {
        set_dns(sys, svc, servers);
    }
    *backup = DnsBackup::default();
}

/// Upstream servers, captured from the primary network service: its original
/// manual servers (saved before we overrode it), then the DHCP-provided
/// servers of the primary interface, then fixed fallbacks. Never loopback.
pub fn discover_upstreams(sys: &dyn System, backup: &DnsBackup) -> Vec<SocketAddr> {
    let iface = primary_interface(sys);
    let mut list: Vec<String> = iface
        .as_deref()
        .and_then(|i| service_for_interface(sys, i))
        .and_then(|svc| backup.originals.get(&svc).cloned())
        .unwrap_or_default();
    if let Some(i) = &iface {
        if let Some(o) = sys.query("ipconfig", &["getoption", i, "domain_name_server"]) {
            list.extend(o.stdout.split_whitespace().map(String::from));
        }
    }
    list.extend(FALLBACK_UPSTREAMS.iter().map(|s| s.to_string()));
    let mut seen = BTreeSet::new();
    list.into_iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && seen.insert(*ip))
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

fn primary_interface(sys: &dyn System) -> Option<String> {
    let r = sys.query("route", &["-n", "get", "default"])?;
    r.stdout.lines().find_map(|l| {
        l.trim()
            .strip_prefix("interface:")
            .map(|s| s.trim().to_string())
    })
}

fn service_for_interface(sys: &dyn System, iface: &str) -> Option<String> {
    let out = sys.query("networksetup", &["-listnetworkserviceorder"])?;
    parse_service_order(&out.stdout, iface)
}

/// Finds the service name for `iface` in `networksetup -listnetworkserviceorder`.
pub fn parse_service_order(out: &str, iface: &str) -> Option<String> {
    let needle = format!("Device: {iface})");
    let mut name = None;
    for line in out.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix('(').and_then(|l| l.split_once(") ")) {
            if rest.0.chars().all(|c| c.is_ascii_digit() || c == '*') {
                name = Some(rest.1.trim_start_matches('*').to_string());
                continue;
            }
        }
        if line.contains(&needle) {
            return name;
        }
    }
    None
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
        let f = fake(&[("Wi-Fi", &[]), ("Ethernet", &["8.8.8.8", "127.0.0.1"])]);
        let mut b = DnsBackup::default();
        let mut persisted = 0;
        assert_eq!(
            assert_override(&f, &mut b, |_| persisted += 1),
            Outcome {
                ok: true,
                changed: true
            }
        );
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
        assert!(!assert_override(&f, &mut b, |_| {}).changed);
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

    const ORDER: &str = "An asterisk (*) denotes that a network service is disabled.\n\
(1) Ethernet\n(Hardware Port: Ethernet, Device: en1)\n\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n";

    #[test]
    fn service_order_parsing() {
        assert_eq!(parse_service_order(ORDER, "en0").as_deref(), Some("Wi-Fi"));
        assert_eq!(
            parse_service_order(ORDER, "en1").as_deref(),
            Some("Ethernet")
        );
        assert_eq!(parse_service_order(ORDER, "en9"), None);
        let disabled = "(*) Thunderbolt\n(Hardware Port: TB, Device: bridge0)\n";
        assert_eq!(
            parse_service_order(disabled, "bridge0").as_deref(),
            Some("Thunderbolt")
        );
        assert_eq!(
            parse_service_order("(1) X\n(Hardware Port: X, Device: en10)\n", "en1"),
            None
        );
    }

    #[test]
    fn upstreams_from_primary_service_then_dhcp_then_fallbacks() {
        let mut f = Fake::default();
        f.canned
            .insert("route -n get default".into(), "  interface: en0\n".into());
        f.canned
            .insert("networksetup -listnetworkserviceorder".into(), ORDER.into());
        f.canned.insert(
            "ipconfig getoption en0 domain_name_server".into(),
            "192.168.1.1\n".into(),
        );
        let mut b = DnsBackup::default();
        b.originals
            .insert("Wi-Fi".into(), vec!["10.0.0.53".into(), "127.0.0.1".into()]);
        b.originals
            .insert("Ethernet".into(), vec!["172.16.0.1".into()]);
        let ips: Vec<String> = discover_upstreams(&f, &b)
            .iter()
            .map(|a| a.ip().to_string())
            .collect();
        assert_eq!(ips, vec!["10.0.0.53", "192.168.1.1", "1.1.1.1", "9.9.9.9"]);
        // Duplicates collapse; nothing known → only fallbacks.
        b.originals
            .insert("Wi-Fi".into(), vec!["192.168.1.1".into(), "1.1.1.1".into()]);
        let ips: Vec<String> = discover_upstreams(&f, &b)
            .iter()
            .map(|a| a.ip().to_string())
            .collect();
        assert_eq!(ips, vec!["192.168.1.1", "1.1.1.1", "9.9.9.9"]);
        assert_eq!(discover_upstreams(&Fake::default(), &b).len(), 2);
    }

    const SCUTIL: &str = "DNS configuration\n\nresolver #1\n  search domain[0] : lan\n  nameserver[0] : 127.0.0.1\n  flags    : Request A records\n\nresolver #2\n  domain   : corp.example\n  nameserver[0] : 10.8.0.1\n  nameserver[1] : 10.8.0.2\n\nresolver #3\n  domain   : local\n  options  : mdns\n  timeout  : 5\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 192.168.1.1\n  if_index : 6 (en0)\n";

    #[test]
    fn scutil_parsing() {
        let r = parse_scutil_dns(SCUTIL);
        assert_eq!(r.default, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(r.supplemental.len(), 2);
        assert!(!r.bypassed());
        let bypass = SCUTIL.replacen("127.0.0.1", "8.8.8.8", 1);
        assert!(parse_scutil_dns(&bypass).bypassed());
        assert_eq!(parse_scutil_dns(""), Resolvers::default());
    }

    #[test]
    fn reset_orphans_only_touches_loopback_services() {
        let f = fake(&[
            ("Wi-Fi", &["127.0.0.1"]),
            ("Ethernet", &["8.8.8.8"]),
            ("USB", &["127.0.0.1", "1.1.1.1"]),
        ]);
        reset_orphans(&f);
        assert!(f.dns.lock().unwrap()["Wi-Fi"].is_empty());
        assert_eq!(f.dns.lock().unwrap()["Ethernet"], vec!["8.8.8.8"]);
        assert_eq!(f.dns.lock().unwrap()["USB"].len(), 2);
        reset_orphans(&Fake::default());
    }

    #[test]
    fn failed_set_is_reported() {
        let mut f = fake(&[("Wi-Fi", &["1.1.1.1"])]);
        f.fail_cmds = vec!["networksetup".into()];
        assert!(!assert_override(&f, &mut DnsBackup::default(), |_| {}).ok);
    }

    #[test]
    fn loopback_service_without_backup_is_left_alone() {
        let f = fake(&[("Wi-Fi", &["127.0.0.1"])]);
        let mut b = DnsBackup::default();
        assert_override(&f, &mut b, |_| {});
        assert!(b.originals.is_empty());
        assert!(f.calls.lock().unwrap().is_empty());
    }
}
