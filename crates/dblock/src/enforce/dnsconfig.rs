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

/// Resolvers from `scutil --dns`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolvers {
    /// Resolvers without a domain on a normal interface: what lookups use.
    pub default: Vec<IpAddr>,
    /// Resolvers without a domain on a tunnel interface (full-tunnel VPN).
    pub tunnel: Vec<IpAddr>,
    /// Domain-scoped resolvers (e.g. VPN split-DNS), excluding mDNS.
    pub supplemental: Vec<IpAddr>,
}

/// VPN tunnel interfaces.
pub fn is_tunnel(iface: &str) -> bool {
    ["utun", "ipsec", "ppp"]
        .iter()
        .any(|p| iface.starts_with(p))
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
    let main = out
        .split("DNS configuration (for scoped queries)")
        .next()
        .unwrap_or("");
    for block in main.split("resolver #").skip(1) {
        let field = |name: &'static str| scutil_field(block, name);
        if field("options").any(|v| v.contains("mdns")) {
            continue;
        }
        let ips = field("nameserver").filter_map(|v| v.parse::<IpAddr>().ok());
        if field("domain").next().is_some() {
            r.supplemental.extend(ips);
        } else if interface_of(block).is_some_and(|i| is_tunnel(&i)) {
            r.tunnel.extend(ips);
        } else {
            r.default.extend(ips);
        }
    }
    r
}

/// Interface name from an `if_index : 18 (utun3)` line.
fn interface_of(block: &str) -> Option<String> {
    let v = scutil_field(block, "if_index").next()?;
    let name = v.split_once('(')?.1.trim_end_matches(')');
    Some(name.to_string())
}

/// Restores the recorded originals and clears the backup.
pub fn restore(sys: &dyn System, backup: &mut DnsBackup) {
    for (svc, servers) in &backup.originals {
        set_dns(sys, svc, servers);
    }
    *backup = DnsBackup::default();
}

/// What the network itself offers, for forwarding and for the pf allow-list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    /// Where we forward: original manual servers of the primary service, the
    /// network's servers, then fixed fallbacks. Never loopback.
    pub upstreams: Vec<SocketAddr>,
    /// The primary interface's own DNS servers: DHCP (IPv4) and RDNSS (IPv6,
    /// from the scoped `scutil --dns` section). The captive-portal assistant
    /// queries these directly.
    pub network_dns: Vec<IpAddr>,
}

pub fn discover(sys: &dyn System, backup: &DnsBackup) -> Discovery {
    let iface = primary_interface(sys);
    let manual: Vec<String> = iface
        .as_deref()
        .and_then(|i| service_for_interface(sys, i))
        .and_then(|svc| backup.originals.get(&svc).cloned())
        .unwrap_or_default();
    let mut network = network_dns(sys);
    network.retain(|ip| !ip.is_loopback());
    let mut seen = BTreeSet::new();
    let upstreams = manual
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .chain(network.iter().copied())
        .chain(
            FALLBACK_UPSTREAMS
                .iter()
                .filter_map(|s| s.parse::<IpAddr>().ok()),
        )
        .filter(|ip| !ip.is_loopback() && seen.insert(*ip))
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    Discovery {
        upstreams,
        network_dns: network,
    }
}

fn primary_interface(sys: &dyn System) -> Option<String> {
    route_interface(sys, "default")
}

/// Interface `route -n get <dest>` would use (IPv6 literals need `-inet6`).
fn route_interface(sys: &dyn System, dest: &str) -> Option<String> {
    let args: &[&str] = if dest.contains(':') {
        &["-n", "get", "-inet6", dest]
    } else {
        &["-n", "get", dest]
    };
    let r = sys.query("route", args)?;
    r.stdout.lines().find_map(|l| {
        l.trim()
            .strip_prefix("interface:")
            .map(|s| s.trim().to_string())
    })
}

/// Tunnel resolvers that really are reached through a tunnel (a "split"
/// WireGuard tunnel can claim 8.8.8.8 while routing it out of en0).
pub fn tunnel_routed(sys: &dyn System, ips: &[IpAddr]) -> Vec<IpAddr> {
    ips.iter()
        .copied()
        .filter(|ip| route_interface(sys, &ip.to_string()).is_some_and(|i| is_tunnel(&i)))
        .collect()
}

/// Reads a key from the configd dynamic store (`scutil` takes commands on
/// stdin). Keys are restricted to safe characters.
fn store_show(sys: &dyn System, key: &str) -> Option<String> {
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/:-".contains(c))
    {
        return None;
    }
    let cmd = format!("echo 'show {key}' | /usr/sbin/scutil");
    sys.query("/bin/sh", &["-c", &cmd])
        .filter(|o| o.ok)
        .map(|o| o.stdout)
}

/// The primary network's own DNS servers (DHCP for IPv4, RDNSS for IPv6) from
/// `State:/Network/Service/<primary>/DNS`. Unlike `scutil --dns`, this key
/// keeps the network's servers even while we override the service's DNS
/// (the manual override lives under `Setup:`).
pub fn network_dns(sys: &dyn System) -> Vec<IpAddr> {
    let service = ["IPv4", "IPv6"].iter().find_map(|f| {
        let out = store_show(sys, &format!("State:/Network/Global/{f}"))?;
        store_field(&out, "PrimaryService")
    });
    service
        .and_then(|id| store_show(sys, &format!("State:/Network/Service/{id}/DNS")))
        .map(|out| parse_server_addresses(&out))
        .unwrap_or_default()
}

/// `Name : value` from a `scutil` `show` dictionary.
fn store_field(out: &str, name: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let (k, v) = l.split_once(" : ")?;
        (k.trim() == name).then(|| v.trim().to_string())
    })
}

/// Addresses listed as `N : <ip>` (the `ServerAddresses` array).
pub fn parse_server_addresses(out: &str) -> Vec<IpAddr> {
    out.lines()
        .filter_map(|l| l.split_once(" : ")?.1.trim().parse::<IpAddr>().ok())
        .collect()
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

    const GLOBAL: &str = "<dictionary> {\n  PrimaryInterface : en0\n  PrimaryService : D3DB31F3-3BDF-4B56-9565-84BA63C4D93D\n  Router : 172.20.10.1\n}\n";
    const SERVICE_DNS: &str = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 192.168.1.1\n    1 : 2001:db8::53\n  }\n}\n";

    fn show(key: &str) -> String {
        format!("/bin/sh -c echo 'show {key}' | /usr/sbin/scutil")
    }

    #[test]
    fn discovery_from_primary_service_network_then_fallbacks() {
        let mut f = Fake::default();
        f.canned
            .insert("route -n get default".into(), "  interface: en0\n".into());
        f.canned
            .insert("networksetup -listnetworkserviceorder".into(), ORDER.into());
        f.canned
            .insert(show("State:/Network/Global/IPv4"), GLOBAL.into());
        f.canned.insert(
            show("State:/Network/Service/D3DB31F3-3BDF-4B56-9565-84BA63C4D93D/DNS"),
            SERVICE_DNS.into(),
        );
        let mut b = DnsBackup::default();
        b.originals
            .insert("Wi-Fi".into(), vec!["10.0.0.53".into(), "127.0.0.1".into()]);
        b.originals
            .insert("Ethernet".into(), vec!["172.16.0.1".into()]);
        let d = discover(&f, &b);
        let ips: Vec<String> = d.upstreams.iter().map(|a| a.ip().to_string()).collect();
        assert_eq!(
            ips,
            vec![
                "10.0.0.53",
                "192.168.1.1",
                "2001:db8::53",
                "1.1.1.1",
                "9.9.9.9"
            ]
        );
        assert_eq!(
            d.network_dns,
            vec![
                "192.168.1.1".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse().unwrap()
            ]
        );
        // Duplicates collapse; nothing known → only fallbacks.
        b.originals
            .insert("Wi-Fi".into(), vec!["192.168.1.1".into(), "1.1.1.1".into()]);
        assert_eq!(discover(&f, &b).upstreams.len(), 4);
        let none = discover(&Fake::default(), &b);
        assert_eq!(none.upstreams.len(), 2);
        assert!(none.network_dns.is_empty());
        // IPv6-only network: the primary service comes from the IPv6 key.
        let mut v6 = Fake::default();
        v6.canned
            .insert(show("State:/Network/Global/IPv6"), GLOBAL.into());
        v6.canned.insert(
            show("State:/Network/Service/D3DB31F3-3BDF-4B56-9565-84BA63C4D93D/DNS"),
            "  ServerAddresses : <array> {\n    0 : 127.0.0.1\n    1 : 2001:db8::53\n  }\n".into(),
        );
        assert_eq!(
            discover(&v6, &b).network_dns,
            vec!["2001:db8::53".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn store_parsing_and_key_safety() {
        assert_eq!(
            store_field(GLOBAL, "PrimaryService").as_deref(),
            Some("D3DB31F3-3BDF-4B56-9565-84BA63C4D93D")
        );
        assert_eq!(store_field(GLOBAL, "Nope"), None);
        assert_eq!(parse_server_addresses(SERVICE_DNS).len(), 2);
        let mut f = Fake::default();
        f.canned
            .insert(show("State:/x'; rm -rf /"), "0 : 1.1.1.1\n".into());
        assert_eq!(store_show(&f, "State:/x'; rm -rf /"), None);
        f.canned.insert(show("State:/ok"), "x".into());
        assert_eq!(store_show(&f, "State:/ok").as_deref(), Some("x"));
        f.fail_cmds = vec!["/bin/sh".into()];
        assert_eq!(store_show(&f, "State:/ok"), None);
    }

    #[test]
    fn tunnel_resolvers_must_route_through_a_tunnel() {
        let mut f = Fake::default();
        f.canned.insert(
            "route -n get 10.9.0.1".into(),
            "   route to: 10.9.0.1\n  interface: utun4\n".into(),
        );
        f.canned
            .insert("route -n get 8.8.8.8".into(), "  interface: en0\n".into());
        f.canned.insert(
            "route -n get -inet6 fd00::53".into(),
            "  interface: utun4\n".into(),
        );
        let ips: Vec<IpAddr> = vec![
            "10.9.0.1".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            "9.9.9.9".parse().unwrap(),
            "fd00::53".parse().unwrap(),
        ];
        assert_eq!(tunnel_routed(&f, &ips), vec![ips[0], ips[3]]);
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
        // A full-tunnel VPN's resolver is a tunnel resolver, not a bypass.
        let vpn = SCUTIL.replacen(
            "nameserver[0] : 127.0.0.1\n",
            "nameserver[0] : 10.9.0.1\n  if_index : 20 (utun4)\n",
            1,
        );
        let r = parse_scutil_dns(&vpn);
        assert_eq!(r.tunnel, vec!["10.9.0.1".parse::<IpAddr>().unwrap()]);
        assert!(r.default.is_empty() && !r.bypassed());
        assert!(is_tunnel("ipsec0") && is_tunnel("ppp0") && !is_tunnel("en0"));
        let no_paren = "resolver #1\n  nameserver[0] : 8.8.8.8\n  if_index : 6\n";
        assert_eq!(parse_scutil_dns(no_paren).default.len(), 1);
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
