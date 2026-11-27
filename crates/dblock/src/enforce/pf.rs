//! pf firewall anchor (block-only rules):
//! - `<db_blocked>`: IPs of dedicated-IP social domains while blocked.
//! - DoH endpoints on 443/853 and DNS-over-TLS everywhere.
//! - DNS guard (only while our listener runs): the system resolver
//!   (`_mdnsresponder`) may only send DNS to `<db_dns_allow>` (loopback plus
//!   domain-scoped resolvers such as VPN split-DNS), so pointing a network
//!   service at another server doesn't bypass the filter.

use super::System;
use std::net::IpAddr;
use std::path::Path;

pub const ANCHOR: &str = "com.apple/distractionblock";
pub const TABLE: &str = "db_blocked";
pub const DNS_ALLOW: &str = "db_dns_allow";

const DOH_IPS: &str = "1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 \
208.67.222.222 208.67.220.220 94.140.14.14 94.140.15.15 \
2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 \
2001:4860:4860::8844 2620:fe::fe 2620:fe::9 2620:119:35::35 2620:119:53::53 \
2a10:50c0::ad1:ff 2a10:50c0::ad2:ff";

pub fn rules(dns_guard: bool) -> String {
    let mut r = format!(
        "table <{TABLE}> persist\n\
         table <{DNS_ALLOW}> persist {{ 127.0.0.1 ::1 }}\n\
         block drop out quick to <{TABLE}>\n\
         block drop out quick proto {{ tcp udp }} to {{ {DOH_IPS} }} port {{ 443 853 }}\n\
         block drop out quick proto tcp to any port 853\n"
    );
    if dns_guard {
        r.push_str(&format!(
            "block return out quick proto {{ udp tcp }} to ! <{DNS_ALLOW}> port 53 user _mdnsresponder\n"
        ));
    }
    r
}

/// Result of loading the anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// pf enable token ("" if pf printed none).
    pub token: String,
    /// Whether the DNS guard rule is active.
    pub dns_guard: bool,
}

/// Loads the anchor (with the DNS guard if requested; without it if pf
/// rejects the rule) and enables pf.
pub fn load(sys: &dyn System, state_dir: &Path, dns_guard: bool) -> Option<Loaded> {
    let path = state_dir.join("pf.rules");
    let p = path.to_string_lossy();
    let mut guard = dns_guard;
    loop {
        sys.write_file(&path, rules(guard).as_bytes()).ok()?;
        if sys
            .exec("pfctl", &["-a", ANCHOR, "-f", &p])
            .is_some_and(|o| o.ok)
        {
            break;
        }
        if !guard {
            return None;
        }
        crate::log!("pfctl rechazó la regla de DNS; se carga sin ella");
        guard = false;
    }
    let out = sys.exec("pfctl", &["-E"])?;
    let text = format!("{}\n{}", out.stdout, out.stderr);
    let token = text
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("Token : ")
                .map(|t| t.trim().to_string())
        })
        .unwrap_or_default();
    Some(Loaded {
        token,
        dns_guard: guard,
    })
}

/// Flushes the anchor and releases the enable token.
pub fn unload(sys: &dyn System, token: Option<&str>) {
    sys.exec("pfctl", &["-a", ANCHOR, "-F", "all"]);
    if let Some(t) = token.filter(|t| !t.is_empty()) {
        sys.exec("pfctl", &["-X", t]);
    }
}

/// Adds / removes blocked IPs. Existing states to added IPs are killed: other
/// anchors (e.g. the Application Firewall or Internet Sharing) may have pass
/// rules that keep state, and packets matching a state skip our rules.
pub fn update_table(sys: &dyn System, added: &[IpAddr], removed: &[IpAddr]) {
    for (op, ips) in [("add", added), ("delete", removed)] {
        for chunk in ips.chunks(200) {
            let strs: Vec<String> = chunk.iter().map(IpAddr::to_string).collect();
            let mut args = vec!["-a", ANCHOR, "-t", TABLE, "-T", op];
            args.extend(strs.iter().map(String::as_str));
            sys.exec("pfctl", &args);
        }
    }
    for ip in added {
        let any = if ip.is_ipv4() { "0.0.0.0/0" } else { "::/0" };
        sys.exec("pfctl", &["-k", any, "-k", &ip.to_string()]);
    }
}

/// Replaces the resolvers the system resolver may use (loopback is implied).
pub fn set_dns_allow(sys: &dyn System, extra: &[IpAddr]) {
    let mut strs = vec!["127.0.0.1".to_string(), "::1".to_string()];
    strs.extend(extra.iter().map(IpAddr::to_string));
    let mut args = vec!["-a", ANCHOR, "-t", DNS_ALLOW, "-T", "replace"];
    args.extend(strs.iter().map(String::as_str));
    sys.exec("pfctl", &args);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::fake::Fake;

    #[test]
    fn rules_text() {
        let r = rules(false);
        assert!(r.contains("table <db_blocked> persist"));
        assert!(r.contains("table <db_dns_allow> persist { 127.0.0.1 ::1 }"));
        assert!(r.contains("port { 443 853 }"));
        assert!(!r.contains("port 53 "));
        assert!(rules(true).contains("to ! <db_dns_allow> port 53 user _mdnsresponder"));
    }

    #[test]
    fn load_with_guard_and_fallback() {
        let f = Fake::default();
        let l = load(&f, Path::new("/tmp/x"), true).unwrap();
        assert_eq!(
            l,
            Loaded {
                token: "424242".into(),
                dns_guard: true
            }
        );
        assert!(
            String::from_utf8_lossy(&f.files.lock().unwrap()["/tmp/x/pf.rules"])
                .contains("_mdnsresponder")
        );
        let f = Fake::default();
        assert!(!load(&f, Path::new("/tmp/x"), false).unwrap().dns_guard);
        let bad = Fake {
            fail_cmds: vec!["pfctl".into()],
            ..Default::default()
        };
        assert_eq!(load(&bad, Path::new("/tmp/x"), true), None);
        assert_eq!(
            bad.calls.lock().unwrap().len(),
            2,
            "tried with and without the guard"
        );
    }

    #[test]
    fn table_updates_kills_and_allow_list() {
        let f = Fake::default();
        let a: IpAddr = "1.2.3.4".parse().unwrap();
        let b: IpAddr = "2001:db8::1".parse().unwrap();
        update_table(&f, &[a, b], &[]);
        let c = f.calls.lock().unwrap().clone();
        assert!(c[0].ends_with("-t db_blocked -T add 1.2.3.4 2001:db8::1"));
        assert!(c.contains(&"pfctl -k 0.0.0.0/0 -k 1.2.3.4".to_string()));
        assert!(c.contains(&"pfctl -k ::/0 -k 2001:db8::1".to_string()));
        update_table(&f, &[], &[a]);
        assert!(f
            .calls
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .ends_with("-T delete 1.2.3.4"));
        set_dns_allow(&f, &["10.8.0.1".parse().unwrap()]);
        assert!(f
            .calls
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .ends_with("-t db_dns_allow -T replace 127.0.0.1 ::1 10.8.0.1"));
        unload(&f, Some("7"));
        assert!(f.calls.lock().unwrap().last().unwrap().ends_with("-X 7"));
        let n = f.calls.lock().unwrap().len();
        unload(&f, Some(""));
        assert_eq!(
            f.calls.lock().unwrap().len(),
            n + 1,
            "empty token not released"
        );
    }
}
