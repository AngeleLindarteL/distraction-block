//! pf firewall anchor: blocks recorded social IPs, DoH/DoT endpoints and
//! direct DNS that bypasses the local resolver. Block-only rules.

use super::System;
use std::net::IpAddr;
use std::path::Path;

pub const ANCHOR: &str = "com.apple/distractionblock";
pub const TABLE: &str = "db_blocked";

const DOH_IPS: &str = "1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 \
208.67.222.222 208.67.220.220 94.140.14.14 94.140.15.15 \
2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 \
2001:4860:4860::8844 2620:fe::fe 2620:fe::9 2620:119:35::35 2620:119:53::53 \
2a10:50c0::ad1:ff 2a10:50c0::ad2:ff";

pub fn rules(with_dns_rule: bool) -> String {
    let mut r = format!(
        "table <{TABLE}> persist\n\
         block drop out quick to <{TABLE}>\n\
         block drop out quick proto {{ tcp udp }} to {{ {DOH_IPS} }} port {{ 443 853 }}\n\
         block drop out quick proto tcp to any port 853\n"
    );
    if with_dns_rule {
        r.push_str(
            "block drop out quick inet proto { tcp udp } to ! 127.0.0.1 port 53 user != 0\n",
        );
        r.push_str("block drop out quick inet6 proto { tcp udp } to ! ::1 port 53 user != 0\n");
    }
    r
}

/// Loads the anchor (retrying without the port-53 rule if pf rejects it) and
/// enables pf. Returns the enable token on success (`Some("")` if pf gave none).
pub fn load(sys: &dyn System, state_dir: &Path) -> Option<String> {
    let path = state_dir.join("pf.rules");
    let p = path.to_string_lossy().into_owned();
    let mut loaded = false;
    for with_dns_rule in [true, false] {
        if sys
            .write_file(&path, rules(with_dns_rule).as_bytes())
            .is_err()
        {
            return None;
        }
        if sys
            .exec("pfctl", &["-a", ANCHOR, "-f", &p])
            .is_some_and(|o| o.ok)
        {
            loaded = true;
            break;
        }
        crate::log!("pfctl rechazó las reglas (regla de puerto 53: {with_dns_rule})");
    }
    if !loaded {
        return None;
    }
    let out = sys.exec("pfctl", &["-E"])?;
    let text = format!("{}\n{}", out.stdout, out.stderr);
    Some(
        text.lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("Token : ")
                    .map(|t| t.trim().to_string())
            })
            .unwrap_or_default(),
    )
}

/// Flushes the anchor and releases the enable token.
pub fn unload(sys: &dyn System, token: Option<&str>) {
    sys.exec("pfctl", &["-a", ANCHOR, "-F", "all"]);
    if let Some(t) = token.filter(|t| !t.is_empty()) {
        sys.exec("pfctl", &["-X", t]);
    }
}

/// Adds / removes table entries; kills existing states to newly blocked IPs.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::fake::Fake;

    #[test]
    fn rules_text() {
        assert!(rules(true).contains("port 53 user != 0"));
        assert!(!rules(false).contains("port 53 "));
        assert!(rules(false).contains("table <db_blocked> persist"));
    }

    #[test]
    fn falls_back_without_dns_rule_and_returns_token() {
        let f = Fake {
            reject_pf_containing: Some("port 53".into()),
            ..Default::default()
        };
        let tok = load(&f, Path::new("/tmp/x"));
        assert_eq!(tok.as_deref(), Some("424242"));
        let calls = f.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|c| c.contains("-f")).count(), 2);
    }

    #[test]
    fn table_updates_and_kills() {
        let f = Fake::default();
        let a: IpAddr = "1.2.3.4".parse().unwrap();
        let b: IpAddr = "2001:db8::1".parse().unwrap();
        update_table(&f, &[a, b], &[]);
        let c = f.calls.lock().unwrap().clone();
        assert!(c[0].ends_with("-T add 1.2.3.4 2001:db8::1"));
        assert!(c.contains(&"pfctl -k 0.0.0.0/0 -k 1.2.3.4".to_string()));
        assert!(c.contains(&"pfctl -k ::/0 -k 2001:db8::1".to_string()));
        unload(&f, Some("7"));
        assert!(f.calls.lock().unwrap().last().unwrap().ends_with("-X 7"));
    }
}
