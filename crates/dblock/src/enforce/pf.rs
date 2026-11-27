//! pf firewall anchor (block-only rules):
//! - `<db_blocked>`: IPs of dedicated-IP social domains while blocked.
//! - `<db_cut>`: for ~60 s after a network becomes blocked, every IP recently
//!   seen for its domains (rejected) to cut connections that are already open.
//! - DoH endpoints on 443/853 and DNS-over-TLS everywhere.

use super::System;
use std::net::IpAddr;
use std::path::Path;

pub const ANCHOR: &str = "com.apple/distractionblock";
pub const TABLE: &str = "db_blocked";
pub const CUT_TABLE: &str = "db_cut";

const DOH_IPS: &str = "1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 \
208.67.222.222 208.67.220.220 94.140.14.14 94.140.15.15 \
2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 \
2001:4860:4860::8844 2620:fe::fe 2620:fe::9 2620:119:35::35 2620:119:53::53 \
2a10:50c0::ad1:ff 2a10:50c0::ad2:ff";

pub fn rules() -> String {
    format!(
        "table <{TABLE}> persist\n\
         table <{CUT_TABLE}> persist\n\
         block drop out quick to <{TABLE}>\n\
         block return out quick to <{CUT_TABLE}>\n\
         block drop out quick proto {{ tcp udp }} to {{ {DOH_IPS} }} port {{ 443 853 }}\n\
         block drop out quick proto tcp to any port 853\n"
    )
}

/// Loads the anchor and enables pf. Returns the enable token on success
/// (`Some("")` if pf printed none).
pub fn load(sys: &dyn System, state_dir: &Path) -> Option<String> {
    let path = state_dir.join("pf.rules");
    sys.write_file(&path, rules().as_bytes()).ok()?;
    let p = path.to_string_lossy();
    if !sys
        .exec("pfctl", &["-a", ANCHOR, "-f", &p])
        .is_some_and(|o| o.ok)
    {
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

/// Adds / removes entries of `table`; kills existing states to added IPs.
pub fn update_table(sys: &dyn System, table: &str, added: &[IpAddr], removed: &[IpAddr]) {
    for (op, ips) in [("add", added), ("delete", removed)] {
        for chunk in ips.chunks(200) {
            let strs: Vec<String> = chunk.iter().map(IpAddr::to_string).collect();
            let mut args = vec!["-a", ANCHOR, "-t", table, "-T", op];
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
        let r = rules();
        assert!(r.contains("table <db_blocked> persist"));
        assert!(r.contains("block return out quick to <db_cut>"));
        assert!(r.contains("port { 443 853 }"));
        assert!(!r.contains("port 53 "), "no port-53 rule: it breaks DNS");
    }

    #[test]
    fn load_returns_token_or_none_on_rejection() {
        let f = Fake::default();
        assert_eq!(load(&f, Path::new("/tmp/x")).as_deref(), Some("424242"));
        assert!(f.files.lock().unwrap().contains_key("/tmp/x/pf.rules"));
        let bad = Fake {
            fail_cmds: vec!["pfctl".into()],
            ..Default::default()
        };
        assert_eq!(load(&bad, Path::new("/tmp/x")), None);
    }

    #[test]
    fn table_updates_and_kills() {
        let f = Fake::default();
        let a: IpAddr = "1.2.3.4".parse().unwrap();
        let b: IpAddr = "2001:db8::1".parse().unwrap();
        update_table(&f, TABLE, &[a, b], &[]);
        let c = f.calls.lock().unwrap().clone();
        assert!(c[0].ends_with("-t db_blocked -T add 1.2.3.4 2001:db8::1"));
        assert!(c.contains(&"pfctl -k 0.0.0.0/0 -k 1.2.3.4".to_string()));
        assert!(c.contains(&"pfctl -k ::/0 -k 2001:db8::1".to_string()));
        update_table(&f, CUT_TABLE, &[], &[a]);
        assert!(f
            .calls
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .ends_with("-t db_cut -T delete 1.2.3.4"));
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
