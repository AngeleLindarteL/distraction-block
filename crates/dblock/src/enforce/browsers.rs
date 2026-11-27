//! Browser policies that disable built-in DNS-over-HTTPS (which would bypass
//! the local DNS filter). Applied only while protection is on and re-checked
//! every minute (macOS may purge unprofiled Managed Preferences at login).
//!
//! We only ever write keys that are absent, remember exactly those and remove
//! only those. A key that already holds our value is left alone; one that
//! holds a different value (an MDM/admin policy) is left alone too and
//! reported as a conflict.
//!
//! - Chromium family: mandatory policy `DnsOverHttpsMode = off` in
//!   `/Library/Managed Preferences/<policy domain>`. Covered: Chrome (stable,
//!   Beta, Dev, Canary), Chromium, Brave, Edge, Vivaldi. Not covered: Opera
//!   and Arc, which don't document support for Chromium enterprise policies.
//! - Firefox: enterprise policy `DNSOverHTTPS {Enabled: false, Locked: true}`
//!   (with `EnterprisePoliciesEnabled`) in
//!   `/Library/Managed Preferences/org.mozilla.firefox`.

use super::System;
use serde_json::{json, Map, Value};

pub const MANAGED_DIR: &str = "/Library/Managed Preferences";
pub const CHROMIUM: [&str; 8] = [
    "com.google.Chrome",
    "com.google.Chrome.beta",
    "com.google.Chrome.dev",
    "com.google.Chrome.canary",
    "org.chromium.Chromium",
    "com.brave.Browser",
    "com.microsoft.Edge",
    "com.vivaldi.Vivaldi",
];
pub const FIREFOX: &str = "org.mozilla.firefox";

/// (policy domain path, key) we wrote.
pub type Written = Vec<(String, String)>;

/// Our policies per domain: (key, value, `defaults write` arguments).
/// (key, value, `defaults write` arguments).
type Policy = (&'static str, Value, &'static [&'static str]);

fn policies() -> Vec<(String, Vec<Policy>)> {
    let mut v: Vec<_> = CHROMIUM
        .iter()
        .map(|b| {
            (
                format!("{MANAGED_DIR}/{b}"),
                vec![("DnsOverHttpsMode", json!("off"), &["-string", "off"][..])],
            )
        })
        .collect();
    v.push((
        format!("{MANAGED_DIR}/{FIREFOX}"),
        vec![
            (
                "EnterprisePoliciesEnabled",
                json!(true),
                &["-bool", "true"][..],
            ),
            (
                "DNSOverHTTPS",
                json!({"Enabled": false, "Locked": true}),
                &[
                    "-dict", "Enabled", "-bool", "false", "Locked", "-bool", "true",
                ][..],
            ),
        ],
    ));
    v
}

/// Reads a whole policy plist in one go (`plutil` → JSON). Missing or
/// unreadable files read as empty.
fn read_domain(sys: &dyn System, domain: &str) -> Map<String, Value> {
    let file = format!("{domain}.plist");
    sys.query("plutil", &["-convert", "json", "-o", "-", &file])
        .filter(|o| o.ok)
        .and_then(|o| serde_json::from_str(&o.stdout).ok())
        .unwrap_or_default()
}

/// Result of [`apply`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// Every write we attempted succeeded.
    pub ok: bool,
    /// Keys we wrote (they were absent).
    pub written: Written,
    /// Keys that exist with a different value (left untouched).
    pub conflicts: usize,
}

/// Writes absent policies. Safe to call repeatedly.
pub fn apply(sys: &dyn System) -> Applied {
    let mut out = Applied {
        ok: sys
            .exec("mkdir", &["-p", MANAGED_DIR])
            .is_some_and(|o| o.ok),
        ..Default::default()
    };
    for (domain, keys) in policies() {
        let current = read_domain(sys, &domain);
        for (key, value, args) in keys {
            match current.get(key) {
                Some(v) if *v == value => {}
                Some(_) => out.conflicts += 1,
                None => {
                    let mut a = vec!["write", domain.as_str(), key];
                    a.extend_from_slice(args);
                    if sys.exec("defaults", &a).is_some_and(|o| o.ok) {
                        out.written.push((domain.clone(), key.to_string()));
                    } else {
                        out.ok = false;
                    }
                }
            }
        }
    }
    out
}

/// Removes exactly the keys we wrote.
pub fn remove(sys: &dyn System, written: &[(String, String)]) {
    for (domain, key) in written {
        sys.exec("defaults", &["delete", domain, key]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::fake::Fake;

    const CHROME: &str = "/Library/Managed Preferences/com.google.Chrome";
    const FF: &str = "/Library/Managed Preferences/org.mozilla.firefox";

    fn plist(f: &mut Fake, domain: &str, json: &str) {
        f.canned.insert(
            format!("plutil -convert json -o - {domain}.plist"),
            json.to_string(),
        );
    }

    #[test]
    fn writes_only_absent_keys() {
        let f = Fake::default();
        let a = apply(&f);
        assert!(a.ok);
        assert_eq!(a.conflicts, 0);
        assert_eq!(a.written.len(), CHROMIUM.len() + 2);
        let calls = f.calls.lock().unwrap().clone();
        assert_eq!(calls[0], "mkdir -p /Library/Managed Preferences");
        assert!(calls.contains(&format!(
            "defaults write {CHROME} DnsOverHttpsMode -string off"
        )));
        assert!(calls.contains(&format!(
            "defaults write {FF} EnterprisePoliciesEnabled -bool true"
        )));
        assert!(calls.contains(&format!(
            "defaults write {FF} DNSOverHTTPS -dict Enabled -bool false Locked -bool true"
        )));
        remove(&f, &a.written);
        let calls = f.calls.lock().unwrap().clone();
        assert!(calls.contains(&format!("defaults delete {CHROME} DnsOverHttpsMode")));
        assert!(calls.contains(&format!("defaults delete {FF} EnterprisePoliciesEnabled")));
    }

    #[test]
    fn matching_value_is_neither_written_nor_a_conflict() {
        let mut f = Fake::default();
        plist(&mut f, CHROME, r#"{"DnsOverHttpsMode":"off"}"#);
        let a = apply(&f);
        assert_eq!(a.conflicts, 0);
        assert_eq!(a.written.len(), CHROMIUM.len() + 1);
    }

    #[test]
    fn existing_values_are_kept_and_conflicts_reported() {
        let mut f = Fake::default();
        plist(&mut f, CHROME, r#"{"DnsOverHttpsMode":"off","Other":1}"#);
        plist(
            &mut f,
            FF,
            r#"{"EnterprisePoliciesEnabled":true,"DNSOverHTTPS":{"Enabled":true}}"#,
        );
        plist(
            &mut f,
            &format!("{MANAGED_DIR}/com.brave.Browser"),
            r#"{"DnsOverHttpsMode":"secure"}"#,
        );
        let a = apply(&f);
        assert_eq!(
            a.conflicts, 2,
            "Firefox DoH enabled by MDM, Brave set to secure"
        );
        assert_eq!(a.written.len(), CHROMIUM.len() - 2);
        let calls = f.calls.lock().unwrap().clone();
        assert!(!calls.iter().any(|c| c.contains("com.google.Chrome ")));
        assert!(!calls.iter().any(|c| c.contains("com.brave.Browser")));
        assert!(!calls.iter().any(|c| c.contains("org.mozilla.firefox")));
    }

    #[test]
    fn failures_and_unreadable_files() {
        let mut bad = Fake {
            fail_cmds: vec!["defaults".into()],
            ..Default::default()
        };
        plist(&mut bad, CHROME, "not json");
        let a = apply(&bad);
        assert!(!a.ok && a.written.is_empty());
        let bad = Fake {
            fail_cmds: vec!["mkdir".into()],
            ..Default::default()
        };
        assert!(!apply(&bad).ok);
        // A plist that plutil can't read (failed command) counts as empty.
        let mut f = Fake {
            fail_cmds: vec!["plutil".into()],
            ..Default::default()
        };
        plist(&mut f, CHROME, r#"{"DnsOverHttpsMode":"secure"}"#);
        assert_eq!(apply(&f).conflicts, 0);
    }
}
