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

const EMPTY_PLIST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict/>\n</plist>\n";

/// (policy domain path, key) we wrote.
pub type Written = Vec<(String, String)>;

/// Our policies per domain: (key, value). The value is written as JSON
/// (`plutil -insert <key> -json <value>`), so each policy is spelled once.
fn policies() -> Vec<(String, Vec<(&'static str, Value)>)> {
    let mut v: Vec<_> = CHROMIUM
        .iter()
        .map(|b| {
            (
                format!("{MANAGED_DIR}/{b}"),
                vec![("DnsOverHttpsMode", json!("off"))],
            )
        })
        .collect();
    v.push((
        format!("{MANAGED_DIR}/{FIREFOX}"),
        vec![
            ("EnterprisePoliciesEnabled", json!(true)),
            ("DNSOverHTTPS", json!({"Enabled": false, "Locked": true})),
        ],
    ));
    v
}

/// Contents of a policy plist: `Ok(None)` if the file doesn't exist,
/// `Err(())` if it exists but can't be read as JSON (e.g. it holds
/// <date>/<data> values) — then we must not touch it.
fn read_domain(sys: &dyn System, file: &str) -> Result<Option<Map<String, Value>>, ()> {
    if !sys.query("test", &["-e", file]).is_some_and(|o| o.ok) {
        return Ok(None);
    }
    sys.query("plutil", &["-convert", "json", "-o", "-", file])
        .filter(|o| o.ok)
        .and_then(|o| serde_json::from_str(&o.stdout).ok())
        .map(Some)
        .ok_or(())
}

/// Result of [`apply`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// Every write we attempted succeeded.
    pub ok: bool,
    /// Keys we wrote (they were absent).
    pub written: Written,
    /// Keys that exist with a different value, or unreadable files (left untouched).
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
        let file = format!("{domain}.plist");
        let current = match read_domain(sys, &file) {
            Err(()) => {
                out.conflicts += 1;
                continue;
            }
            Ok(Some(map)) => map,
            Ok(None) => {
                // Written directly (not `plutil -create`, which older macOS lacks).
                if sys
                    .write_file(std::path::Path::new(&file), EMPTY_PLIST.as_bytes())
                    .is_err()
                {
                    out.ok = false;
                    continue;
                }
                Map::new()
            }
        };
        for (key, value) in keys {
            match current.get(key) {
                Some(v) if *v == value => {}
                Some(_) => out.conflicts += 1,
                None => {
                    let json = value.to_string();
                    let args = ["-insert", key, "-json", json.as_str(), file.as_str()];
                    if sys.exec("plutil", &args).is_some_and(|o| o.ok) {
                        out.written.push((domain.clone(), key.to_string()));
                    } else {
                        out.ok = false;
                    }
                }
            }
        }
    }
    if !out.written.is_empty() {
        reload_prefs(sys);
    }
    out
}

/// Removes exactly the keys we wrote.
pub fn remove(sys: &dyn System, written: &[(String, String)]) {
    for (domain, key) in written {
        sys.exec("plutil", &["-remove", key, &format!("{domain}.plist")]);
    }
    if !written.is_empty() {
        reload_prefs(sys);
    }
}

/// `plutil` edits the files directly, bypassing the preferences cache; restarting
/// `cfprefsd` (launchd relaunches it) makes running browsers see the change.
fn reload_prefs(sys: &dyn System) {
    sys.exec("killall", &["cfprefsd"]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::fake::Fake;

    const CHROME: &str = "/Library/Managed Preferences/com.google.Chrome";
    const FF: &str = "/Library/Managed Preferences/org.mozilla.firefox";

    /// An existing plist whose JSON conversion yields `json`.
    fn plist(f: &mut Fake, domain: &str, json: &str) {
        f.canned
            .insert(format!("test -e {domain}.plist"), String::new());
        f.canned.insert(
            format!("plutil -convert json -o - {domain}.plist"),
            json.to_string(),
        );
    }

    #[test]
    fn writes_only_absent_keys_from_their_json_values() {
        let f = Fake::default();
        let a = apply(&f);
        assert!(a.ok);
        assert_eq!(a.conflicts, 0);
        assert_eq!(a.written.len(), CHROMIUM.len() + 2);
        let calls = f.calls.lock().unwrap().clone();
        assert_eq!(calls[0], "mkdir -p /Library/Managed Preferences");
        let created = f
            .files
            .lock()
            .unwrap()
            .get(&format!("{CHROME}.plist"))
            .cloned();
        assert_eq!(created.as_deref(), Some(EMPTY_PLIST.as_bytes()));
        assert!(calls.contains(&format!(
            "plutil -insert DnsOverHttpsMode -json \"off\" {CHROME}.plist"
        )));
        assert!(calls.contains(&format!(
            "plutil -insert EnterprisePoliciesEnabled -json true {FF}.plist"
        )));
        assert!(calls.contains(&format!(
            "plutil -insert DNSOverHTTPS -json {{\"Enabled\":false,\"Locked\":true}} {FF}.plist"
        )));
        assert_eq!(calls.last().unwrap(), "killall cfprefsd");
        let before = calls.len();
        remove(&f, &a.written);
        let calls = f.calls.lock().unwrap().clone();
        assert!(calls.contains(&format!("plutil -remove DnsOverHttpsMode {CHROME}.plist")));
        assert!(calls.contains(&format!(
            "plutil -remove EnterprisePoliciesEnabled {FF}.plist"
        )));
        assert_eq!(calls.last().unwrap(), "killall cfprefsd");
        assert!(calls.len() > before + 1);
    }

    #[test]
    fn nothing_changed_means_no_prefs_reload() {
        let f = Fake::default();
        remove(&f, &[]);
        assert!(f.calls.lock().unwrap().is_empty());
        let mut f = Fake::default();
        let all_set: Map<String, Value> = policies()
            .into_iter()
            .flat_map(|(_, keys)| keys)
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        for (domain, _) in policies() {
            plist(&mut f, &domain, &Value::Object(all_set.clone()).to_string());
        }
        let a = apply(&f);
        assert!(a.written.is_empty() && a.conflicts == 0);
        assert!(!f
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("cfprefsd")));
    }

    #[test]
    fn matching_value_is_neither_written_nor_a_conflict() {
        let mut f = Fake::default();
        plist(&mut f, CHROME, r#"{"DnsOverHttpsMode":"off"}"#);
        let a = apply(&f);
        assert_eq!(a.conflicts, 0);
        assert_eq!(a.written.len(), CHROMIUM.len() + 1);
        assert!(!f
            .files
            .lock()
            .unwrap()
            .contains_key(&format!("{CHROME}.plist")));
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
        assert!(!calls.iter().any(|c| c.contains("com.google.Chrome.plist")));
        assert!(!calls.iter().any(|c| c.contains("com.brave.Browser")));
        assert!(!calls.iter().any(|c| c.contains("org.mozilla.firefox")));
    }

    #[test]
    fn unreadable_existing_plist_is_never_touched() {
        // e.g. an MDM plist with <date>/<data> values that JSON can't express.
        let mut f = Fake::default();
        plist(&mut f, CHROME, "not json");
        let a = apply(&f);
        assert_eq!(a.conflicts, 1);
        assert!(!f
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("com.google.Chrome.plist")));
        assert!(!f
            .files
            .lock()
            .unwrap()
            .contains_key(&format!("{CHROME}.plist")));
        // Same when plutil itself fails on an existing file.
        let mut f = Fake {
            fail_cmds: vec!["plutil".into()],
            ..Default::default()
        };
        plist(&mut f, CHROME, r#"{"DnsOverHttpsMode":"off"}"#);
        let a = apply(&f);
        assert_eq!(a.conflicts, 1);
        assert!(!a.ok && a.written.is_empty(), "other files: inserts fail");
    }

    #[test]
    fn write_failures_are_reported() {
        let bad = Fake {
            fail_cmds: vec!["plutil".into()],
            ..Default::default()
        };
        let a = apply(&bad);
        assert!(!a.ok && a.written.is_empty());
        let bad = Fake {
            fail_cmds: vec!["mkdir".into()],
            ..Default::default()
        };
        assert!(!apply(&bad).ok);
    }
}
