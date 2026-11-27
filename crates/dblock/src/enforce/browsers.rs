//! Browser policies that disable built-in DNS-over-HTTPS (which would bypass
//! the local DNS filter). Applied only while protection is on. We write a key
//! only if it doesn't already hold our value, remember exactly what we wrote
//! and remove only that, so existing MDM/admin policies are left untouched.
//!
//! - Chromium family: mandatory policy `DnsOverHttpsMode = off` in
//!   `/Library/Managed Preferences/<policy domain>`. Covered: Chrome (stable,
//!   Beta, Dev, Canary), Chromium, Brave, Edge, Vivaldi. Not covered: Opera
//!   and Arc, which don't document support for Chromium enterprise policies.
//! - Firefox: enterprise policy `DNSOverHTTPS {Enabled: false, Locked: true}`
//!   (with `EnterprisePoliciesEnabled`) in
//!   `/Library/Managed Preferences/org.mozilla.firefox`.

use super::System;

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

struct Policy {
    domain: String,
    key: &'static str,
    value: &'static [&'static str],
    /// Recognises our value in `defaults read` output.
    is_set: fn(&str) -> bool,
}

fn policies() -> Vec<Policy> {
    let mut v: Vec<Policy> = CHROMIUM
        .iter()
        .map(|b| Policy {
            domain: format!("{MANAGED_DIR}/{b}"),
            key: "DnsOverHttpsMode",
            value: &["-string", "off"],
            is_set: |out| out.trim() == "off",
        })
        .collect();
    let ff = format!("{MANAGED_DIR}/{FIREFOX}");
    v.push(Policy {
        domain: ff.clone(),
        key: "EnterprisePoliciesEnabled",
        value: &["-bool", "true"],
        is_set: |out| out.trim() == "1",
    });
    v.push(Policy {
        domain: ff,
        key: "DNSOverHTTPS",
        value: &[
            "-dict", "Enabled", "-bool", "false", "Locked", "-bool", "true",
        ],
        is_set: |out| out.contains("Enabled = 0") && out.contains("Locked = 1"),
    });
    v
}

/// Writes missing policies. Returns (all writes succeeded, keys we wrote).
pub fn apply(sys: &dyn System) -> (bool, Written) {
    let mut ok = sys
        .exec("mkdir", &["-p", MANAGED_DIR])
        .is_some_and(|o| o.ok);
    let mut written = Vec::new();
    for p in policies() {
        let current = sys.query("defaults", &["read", &p.domain, p.key]);
        if current.is_some_and(|o| o.ok && (p.is_set)(&o.stdout)) {
            continue;
        }
        let mut args = vec!["write", p.domain.as_str(), p.key];
        args.extend_from_slice(p.value);
        if sys.exec("defaults", &args).is_some_and(|o| o.ok) {
            written.push((p.domain, p.key.to_string()));
        } else {
            ok = false;
        }
    }
    (ok, written)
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

    #[test]
    fn writes_only_missing_keys_and_removes_exactly_those() {
        let mut f = Fake::default();
        let chrome = "/Library/Managed Preferences/com.google.Chrome";
        let ff = "/Library/Managed Preferences/org.mozilla.firefox";
        // Pre-existing (e.g. MDM) values that already match: left alone.
        f.canned.insert(
            format!("defaults read {chrome} DnsOverHttpsMode"),
            "off\n".into(),
        );
        f.canned.insert(
            format!("defaults read {ff} EnterprisePoliciesEnabled"),
            "1\n".into(),
        );
        f.canned.insert(
            format!("defaults read {ff} DNSOverHTTPS"),
            "{\n    Enabled = 0;\n    Locked = 1;\n}\n".into(),
        );
        let (ok, written) = apply(&f);
        assert!(ok);
        assert_eq!(written.len(), CHROMIUM.len() - 1);
        assert!(!written.iter().any(|(d, _)| d == chrome || d == ff));
        let calls = f.calls.lock().unwrap().clone();
        assert_eq!(calls[0], "mkdir -p /Library/Managed Preferences");
        assert!(calls.contains(&"defaults write /Library/Managed Preferences/com.brave.Browser DnsOverHttpsMode -string off".to_string()));
        assert!(!calls
            .iter()
            .any(|c| c.contains("com.google.Chrome DnsOverHttpsMode")));
        remove(&f, &written);
        let calls = f.calls.lock().unwrap().clone();
        assert!(calls.contains(
            &"defaults delete /Library/Managed Preferences/com.vivaldi.Vivaldi DnsOverHttpsMode"
                .to_string()
        ));
        assert!(!calls
            .iter()
            .any(|c| c.starts_with("defaults delete") && c.contains("com.google.Chrome ")));
    }

    #[test]
    fn writes_firefox_policies_when_absent_and_reports_failures() {
        let f = Fake::default();
        let (ok, written) = apply(&f);
        assert!(ok);
        assert_eq!(written.len(), CHROMIUM.len() + 2);
        let calls = f.calls.lock().unwrap().clone();
        assert!(calls.contains(&"defaults write /Library/Managed Preferences/org.mozilla.firefox EnterprisePoliciesEnabled -bool true".to_string()));
        assert!(calls.contains(&"defaults write /Library/Managed Preferences/org.mozilla.firefox DNSOverHTTPS -dict Enabled -bool false Locked -bool true".to_string()));
        let bad = Fake {
            fail_cmds: vec!["defaults".into()],
            ..Default::default()
        };
        let (ok, written) = apply(&bad);
        assert!(!ok && written.is_empty());
        let bad = Fake {
            fail_cmds: vec!["mkdir".into()],
            ..Default::default()
        };
        assert!(!apply(&bad).0);
        // A different existing value is overwritten (and then owned by us).
        let mut f = Fake::default();
        f.canned.insert(
            "defaults read /Library/Managed Preferences/com.google.Chrome DnsOverHttpsMode".into(),
            "automatic\n".into(),
        );
        assert_eq!(apply(&f).1.len(), CHROMIUM.len() + 2);
        // DoH disabled but not locked: not our policy, so it is written.
        let mut f = Fake::default();
        f.canned.insert(
            "defaults read /Library/Managed Preferences/org.mozilla.firefox DNSOverHTTPS".into(),
            "{\n    Enabled = 0;\n}\n".into(),
        );
        assert!(apply(&f).1.iter().any(|(_, k)| k == "DNSOverHTTPS"));
    }
}
