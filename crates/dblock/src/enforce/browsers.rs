//! Browser policies that disable their built-in DNS-over-HTTPS, which would
//! otherwise bypass the local DNS filter. System-level, removed on restore.
//! - Chrome, Brave, Edge: mandatory policy `DnsOverHttpsMode = off` in
//!   `/Library/Managed Preferences/<bundle id>.plist`.
//! - Firefox: enterprise policy `DNSOverHTTPS {Enabled: false, Locked: true}`
//!   in `/Library/Preferences/org.mozilla.firefox.plist`.

use super::System;

pub const MANAGED_DIR: &str = "/Library/Managed Preferences";
pub const CHROMIUM: [&str; 3] = [
    "com.google.Chrome",
    "com.brave.Browser",
    "com.microsoft.Edge",
];
pub const FIREFOX: &str = "/Library/Preferences/org.mozilla.firefox";

fn chromium_domain(bundle: &str) -> String {
    format!("{MANAGED_DIR}/{bundle}")
}

/// Writes the policies. Returns false if any write failed.
pub fn apply(sys: &dyn System) -> bool {
    let mut ok = sys
        .exec("mkdir", &["-p", MANAGED_DIR])
        .is_some_and(|o| o.ok);
    for b in CHROMIUM {
        let d = chromium_domain(b);
        ok &= sys
            .exec(
                "defaults",
                &["write", &d, "DnsOverHttpsMode", "-string", "off"],
            )
            .is_some_and(|o| o.ok);
    }
    ok &= sys
        .exec(
            "defaults",
            &[
                "write",
                FIREFOX,
                "EnterprisePoliciesEnabled",
                "-bool",
                "true",
            ],
        )
        .is_some_and(|o| o.ok);
    ok &= sys
        .exec(
            "defaults",
            &[
                "write",
                FIREFOX,
                "DNSOverHTTPS",
                "-dict",
                "Enabled",
                "-bool",
                "false",
                "Locked",
                "-bool",
                "true",
            ],
        )
        .is_some_and(|o| o.ok);
    ok
}

/// Removes only the keys we wrote.
pub fn remove(sys: &dyn System) {
    for b in CHROMIUM {
        sys.exec(
            "defaults",
            &["delete", &chromium_domain(b), "DnsOverHttpsMode"],
        );
    }
    sys.exec("defaults", &["delete", FIREFOX, "DNSOverHTTPS"]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::fake::Fake;

    #[test]
    fn writes_and_removes_policies() {
        let f = Fake::default();
        assert!(apply(&f));
        let c = f.calls.lock().unwrap().clone();
        assert_eq!(c[0], "mkdir -p /Library/Managed Preferences");
        assert!(c.contains(&"defaults write /Library/Managed Preferences/com.google.Chrome DnsOverHttpsMode -string off".to_string()));
        assert!(c.contains(&"defaults write /Library/Managed Preferences/com.brave.Browser DnsOverHttpsMode -string off".to_string()));
        assert!(c.contains(&"defaults write /Library/Managed Preferences/com.microsoft.Edge DnsOverHttpsMode -string off".to_string()));
        assert!(c.contains(&"defaults write /Library/Preferences/org.mozilla.firefox EnterprisePoliciesEnabled -bool true".to_string()));
        assert!(c.contains(&"defaults write /Library/Preferences/org.mozilla.firefox DNSOverHTTPS -dict Enabled -bool false Locked -bool true".to_string()));
        assert_eq!(c.len(), 6);
        remove(&f);
        let c = f.calls.lock().unwrap().clone();
        assert_eq!(c.len(), 10);
        assert!(c.contains(
            &"defaults delete /Library/Managed Preferences/com.google.Chrome DnsOverHttpsMode"
                .to_string()
        ));
        assert!(c.contains(
            &"defaults delete /Library/Preferences/org.mozilla.firefox DNSOverHTTPS".to_string()
        ));
        let bad = Fake {
            fail_cmds: vec!["defaults".into()],
            ..Default::default()
        };
        assert!(!apply(&bad));
        let bad = Fake {
            fail_cmds: vec!["mkdir".into()],
            ..Default::default()
        };
        assert!(!apply(&bad));
    }
}
