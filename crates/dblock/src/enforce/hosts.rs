//! Managed section of /etc/hosts.

use super::System;
use std::collections::BTreeSet;
use std::path::Path;

pub const BEGIN: &str = "# >>> distraction-block >>>";
pub const END: &str = "# <<< distraction-block <<<";
/// Common host prefixes covered by the hosts layer (DNS covers every subdomain).
pub const PREFIXES: [&str; 10] = [
    "", "www.", "m.", "mobile.", "old.", "new.", "mbasic.", "music.", "np.", "touch.",
];

/// Returns `current` with the managed section replaced (or removed when empty).
pub fn render(current: &str, domains: &BTreeSet<String>) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in current.lines() {
        match line.trim() {
            BEGIN => inside = true,
            END => inside = false,
            _ if !inside => {
                out.push_str(line);
                out.push('\n');
            }
            _ => {}
        }
    }
    if domains.is_empty() {
        return out;
    }
    out.push_str(BEGIN);
    out.push('\n');
    for d in domains {
        for p in PREFIXES {
            out.push_str(&format!("0.0.0.0 {p}{d}\n:: {p}{d}\n"));
        }
    }
    out.push_str(END);
    out.push('\n');
    out
}

/// Rewrites the file only if the section changed.
pub fn apply(sys: &dyn System, path: &Path, domains: &BTreeSet<String>) -> std::io::Result<()> {
    // Only a missing file counts as empty: any other read error must never
    // lead to rewriting (and wiping) the user's hosts file.
    let current = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let next = render(&current, domains);
    if next != current {
        sys.write_file(path, next.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::fake::Fake;

    #[test]
    fn roundtrip() {
        let base = "127.0.0.1 localhost\n";
        let d: BTreeSet<String> = ["instagram.com".to_string()].into();
        let with = render(base, &d);
        assert!(with.contains("0.0.0.0 www.instagram.com\n"));
        assert!(with.contains("0.0.0.0 mbasic.instagram.com\n"));
        assert!(with.contains(":: music.instagram.com\n"));
        assert!(with.contains("0.0.0.0 touch.instagram.com\n"));
        assert!(with.contains("0.0.0.0 np.instagram.com\n"));
        assert!(with.contains(":: instagram.com\n"));
        assert_eq!(render(&with, &d), with);
        assert_eq!(render(&with, &BTreeSet::new()), base);
        let user_after = format!("{with}10.0.0.1 nas\n");
        assert!(render(&user_after, &d).contains("10.0.0.1 nas\n"));
        assert_eq!(
            render(&user_after, &BTreeSet::new()),
            format!("{base}10.0.0.1 nas\n")
        );
    }

    #[test]
    fn writes_only_on_change() {
        let dir = std::env::temp_dir().join(format!("dbh-{}", std::process::id()));
        std::fs::write(&dir, "127.0.0.1 localhost\n").unwrap();
        let f = Fake::default();
        apply(&f, &dir, &BTreeSet::new()).unwrap();
        assert!(f.files.lock().unwrap().is_empty());
        apply(&f, &dir, &["x.com".to_string()].into()).unwrap();
        assert_eq!(f.files.lock().unwrap().len(), 1);
        let _ = std::fs::remove_file(dir);
    }

    #[test]
    fn missing_hosts_file_counts_as_empty() {
        let f = Fake::default();
        let missing = std::env::temp_dir().join("dbh-does-not-exist");
        apply(&f, &missing, &["x.com".to_string()].into()).unwrap();
        assert_eq!(f.files.lock().unwrap().len(), 1);
    }
}
