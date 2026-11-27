//! OS side effects behind one seam ([`System`]): DNS settings, pf and /etc/hosts.
//! The real implementation runs commands; [`DryRun`] (dev mode) only logs them.

pub mod browsers;
pub mod dnsconfig;
pub mod hosts;
pub mod pf;

use std::path::Path;
use std::process::Command;

pub struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

pub trait System: Send + Sync {
    /// Runs a read-only command.
    fn query(&self, cmd: &str, args: &[&str]) -> Option<Output>;
    /// Runs a command that changes the system.
    fn exec(&self, cmd: &str, args: &[&str]) -> Option<Output>;
    /// Atomically replaces a system file.
    fn write_file(&self, path: &Path, data: &[u8]) -> std::io::Result<()>;
}

/// Runs real commands (root mode).
pub struct MacSystem;

fn run(cmd: &str, args: &[&str]) -> Option<Output> {
    match Command::new(cmd).args(args).output() {
        Ok(o) => Some(Output {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }),
        Err(e) => {
            crate::log!("no se pudo ejecutar {cmd}: {e}");
            None
        }
    }
}

impl System for MacSystem {
    fn query(&self, cmd: &str, args: &[&str]) -> Option<Output> {
        run(cmd, args)
    }
    fn exec(&self, cmd: &str, args: &[&str]) -> Option<Output> {
        let out = run(cmd, args)?;
        if !out.ok {
            crate::log!("{cmd} {} falló: {}", args.join(" "), out.stderr.trim());
        }
        Some(out)
    }
    fn write_file(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
        crate::storage::write_bytes_atomic(path, data, 0o644)
    }
}

/// Dev mode: reads nothing from the system and only logs what it would change.
pub struct DryRun;

impl System for DryRun {
    fn query(&self, _cmd: &str, _args: &[&str]) -> Option<Output> {
        None
    }
    fn exec(&self, cmd: &str, args: &[&str]) -> Option<Output> {
        crate::log!("[dev] ejecutaría: {cmd} {}", args.join(" "));
        Some(Output {
            ok: true,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
    fn write_file(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
        crate::log!("[dev] escribiría {} ({} bytes)", path.display(), data.len());
        Ok(())
    }
}

pub fn flush_dns_cache(sys: &dyn System) {
    sys.exec("dscacheutil", &["-flushcache"]);
    sys.exec("killall", &["-HUP", "mDNSResponder"]);
}

#[cfg(any(test, feature = "testing"))]
pub mod fake {
    //! Recording fake used by unit and regression tests.
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct Fake {
        pub calls: Mutex<Vec<String>>,
        pub dns: Mutex<BTreeMap<String, Vec<String>>>,
        pub files: Mutex<BTreeMap<String, Vec<u8>>>,
        /// Commands that report failure.
        pub fail_cmds: Vec<String>,
        /// Canned stdout for read-only commands, keyed by "cmd arg1 arg2".
        pub canned: BTreeMap<String, String>,
    }

    impl System for Fake {
        fn query(&self, cmd: &str, args: &[&str]) -> Option<Output> {
            if let Some(out) = self.canned.get(&format!("{cmd} {}", args.join(" "))) {
                return Some(Output {
                    ok: !self.fail_cmds.iter().any(|c| c == cmd),
                    stdout: out.clone(),
                    stderr: String::new(),
                });
            }
            let dns = self.dns.lock().unwrap();
            let stdout = match (cmd, args) {
                ("networksetup", ["-listallnetworkservices"]) => {
                    let mut s = String::from("An asterisk (*) denotes a disabled service.\n");
                    for k in dns.keys() {
                        s.push_str(k);
                        s.push('\n');
                    }
                    s.push_str("*Disabled\n");
                    s
                }
                ("networksetup", ["-getdnsservers", svc]) => match dns.get(*svc) {
                    Some(v) if v.is_empty() => {
                        format!("There aren't any DNS Servers set on {svc}.\n")
                    }
                    Some(v) => v.join("\n") + "\n",
                    None => return None,
                },
                _ => return None,
            };
            Some(Output {
                ok: true,
                stdout,
                stderr: String::new(),
            })
        }
        fn exec(&self, cmd: &str, args: &[&str]) -> Option<Output> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{cmd} {}", args.join(" ")));
            if let ("networksetup", ["-setdnsservers", svc, rest @ ..]) = (cmd, args) {
                let v = if rest == ["Empty"] {
                    vec![]
                } else {
                    rest.iter().map(|s| s.to_string()).collect()
                };
                self.dns.lock().unwrap().insert(svc.to_string(), v);
            }
            let ok = !self.fail_cmds.iter().any(|c| c == cmd);
            let mut stderr = String::new();
            if cmd == "pfctl" && args == ["-E"] {
                stderr = "pf enabled\nToken : 424242\n".into();
            }
            Some(Output {
                ok,
                stdout: String::new(),
                stderr,
            })
        }
        fn write_file(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
            self.files
                .lock()
                .unwrap()
                .insert(path.display().to_string(), data.to_vec());
            Ok(())
        }
    }

    /// Lets a test keep a handle on the fake it gave to the daemon.
    impl System for std::sync::Arc<Fake> {
        fn query(&self, cmd: &str, args: &[&str]) -> Option<Output> {
            (**self).query(cmd, args)
        }
        fn exec(&self, cmd: &str, args: &[&str]) -> Option<Output> {
            (**self).exec(cmd, args)
        }
        fn write_file(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
            (**self).write_file(path, data)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flush_runs_both_commands() {
        let f = fake::Fake::default();
        flush_dns_cache(&f);
        assert_eq!(
            *f.calls.lock().unwrap(),
            vec!["dscacheutil -flushcache", "killall -HUP mDNSResponder"]
        );
    }
}
