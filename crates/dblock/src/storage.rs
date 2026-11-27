//! Atomic JSON persistence: settings.json, state.json, usage.json.

use crate::enforce::dnsconfig::DnsBackup;
use crate::rules::EngineState;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Everything in state.json.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonState {
    pub engine: EngineState,
    pub dns: DnsBackup,
    /// pf enable reference token, released on shutdown.
    pub pf_token: Option<String>,
    /// Last trusted time we knew (the clock's anchor after a restart).
    pub trusted_ts: Option<i64>,
    /// Browser policy keys we wrote (removed exactly on restore).
    pub browser_keys: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub dir: PathBuf,
    /// Serializes writes: concurrent saves share temp file names.
    lock: Arc<Mutex<()>>,
}

impl Store {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            lock: Arc::default(),
        })
    }

    pub fn load<T: DeserializeOwned + Default>(&self, name: &str) -> T {
        let p = self.dir.join(name);
        let Ok(bytes) = std::fs::read(&p) else {
            return T::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            crate::log!(
                "aviso: {} corrupto ({e}); se usan valores por defecto",
                p.display()
            );
            let _ = std::fs::rename(&p, p.with_extension("json.corrupt"));
            T::default()
        })
    }

    pub fn save<T: Serialize>(&self, name: &str, value: &T) -> std::io::Result<()> {
        self.transaction(|w| w.write(name, value))
    }

    /// Runs `f` holding the store lock, so whatever `f` snapshots and writes
    /// lands atomically with respect to other saves (latest data wins).
    pub fn transaction<R>(&self, f: impl FnOnce(&Writer) -> R) -> R {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        f(&Writer { dir: &self.dir })
    }
}

/// Write access handed out by [`Store::transaction`].
pub struct Writer<'a> {
    dir: &'a Path,
}

impl Writer<'_> {
    pub fn write<T: Serialize>(&self, name: &str, value: &T) -> std::io::Result<()> {
        let res = serde_json::to_vec_pretty(value)
            .map_err(std::io::Error::other)
            .and_then(|data| write_bytes_atomic(&self.dir.join(name), &data, 0o644));
        if let Err(e) = &res {
            crate::log!("error guardando {name}: {e}");
        }
        res
    }
}

pub fn write_bytes_atomic(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_corrupt_fallback() {
        let dir = std::env::temp_dir().join(format!("dbstore-{}", std::process::id()));
        let s = Store::new(dir.clone()).unwrap();
        let st = DaemonState {
            pf_token: Some("9".into()),
            ..Default::default()
        };
        s.save("state.json", &st).unwrap();
        assert_eq!(
            s.load::<DaemonState>("state.json").pf_token.as_deref(),
            Some("9")
        );
        std::fs::write(dir.join("bad.json"), b"{nope").unwrap();
        assert!(s.load::<DaemonState>("bad.json").pf_token.is_none());
        assert!(dir.join("bad.json.corrupt").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_saves_never_fail() {
        let dir = std::env::temp_dir().join(format!("dbstore-conc-{}", std::process::id()));
        let s = Store::new(dir.clone()).unwrap();
        let failures: usize = (0..16)
            .map(|i| {
                let s = s.clone();
                std::thread::spawn(move || {
                    (0..20)
                        .filter(|_| s.save("state.json", &i).is_err())
                        .count()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        assert_eq!(failures, 0);
        let _ = std::fs::remove_dir_all(dir);
    }
}
