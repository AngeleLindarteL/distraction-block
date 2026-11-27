//! Atomic JSON persistence: settings.json, state.json, usage.json.

use crate::enforce::dnsconfig::DnsBackup;
use crate::rules::EngineState;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Everything in state.json.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonState {
    pub engine: EngineState,
    pub dns: DnsBackup,
    /// pf enable reference token, released on shutdown.
    pub pf_token: Option<String>,
    /// Last trusted time we knew (lower bound for the clock after a restart).
    pub trusted_ts: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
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

    pub fn save<T: Serialize>(&self, name: &str, value: &T) {
        let res = serde_json::to_vec_pretty(value)
            .map_err(std::io::Error::other)
            .and_then(|data| write_bytes_atomic(&self.dir.join(name), &data, 0o644));
        if let Err(e) = res {
            crate::log!("error guardando {name}: {e}");
        }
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
        s.save("state.json", &st);
        assert_eq!(
            s.load::<DaemonState>("state.json").pf_token.as_deref(),
            Some("9")
        );
        std::fs::write(dir.join("bad.json"), b"{nope").unwrap();
        assert!(s.load::<DaemonState>("bad.json").pf_token.is_none());
        assert!(dir.join("bad.json.corrupt").exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
