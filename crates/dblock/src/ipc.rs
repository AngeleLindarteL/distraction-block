//! IPC protocol: newline-delimited JSON over a Unix socket.

use crate::catalog::DomainEntry;
use crate::settings::Settings;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const ROOT_SOCKET: &str = "/var/run/dblockd.sock";
pub const DEV_SOCKET: &str = "/tmp/dblockd-dev.sock";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Request {
    GetStatus,
    RequestUnlock {
        network_id: String,
    },
    CancelUnlock,
    UpdateSettings {
        settings: Settings,
    },
    GetHistory {
        days: u32,
    },
    /// Turn protection on (any mode) or off (Suave only).
    SetProtection {
        on: bool,
        mode: Mode,
    },
    /// Total mode: start the 24 h countdown to turn protection off.
    RequestDeactivation,
    CancelDeactivation,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Instant on/off switch, no unlock ladder.
    #[default]
    Suave,
    /// Instant on; off only after a 24 h wait. Escalating unlocks available.
    Total,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Protection {
    pub on: bool,
    pub mode: Mode,
    /// Total mode: when the pending deactivation takes effect (unix seconds).
    pub deactivation_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum Response {
    Status(Box<Status>),
    History(HistoryResponse),
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum NetState {
    Allowed { remaining_free_min: u32 },
    Blocked,
    Waiting { until: i64, grant_min: u32 },
    Unlocked { until: i64 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub id: String,
    pub name: String,
    pub color: String,
    pub managed: bool,
    pub state: NetState,
    pub usage_today_min: u32,
    pub limit_min: u32,
    pub blocked_attempts_today: u32,
    pub domains: Vec<DomainEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonMode {
    Root,
    Dev,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub now: i64,
    pub networks: Vec<NetworkStatus>,
    pub next_ladder_step_min: u32,
    /// Wait for the first N unlocks of the day (index = unlocks granted).
    pub ladder_preview: Vec<u32>,
    pub unlocks_today: u32,
    pub protection: Protection,
    pub settings: Settings,
    pub mode: DaemonMode,
    pub dns_layer_active: bool,
    pub pf_layer_active: bool,
    pub hosts_layer_active: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayNetUsage {
    pub minutes: u32,
    pub blocked_attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryDay {
    /// Local date, YYYY-MM-DD.
    pub date: String,
    pub networks: BTreeMap<String, DayNetUsage>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryResponse {
    /// Oldest first, includes today, zero-filled.
    pub days: Vec<HistoryDay>,
}

/// Sockets a client should try, in order. `DBLOCK_DEV=1` adds the dev socket.
pub fn client_sockets() -> Vec<PathBuf> {
    let mut v = vec![PathBuf::from(ROOT_SOCKET)];
    if std::env::var("DBLOCK_DEV").is_ok_and(|v| v == "1") {
        v.push(PathBuf::from(DEV_SOCKET));
    }
    v
}

/// Sends one request over a Unix socket and returns the response.
pub fn request(path: &Path, req: &Request) -> Result<Response, String> {
    let stream = UnixStream::connect(path)
        .map_err(|e| format!("No se pudo conectar con el servicio ({e})"))?;
    let timeout = Some(Duration::from_secs(4));
    stream
        .set_read_timeout(timeout)
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(timeout)
        .map_err(|e| e.to_string())?;
    let mut line = serde_json::to_string(req).map_err(|e| e.to_string())?;
    line.push('\n');
    (&stream)
        .write_all(line.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut resp = String::new();
    BufReader::new(&stream)
        .read_line(&mut resp)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&resp).map_err(|e| format!("Respuesta inválida: {e}"))
}

/// Tries each socket in turn; daemon-side errors become `Err(message)`.
pub fn request_any(paths: &[PathBuf], req: &Request) -> Result<Response, String> {
    let mut last = String::from("El servicio no está disponible");
    for p in paths {
        match request(p, req) {
            Ok(Response::Error { message }) => return Err(message),
            Ok(r) => return Ok(r),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        let r: Request =
            serde_json::from_str(r#"{"type":"RequestUnlock","network_id":"x"}"#).unwrap();
        assert_eq!(
            r,
            Request::RequestUnlock {
                network_id: "x".into()
            }
        );
        let r: Request = serde_json::from_str(r#"{"type":"GetStatus"}"#).unwrap();
        assert_eq!(r, Request::GetStatus);
        let s = serde_json::to_string(&Response::Error {
            message: "m".into(),
        })
        .unwrap();
        assert_eq!(s, r#"{"type":"Error","data":{"message":"m"}}"#);
    }
}
