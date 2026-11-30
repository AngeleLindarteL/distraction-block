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
/// Client error returned when no daemon socket exists (service not installed).
pub const NOT_INSTALLED: &str = "servicio-no-instalado";
/// Longest accepted request line (the socket is world-writable).
pub const MAX_LINE: usize = 64 * 1024;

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
    /// Turn protection on in `mode`, turn it off (Suave only), or — while
    /// off — just choose the mode.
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
    Unlocked { until: i64, grant_min: u32 },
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
    /// Display colours: app tile and chart ink (dark-glyph brands differ).
    pub tile_color: String,
    pub ink_color: String,
    /// The user edits this network's domains (the custom network).
    pub editable_domains: bool,
    /// An unlock wait can be requested right now.
    pub can_unlock: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonMode {
    Root,
    Dev,
}

/// Everything the rule engine knows, independent of the daemon process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineView {
    pub now: i64,
    pub networks: Vec<NetworkStatus>,
    pub next_ladder_step_min: u32,
    /// Wait for the first N unlocks of the day (index = unlocks granted).
    pub ladder_preview: Vec<u32>,
    pub ladder_available: bool,
    pub unlocks_today: u32,
    pub protection: Protection,
    pub settings: Settings,
    /// Why settings are read-only right now (None = editable).
    pub locked_reason: Option<String>,
    pub limit_max_min: u32,
    pub limit_step_min: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    #[serde(flatten)]
    pub view: EngineView,
    pub mode: DaemonMode,
    /// Enforcement problems worth telling the user about (Spanish).
    pub problems: Vec<String>,
    /// Latest attempt to open a blocked network (the app shows a notice).
    #[serde(default)]
    pub blocked_attempt: Option<BlockedAttempt>,
}

/// A connection to a blocked network's front door seen by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedAttempt {
    /// Increases with every recorded attempt (restarts with the daemon).
    pub id: u64,
    pub network_id: String,
    pub host: String,
    /// Trusted unix time of the attempt.
    pub at: i64,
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

/// Sockets a client should try, in order. `DBLOCK_DEV=1` tries the dev socket
/// first (so development works even with the real service installed).
pub fn client_sockets() -> Vec<PathBuf> {
    let mut v = vec![PathBuf::from(ROOT_SOCKET)];
    if std::env::var("DBLOCK_DEV").is_ok_and(|v| v == "1") {
        v.insert(0, PathBuf::from(DEV_SOCKET));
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
    if !paths.iter().any(|p| p.exists()) {
        return Err(NOT_INSTALLED.into());
    }
    let mut last = String::from("El servicio no responde");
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
    fn limits_and_client_sockets() {
        assert_eq!(MAX_LINE, 65_536);
        std::env::remove_var("DBLOCK_DEV");
        assert_eq!(client_sockets(), vec![PathBuf::from(ROOT_SOCKET)]);
        std::env::set_var("DBLOCK_DEV", "1");
        assert_eq!(
            client_sockets(),
            vec![PathBuf::from(DEV_SOCKET), PathBuf::from(ROOT_SOCKET)]
        );
        std::env::remove_var("DBLOCK_DEV");
    }

    #[test]
    fn request_any_distinguishes_missing_from_unresponsive() {
        let missing = PathBuf::from("/nonexistent/dblock.sock");
        assert_eq!(
            request_any(&[missing], &Request::GetStatus),
            Err(NOT_INSTALLED.into())
        );
        let not_a_socket = std::env::temp_dir().join(format!("dbipc-{}", std::process::id()));
        std::fs::write(&not_a_socket, b"").unwrap();
        let r = request_any(std::slice::from_ref(&not_a_socket), &Request::GetStatus).unwrap_err();
        assert!(r.starts_with("No se pudo conectar"), "{r}");
        let _ = std::fs::remove_file(not_a_socket);
    }

    #[test]
    fn blocked_attempt_is_optional_on_the_wire() {
        let a = BlockedAttempt {
            id: 3,
            network_id: "instagram".into(),
            host: "www.instagram.com".into(),
            at: 1_700_000_000,
        };
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(
            json,
            r#"{"id":3,"network_id":"instagram","host":"www.instagram.com","at":1700000000}"#
        );
        assert_eq!(serde_json::from_str::<BlockedAttempt>(&json).unwrap(), a);
        // A status from an older daemon (no field) still parses.
        let view =
            crate::rules::Engine::new(Settings::default(), Default::default(), Default::default())
                .view(&crate::rules::Clock {
                    ts: 0,
                    date: chrono::NaiveDate::from_ymd_opt(2024, 1, 1).unwrap(),
                    day_start: 0,
                });
        let st = Status {
            view,
            mode: DaemonMode::Dev,
            problems: vec![],
            blocked_attempt: None,
        };
        let mut v = serde_json::to_value(Response::Status(Box::new(st.clone()))).unwrap();
        v["data"].as_object_mut().unwrap().remove("blocked_attempt");
        assert_eq!(
            serde_json::from_value::<Response>(v).unwrap(),
            Response::Status(Box::new(st))
        );
    }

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
