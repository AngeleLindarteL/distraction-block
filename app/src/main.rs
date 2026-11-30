//! Distraction Block GUI: Tauri commands proxy to the dblockd Unix socket.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use dblock::ipc::{client_sockets, request_any, BlockedAttempt, Mode, Request, Response, Status};
use dblock::settings::Settings;
use std::time::Duration;
use tauri::path::BaseDirectory;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};

/// How often the background watcher asks the daemon for new blocked attempts.
const WATCH_EVERY: Duration = Duration::from_secs(1);
/// Attempts older than this when first seen get no notice (e.g. at app start).
const NOTICE_FRESH_SECS: i64 = 15;
/// Started at login by the LaunchAgent: stay in the background.
const BACKGROUND_FLAG: &str = "--background";

async fn send(req: Request) -> Result<Response, String> {
    tauri::async_runtime::spawn_blocking(move || request_any(&client_sockets(), &req))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_status() -> Result<Response, String> {
    send(Request::GetStatus).await
}

#[tauri::command]
async fn request_unlock(network_id: String) -> Result<Response, String> {
    send(Request::RequestUnlock { network_id }).await
}

#[tauri::command]
async fn cancel_unlock() -> Result<Response, String> {
    send(Request::CancelUnlock).await
}

#[tauri::command]
async fn update_settings(settings: Settings) -> Result<Response, String> {
    send(Request::UpdateSettings { settings }).await
}

#[tauri::command]
async fn get_history(days: u32) -> Result<Response, String> {
    send(Request::GetHistory { days }).await
}

#[tauri::command]
async fn set_protection(on: bool, mode: Mode) -> Result<Response, String> {
    send(Request::SetProtection { on, mode }).await
}

#[tauri::command]
async fn request_deactivation() -> Result<Response, String> {
    send(Request::RequestDeactivation).await
}

#[tauri::command]
async fn cancel_deactivation() -> Result<Response, String> {
    send(Request::CancelDeactivation).await
}

/// The attempt worth a new notice: not the last one seen and still fresh.
/// `seen` identifies attempts by (id, at), so a daemon restart (ids start
/// again) is never mistaken for an old attempt.
fn new_attempt<'a>(
    seen: &mut Option<(u64, i64)>,
    status: &'a Status,
) -> Option<&'a BlockedAttempt> {
    let a = status.blocked_attempt.as_ref()?;
    if seen.replace((a.id, a.at)) == Some((a.id, a.at)) {
        return None;
    }
    (status.view.now - a.at <= NOTICE_FRESH_SECS).then_some(a)
}

/// Polls the daemon and shows the notice window for each new attempt.
fn watch_attempts(app: AppHandle) {
    std::thread::spawn(move || {
        let mut seen = None;
        loop {
            if let Ok(Response::Status(st)) = request_any(&client_sockets(), &Request::GetStatus) {
                if new_attempt(&mut seen, &st).is_some() {
                    show_notice(&app, &st);
                }
            }
            std::thread::sleep(WATCH_EVERY);
        }
    });
}

fn show_notice(app: &AppHandle, status: &Status) {
    let Some(w) = app.get_webview_window("notice") else {
        return;
    };
    let _ = app.emit_to("notice", "notice", status);
    let _ = w.center();
    let _ = w.show();
}

/// Shows the main window (and the Dock icon).
fn show_main(app: &AppHandle) {
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Hides the main window and the Dock icon; the app keeps watching.
fn hide_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
}

#[tauri::command]
fn dismiss_notice(app: AppHandle) {
    if let Some(w) = app.get_webview_window("notice") {
        let _ = w.hide();
    }
}

/// From the notice: open the main window on a network (to ask for an unlock).
#[tauri::command]
fn open_network(app: AppHandle, network_id: String) {
    dismiss_notice(app.clone());
    show_main(&app);
    let _ = app.emit_to("main", "open-network", network_id);
}

/// Single-quotes a string for /bin/sh.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Escapes a string for an AppleScript string literal.
fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Runs the bundled `service.sh <args>` as root via the macOS admin prompt.
async fn run_service_script(
    app: &tauri::AppHandle,
    args: &[&str],
    prompt: &str,
) -> Result<(), String> {
    let script = app
        .path()
        .resolve("service.sh", BaseDirectory::Resource)
        .map_err(|e| e.to_string())?;
    let mut cmd = format!("/bin/sh {}", sh_quote(&script.to_string_lossy()));
    for a in args {
        cmd.push(' ');
        cmd.push_str(&sh_quote(a));
    }
    let osa = format!(
        "do shell script \"{}\" with administrator privileges with prompt \"{}\"",
        applescript_escape(&cmd),
        applescript_escape(prompt)
    );
    let out = tauri::async_runtime::spawn_blocking(move || {
        std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(osa)
            .output()
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("-128") {
        Err("Cancelado".into())
    } else {
        Err(format!("No se pudo completar: {}", err.trim()))
    }
}

#[tauri::command]
async fn install_service(app: tauri::AppHandle) -> Result<(), String> {
    let bin = app
        .path()
        .resolve("dblockd", BaseDirectory::Resource)
        .map_err(|e| e.to_string())?;
    if !bin.exists() {
        return Err(
            "Esta compilación no incluye el servicio. Usa scripts/install.sh o el instalador .pkg."
                .into(),
        );
    }
    let bin = bin.to_string_lossy().into_owned();
    run_service_script(
        &app,
        &["install", &bin],
        "Distraction Block necesita instalar su servicio del sistema.",
    )
    .await
}

/// Uninstalls the service (the daemon refuses nothing here: the UI only
/// offers it while protection is off).
#[tauri::command]
async fn uninstall_service(app: tauri::AppHandle) -> Result<(), String> {
    run_service_script(
        &app,
        &["uninstall"],
        "Distraction Block va a desinstalar su servicio del sistema.",
    )
    .await
}

fn main() {
    let background = std::env::args().any(|a| a == BACKGROUND_FLAG);
    tauri::Builder::default()
        .setup(move |app| {
            if background {
                hide_main(app.handle());
            } else {
                show_main(app.handle());
            }
            watch_attempts(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the main window only hides it (Cmd+Q still quits).
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    api.prevent_close();
                    hide_main(window.app_handle());
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            request_unlock,
            cancel_unlock,
            update_settings,
            get_history,
            set_protection,
            request_deactivation,
            cancel_deactivation,
            install_service,
            uninstall_service,
            dismiss_notice,
            open_network
        ])
        .build(tauri::generate_context!())
        .expect("error al iniciar Distraction Block")
        .run(|app, event| {
            // Opening the app again (Finder, Spotlight, Dock) shows the window.
            if let RunEvent::Reopen { .. } = event {
                show_main(app);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(attempt: Option<(u64, i64)>, now: i64) -> Status {
        let raw = serde_json::json!({
            "now": now, "networks": [], "next_ladder_step_min": 5, "ladder_preview": [],
            "ladder_available": false, "unlocks_today": 0, "protection": {},
            "settings": Settings::default(), "locked_reason": null, "limit_max_min": 240,
            "limit_step_min": 5, "mode": "dev", "problems": [],
            "blocked_attempt": attempt.map(|(id, at)| serde_json::json!({
                "id": id, "network_id": "instagram", "host": "instagram.com", "at": at
            })),
        });
        serde_json::from_value(raw).unwrap()
    }

    #[test]
    fn new_attempts_notify_once_and_only_when_fresh() {
        let mut seen = None;
        assert!(new_attempt(&mut seen, &status(None, 100)).is_none());
        assert_eq!(
            new_attempt(&mut seen, &status(Some((1, 100)), 101))
                .unwrap()
                .id,
            1
        );
        assert!(
            new_attempt(&mut seen, &status(Some((1, 100)), 102)).is_none(),
            "already shown"
        );
        assert_eq!(
            new_attempt(&mut seen, &status(Some((2, 200)), 200 + NOTICE_FRESH_SECS))
                .unwrap()
                .id,
            2
        );
        // Daemon restarted: ids start again but the attempt is new.
        assert_eq!(
            new_attempt(&mut seen, &status(Some((1, 300)), 300))
                .unwrap()
                .at,
            300
        );
        // Stale when first seen (e.g. the app just started): remembered, not shown.
        let mut fresh = None;
        assert!(
            new_attempt(&mut fresh, &status(Some((5, 100)), 101 + NOTICE_FRESH_SECS)).is_none()
        );
        assert_eq!(fresh, Some((5, 100)));
    }

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("/a b/c'd"), r"'/a b/c'\''d'");
        assert_eq!(applescript_escape(r#"a"b\c"#), r#"a\"b\\c"#);
    }
}
