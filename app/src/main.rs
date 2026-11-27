//! Distraction Block GUI: Tauri commands proxy to the dblockd Unix socket.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use dblock::ipc::{client_sockets, request_any, Mode, Request, Response};
use dblock::settings::Settings;
use tauri::path::BaseDirectory;
use tauri::Manager;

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
    tauri::Builder::default()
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
            uninstall_service
        ])
        .run(tauri::generate_context!())
        .expect("error al iniciar Distraction Block");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("/a b/c'd"), r"'/a b/c'\''d'");
        assert_eq!(applescript_escape(r#"a"b\c"#), r#"a\"b\\c"#);
    }
}
