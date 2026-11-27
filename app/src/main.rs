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

#[tauri::command]
async fn install_service(app: tauri::AppHandle) -> Result<(), String> {
    let resolve = |name: &str| {
        app.path()
            .resolve(name, BaseDirectory::Resource)
            .map_err(|e| e.to_string())
    };
    let script = resolve("service.sh")?;
    let bin = resolve("dblockd")?;
    if !bin.exists() {
        return Err(
            "Esta compilación no incluye el servicio. Usa scripts/install.sh o el instalador .pkg."
                .into(),
        );
    }
    let cmd = format!(
        "/bin/sh {} install {}",
        sh_quote(&script.to_string_lossy()),
        sh_quote(&bin.to_string_lossy())
    );
    let osa = format!(
        "do shell script \"{}\" with administrator privileges with prompt \"Distraction Block necesita instalar su servicio del sistema.\"",
        applescript_escape(&cmd)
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
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("-128") {
            Err("Instalación cancelada".into())
        } else {
            Err(format!("No se pudo instalar: {}", err.trim()))
        }
    }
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
            install_service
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
