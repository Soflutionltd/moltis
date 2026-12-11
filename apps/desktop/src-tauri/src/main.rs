use serde::Serialize;
use std::{
    net::{SocketAddr, TcpStream},
    process::Command,
    time::Duration,
};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager, WebviewUrl, WebviewWindowBuilder,
};
use url::Url;

const MOLTIS_URL: &str = "https://127.0.0.1:57791";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServiceStatus {
    running: bool,
    pid: Option<u32>,
    url: String,
    last_error: Option<String>,
}

#[tauri::command]
fn get_status() -> ServiceStatus {
    service_status(None)
}

#[tauri::command]
fn start_service() -> Result<ServiceStatus, String> {
    run_moltis(["service", "start"])?;
    Ok(service_status(None))
}

#[tauri::command]
fn stop_service() -> Result<ServiceStatus, String> {
    run_moltis(["service", "stop"])?;
    Ok(service_status(None))
}

#[tauri::command]
fn restart_service() -> Result<ServiceStatus, String> {
    run_moltis(["service", "restart"])?;
    Ok(service_status(None))
}

#[tauri::command]
fn open_moltis_ui(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("moltis") {
        window.show().map_err(|error| error.to_string())?;
        window.set_focus().map_err(|error| error.to_string())?;
        return Ok(());
    }

    let url = Url::parse(MOLTIS_URL).map_err(|error| error.to_string())?;
    WebviewWindowBuilder::new(&app, "moltis", WebviewUrl::External(url))
        .title("Nexa Gateway")
        .inner_size(1180.0, 820.0)
        .min_inner_size(760.0, 620.0)
        .resizable(true)
        .center()
        .build()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            build_tray(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            open_moltis_ui,
            restart_service,
            start_service,
            stop_service
        ])
        .build(tauri::generate_context!())
        .expect("failed to build Nexa Desktop")
        .run(|_, _| {});
}

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "open", "Open Nexa", true, None::<&str>)?;
    let ui_item = MenuItem::with_id(app, "ui", "Open Gateway UI", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit Nexa", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &ui_item, &quit_item])?;

    TrayIconBuilder::new()
        .icon(Image::new_owned(nexa_icon_rgba(), 32, 32))
        .tooltip("Nexa")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            "ui" => {
                let _ = open_moltis_ui(app.clone());
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if let Some(window) = tray.app_handle().get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
        })
        .build(app)?;
    Ok(())
}

fn service_status(last_error: Option<String>) -> ServiceStatus {
    let running = port_open(57791);
    ServiceStatus {
        running,
        pid: service_pid(),
        url: MOLTIS_URL.to_string(),
        last_error,
    }
}

fn service_pid() -> Option<u32> {
    let output = Command::new("launchctl")
        .args(["print", "gui/501/org.moltis.gateway"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("pid = ")
            .and_then(|pid| pid.parse().ok())
    })
}

fn run_moltis<const N: usize>(args: [&str; N]) -> Result<(), String> {
    let status = Command::new("/opt/homebrew/bin/moltis")
        .args(args)
        .status()
        .map_err(|error| error.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("moltis command exited with status {status}"))
    }
}

fn port_open(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(180)).is_ok()
}

fn nexa_icon_rgba() -> Vec<u8> {
    let mut pixels = vec![0_u8; 32 * 32 * 4];
    for y in 0..32 {
        for x in 0..32 {
            let idx = (y * 32 + x) * 4;
            let dx = x as f32 - 16.0;
            let dy = y as f32 - 16.0;
            let dist = (dx * dx + dy * dy).sqrt();
            let orbit = ((dx * 0.72 + dy * 0.28).powi(2) / 130.0
                + (dy * 0.72 - dx * 0.28).powi(2) / 26.0
                - 1.0)
                .abs()
                < 0.11;
            let core = dist < 4.9;
            let satellite = ((x as i32 - 24).pow(2) + (y as i32 - 10).pow(2)) < 10;
            let lit = orbit || core || satellite;
            pixels[idx] = if core { 245 } else if lit { 184 } else { 0 };
            pixels[idx + 1] = if lit { 255 } else { 0 };
            pixels[idx + 2] = if core { 232 } else if lit { 67 } else { 0 };
            pixels[idx + 3] = if lit { 255 } else { 0 };
        }
    }
    pixels
}
