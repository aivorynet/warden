//! The tray icon. A left click toggles the popup window. The menu has Open, Rotate, Inbox, Settings, Lock, Quit.

use crate::daemon::Daemon;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, Rect, WebviewUrl, WebviewWindowBuilder,
    WindowEvent,
};

/// Label of the tray popup window.
const POPUP: &str = "tray";
/// Size of the popup in logical pixels. It matches the design.
const POPUP_SIZE: (f64, f64) = (360.0, 440.0);
/// A click on the tray icon this soon after the popup hid does not show it again.
/// The click itself takes the focus away and hides the popup first.
const REHIDE_MS: u64 = 300;
/// Time of the last hide, in ms since the Unix epoch.
static LAST_HIDE: AtomicU64 = AtomicU64::new(0);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Hide the tray popup, if it exists.
pub fn hide_popup(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(POPUP) {
        let _ = w.hide();
    }
}

/// Create the hidden popup window once. It loads the app UI with the `#tray` route.
fn create_popup(app: &AppHandle) -> tauri::Result<()> {
    let w = WebviewWindowBuilder::new(app, POPUP, WebviewUrl::App("index.html#tray".into()))
        .title("Aivory Warden")
        .inner_size(POPUP_SIZE.0, POPUP_SIZE.1)
        .resizable(false)
        .maximizable(false)
        .minimizable(false)
        .decorations(false)
        .shadow(true)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible(false)
        .focused(false)
        .build()?;
    let win = w.clone();
    w.on_window_event(move |event| match event {
        WindowEvent::Focused(false) => {
            LAST_HIDE.store(now_ms(), Ordering::Relaxed);
            let _ = win.hide();
        }
        WindowEvent::CloseRequested { api, .. } => {
            // Never close this window. Quit and close-to-tray logic belong to the main window.
            api.prevent_close();
            let _ = win.hide();
        }
        _ => {}
    });
    Ok(())
}

/// Show the popup near the tray icon, or hide it when it is visible.
fn toggle_popup(app: &AppHandle, icon: Rect) {
    let Some(w) = app.get_webview_window(POPUP) else {
        return;
    };
    if w.is_visible().unwrap_or(false) {
        let _ = w.hide();
        return;
    }
    if now_ms().saturating_sub(LAST_HIDE.load(Ordering::Relaxed)) < REHIDE_MS {
        return;
    }
    place_popup(app, &w, icon);
    let _ = w.show();
    let _ = w.set_focus();
    let _ = app.emit("tray-shown", ());
}

/// Put the popup above or below the tray icon and keep it inside the work area.
fn place_popup(app: &AppHandle, w: &tauri::WebviewWindow, icon: Rect) {
    let scale = w.scale_factor().unwrap_or(1.0);
    let pos = icon.position.to_physical::<f64>(scale);
    let size = icon.size.to_physical::<f64>(scale);
    let (cx, cy) = (pos.x + size.width / 2.0, pos.y + size.height / 2.0);
    let Ok(outer) = w.outer_size() else { return };
    let (pw, ph) = (f64::from(outer.width), f64::from(outer.height));
    let Ok(Some(mon)) = app.monitor_from_point(cx, cy) else {
        return;
    };
    let area = mon.work_area();
    let (ax, ay) = (f64::from(area.position.x), f64::from(area.position.y));
    let (aw, ah) = (f64::from(area.size.width), f64::from(area.size.height));
    let gap = 8.0 * scale;
    let x = (cx - pw / 2.0).clamp(ax, (ax + aw - pw).max(ax));
    let y = if cy < ay + ah / 2.0 {
        pos.y + size.height + gap
    } else {
        pos.y - ph - gap
    };
    let y = y.clamp(ay, (ay + ah - ph).max(ay));
    let _ = w.set_position(PhysicalPosition::new(x.round() as i32, y.round() as i32));
}

/// Show and focus the main window. The tray popup hides.
pub fn show_main(app: &AppHandle) {
    hide_popup(app);
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Show or hide the tray icon.
pub fn set_visible(app: &AppHandle, on: bool) {
    if let Some(t) = app.tray_by_id("main") {
        let _ = t.set_visible(on);
    }
}

/// Build the tray and start the refresh task.
pub fn build(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open Warden", true, None::<&str>)?;
    let rotate = MenuItem::with_id(app, "rotate", "Rotate due tokens", true, None::<&str>)?;
    let inbox = MenuItem::with_id(app, "inbox", "Inbox", true, None::<&str>)?;
    let settings = MenuItem::with_id(app, "settings", "Settings", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock now", true, None::<&str>)?;
    let quit = MenuItem::with_id(
        app,
        "quit",
        "Quit app (rotation keeps running)",
        true,
        None::<&str>,
    )?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(
        app,
        &[&open, &rotate, &inbox, &settings, &lock, &sep, &quit],
    )?;
    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("Aivory Warden")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                rect,
                ..
            } = event
            {
                toggle_popup(tray.app_handle(), rect);
            }
        })
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main(app),
            "inbox" => {
                show_main(app);
                let _ = app.emit("navigate", "inbox");
            }
            "settings" => {
                show_main(app);
                let _ = app.emit("navigate", "settings");
            }
            "rotate" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    let d = app.state::<Arc<Daemon>>().inner().clone();
                    rotate_due(&d).await;
                    let _ = app.emit("state-changed", ());
                });
            }
            "lock" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    let d = app.state::<Arc<Daemon>>().inner().clone();
                    let _ = d.call(serde_json::json!({ "type": "lock" })).await;
                    let _ = app.emit("state-changed", ());
                });
            }
            "quit" => app.exit(0),
            _ => {}
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    create_popup(app)?;

    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            let d = app.state::<Arc<Daemon>>().inner().clone();
            let due = due_ids(&d).await.len();
            let count = match d.call(serde_json::json!({ "type": "status" })).await {
                Ok(s) => s["inbox_count"].as_u64().unwrap_or(0),
                Err(_) => 0,
            };
            let _ = rotate.set_text(if due > 0 {
                format!("Rotate due tokens ({due} due)")
            } else {
                "Rotate due tokens".to_owned()
            });
            let _ = inbox.set_text(format!("Inbox ({count} captured)"));
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    });
    Ok(())
}

/// Ids of the items that are due now (auto-rotate on, next rotation in the past).
async fn due_ids(d: &Daemon) -> Vec<String> {
    let Ok(v) = d.call(serde_json::json!({ "type": "list_items" })).await else {
        return Vec::new();
    };
    let now = chrono::Utc::now();
    v["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["auto_rotate"] == true && i["provider"] != "manual")
        .filter(|i| {
            i["next_rotation"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .is_some_and(|t| t <= now)
        })
        .filter_map(|i| i["id"].as_str().map(str::to_owned))
        .collect()
}

async fn rotate_due(d: &Daemon) {
    for id in due_ids(d).await {
        let _ = d
            .call(serde_json::json!({ "type": "rotate_now", "item": id }))
            .await;
    }
}
