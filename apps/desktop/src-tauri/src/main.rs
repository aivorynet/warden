//! Aivory Warden desktop app. It is a front end to the background daemon and never holds
//! the vault. Every command goes through `warden_ipc::Client` with the own Full token.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod daemon;
mod prefs;
mod review;
mod tray;

use daemon::Daemon;
use prefs::Prefs;
use serde::Serialize;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_autostart::ManagerExt;

type Shared<'a> = State<'a, Arc<Daemon>>;

/// The app preferences and the file that holds them.
struct PrefStore {
    path: PathBuf,
    prefs: Mutex<Prefs>,
}

impl PrefStore {
    fn get(&self) -> Prefs {
        self.prefs.lock().map(|p| p.clone()).unwrap_or_default()
    }
}

/// The App section of Settings: the preferences plus the two login entries, read from the OS.
#[derive(Debug, Serialize)]
struct AppPrefs {
    #[serde(flatten)]
    prefs: Prefs,
    /// The OS opens the desktop app at login.
    open_at_login: bool,
    /// The background service (rotation) starts at login.
    service_installed: bool,
}

#[tauri::command]
async fn app_prefs(
    app: AppHandle,
    store: State<'_, PrefStore>,
    d: Shared<'_>,
) -> Result<AppPrefs, String> {
    Ok(AppPrefs {
        prefs: store.get(),
        open_at_login: match packaged_alias() {
            Some(_) => login_entry_exists(),
            None => app.autolaunch().is_enabled().unwrap_or(false),
        },
        service_installed: d.service_installed().await.unwrap_or(false),
    })
}

/// Save the preferences and apply them at once (tray icon visible or not).
#[tauri::command]
fn set_app_prefs(app: AppHandle, store: State<'_, PrefStore>, prefs: Prefs) -> Result<(), String> {
    prefs.save(&store.path)?;
    tray::set_visible(&app, prefs.show_tray);
    if let Ok(mut p) = store.prefs.lock() {
        *p = prefs;
    }
    Ok(())
}

/// Add or remove the login entry of the desktop app. It starts the app with `--hidden`.
#[tauri::command]
fn set_open_at_login(app: AppHandle, on: bool) -> Result<(), String> {
    if let Some(alias) = packaged_alias() {
        return set_login_entry(on.then_some(alias.as_path()));
    }
    let l = app.autolaunch();
    if on { l.enable() } else { l.disable() }.map_err(|e| e.to_string())
}

/// Name of the login entry of the desktop app (the daemon uses `AivoryWarden`).
const LOGIN_ENTRY: &str = "Aivory Warden";
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

/// The app alias of the CLI when the desktop app runs from the Store package. The package
/// path changes with each update, and only the CLI has an alias, so the login entry runs
/// `aivory-warden open-app --hidden`.
fn packaged_alias() -> Option<PathBuf> {
    let cli = std::env::current_exe()
        .ok()?
        .with_file_name("aivory-warden.exe");
    let local = std::env::var_os("LOCALAPPDATA")?;
    aivory_warden::packaged::alias_for(&cli, std::path::Path::new(&local))
}

fn reg(args: &[&str]) -> Result<std::process::Output, String> {
    let mut c = std::process::Command::new("reg");
    c.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c.output().map_err(|e| e.to_string())
}

fn login_entry_exists() -> bool {
    reg(&["query", RUN_KEY, "/v", LOGIN_ENTRY]).is_ok_and(|o| o.status.success())
}

/// Write (`Some(alias)`) or remove (`None`) the login entry. It starts the app in the tray.
fn set_login_entry(alias: Option<&std::path::Path>) -> Result<(), String> {
    let out = match alias {
        Some(a) => {
            let cmd = format!("\"{}\" open-app {}", a.display(), prefs::HIDDEN_FLAG);
            reg(&[
                "add",
                RUN_KEY,
                "/v",
                LOGIN_ENTRY,
                "/t",
                "REG_SZ",
                "/d",
                &cmd,
                "/f",
            ])?
        }
        None if !login_entry_exists() => return Ok(()),
        None => reg(&["delete", RUN_KEY, "/v", LOGIN_ENTRY, "/f"])?,
    };
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

/// Remove the background service. Rotation stops until the service runs again.
#[tauri::command]
async fn remove_service(d: Shared<'_>) -> Result<(), String> {
    d.remove_service().await
}

/// What the UI needs to choose its first screen.
#[derive(Debug, Serialize)]
struct AppState {
    daemon_up: bool,
    vault_exists: bool,
    status: Option<Value>,
    error: Option<String>,
    /// Name of this computer, the default device name.
    computer_name: String,
}

fn computer_name() -> String {
    gethostname::gethostname()
        .to_string_lossy()
        .trim()
        .to_owned()
}

#[tauri::command]
async fn app_state(d: Shared<'_>) -> Result<AppState, String> {
    let vault_exists = d.vault_exists();
    match d.call(serde_json::json!({ "type": "status" })).await {
        Ok(status) => Ok(AppState {
            daemon_up: true,
            vault_exists,
            status: Some(status),
            error: None,
            computer_name: computer_name(),
        }),
        Err(e) => Ok(AppState {
            daemon_up: false,
            vault_exists,
            status: None,
            error: Some(e),
            computer_name: computer_name(),
        }),
    }
}

/// Forward one request to the daemon. Only a fixed list of request types passes.
#[tauri::command]
async fn daemon_call(d: Shared<'_>, request: Value) -> Result<Value, String> {
    d.call(request).await
}

/// Whether the OS user check exists on this device, and its name for the button.
#[derive(Debug, Serialize)]
struct QuickInfo {
    available: bool,
    label: &'static str,
}

#[tauri::command]
async fn quick_unlock_info() -> Result<QuickInfo, String> {
    tokio::task::spawn_blocking(|| {
        let v = warden_verify::platform();
        QuickInfo {
            available: v.available(),
            label: v.label(),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

/// Run the OS user check on the main window, then ask the daemon for a quick unlock.
#[tauri::command]
async fn quick_unlock(d: Shared<'_>, window: tauri::WebviewWindow) -> Result<Value, String> {
    #[cfg(windows)]
    let hwnd = window.hwnd().ok().map(|h| h.0 as isize);
    #[cfg(not(windows))]
    let hwnd = {
        let _ = &window;
        None
    };
    d.quick_unlock(hwnd).await
}

#[tauri::command]
async fn sign_pledge(d: Shared<'_>) -> Result<(), String> {
    d.sign_pledge().await
}

#[tauri::command]
async fn init_vault(
    d: Shared<'_>,
    password: String,
    device_name: String,
) -> Result<daemon::Kit, String> {
    d.init_vault(password, device_name).await
}

#[tauri::command]
async fn start_service(d: Shared<'_>) -> Result<(), String> {
    d.start_service().await
}

#[tauri::command]
async fn run_daemon(d: Shared<'_>) -> Result<(), String> {
    d.run_daemon().await
}

/// Show and focus the main window. With a route (`inbox`, `settings`, or an item id) the
/// main window opens that screen. The tray popup uses this.
#[tauri::command]
fn show_main(app: AppHandle, route: Option<String>) {
    tray::show_main(&app);
    if let Some(r) = route {
        let _ = app.emit("navigate", r);
    }
}

/// Path of the rating request state, next to the app preferences.
struct ReviewPath(PathBuf);

/// True when the running binary comes from the Microsoft Store package.
fn store_build() -> bool {
    cfg!(windows)
        && std::env::current_exe().is_ok_and(|exe| aivory_warden::packaged::is_packaged(&exe))
}

/// True when the window shall show the rating request now.
#[tauri::command]
fn review_due(path: State<'_, ReviewPath>) -> bool {
    review::take(
        &path.0,
        store_build(),
        chrono::Utc::now(),
        env!("CARGO_PKG_VERSION"),
    )
}

/// Open the review page in the Microsoft Store.
#[tauri::command]
fn open_store_review() -> Result<(), String> {
    open::that(review::REVIEW_LINK).map_err(|e| e.to_string())
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err("only https links open".into());
    }
    open::that(url).map_err(|e| e.to_string())
}

/// The provider catalog for the add form (the newer of the bundled and the fetched copy).
#[tauri::command]
fn provider_catalog() -> Result<Value, String> {
    let paths = aivory_warden::Paths::discover().map_err(|e| e.to_string())?;
    let cat = warden_providers::catalog::load(Some(&paths.config));
    Ok(warden_providers::catalog::ui_json(&cat))
}

/// Fetch the newest provider catalog. Returns `{old, new}` dates.
#[tauri::command]
async fn provider_catalog_update() -> Result<Value, String> {
    let paths = aivory_warden::Paths::discover().map_err(|e| e.to_string())?;
    let (old, new, _) = warden_providers::catalog::update_cache(
        &paths.config,
        warden_providers::catalog::UPDATE_URL,
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "old": old, "new": new }))
}

/// The AI tools that Warden can connect, and their state.
#[tauri::command]
async fn mcp_setup_list() -> Result<Vec<Value>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let env = aivory_warden::mcp_setup::Env::real().map_err(|e| e.to_string())?;
        Ok(aivory_warden::mcp_setup::list(&env)
            .into_iter()
            .map(|s| {
                serde_json::json!({
                    "id": s.id, "name": s.name, "installed": s.installed,
                    "connected": s.connected, "config": s.config.display().to_string(),
                })
            })
            .collect())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Connect the listed clients. One entry per client: `{id, ok, message}`.
#[tauri::command]
async fn mcp_setup_connect(ids: Vec<String>) -> Result<Vec<Value>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use aivory_warden::mcp_setup as m;
        let env = m::Env::real().map_err(|e| e.to_string())?;
        let paths = aivory_warden::Paths::discover().map_err(|e| e.to_string())?;
        let bin = m::binary_path().map_err(|e| e.to_string())?;
        Ok(ids
            .iter()
            .map(|id| match m::add(&env, &paths, id, &bin) {
                Ok(o) => serde_json::json!({
                    "id": id, "ok": true,
                    "message": if o == m::Outcome::AlreadyConnected { "already connected" } else { "connected" },
                }),
                Err(e) => serde_json::json!({ "id": id, "ok": false, "message": e.to_string() }),
            })
            .collect())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Remove the Warden entry from one client and unpair it.
#[tauri::command]
async fn mcp_setup_remove(id: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let env = aivory_warden::mcp_setup::Env::real().map_err(|e| e.to_string())?;
        let paths = aivory_warden::Paths::discover().map_err(|e| e.to_string())?;
        aivory_warden::mcp_setup::remove(&env, &paths, &id)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

fn main() {
    let daemon = match Daemon::discover() {
        Ok(d) => Arc::new(d),
        Err(e) => {
            eprintln!("aivory-warden-desktop: {e}");
            std::process::exit(1);
        }
    };
    let (store, review_path) = match aivory_warden::Paths::discover() {
        Ok(p) => {
            let path = prefs::path(&p.config);
            let review_path = review::path(&p.config);
            review::remember_first_seen(&review_path, chrono::Utc::now());
            let store = PrefStore {
                prefs: Mutex::new(Prefs::load(&path)),
                path,
            };
            (store, ReviewPath(review_path))
        }
        Err(e) => {
            eprintln!("aivory-warden-desktop: {e}");
            std::process::exit(1);
        }
    };
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            tray::show_main(app);
        }))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![prefs::HIDDEN_FLAG]),
        ))
        .manage(daemon)
        .manage(store)
        .manage(review_path)
        .invoke_handler(tauri::generate_handler![
            app_state,
            daemon_call,
            quick_unlock_info,
            quick_unlock,
            sign_pledge,
            init_vault,
            start_service,
            run_daemon,
            remove_service,
            app_prefs,
            set_app_prefs,
            set_open_at_login,
            open_url,
            review_due,
            open_store_review,
            provider_catalog,
            provider_catalog_update,
            show_main,
            mcp_setup_list,
            mcp_setup_connect,
            mcp_setup_remove
        ])
        .on_window_event(|window, event| {
            // Only the main window decides about quit. The tray popup handles its own close.
            if window.label() != "main" {
                return;
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                if app.state::<PrefStore>().get().hide_on_close() {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    // Without a tray the app quits. The daemon keeps running.
                    app.exit(0);
                }
            }
        })
        .setup(|app| {
            let p = app.state::<PrefStore>().get();
            tray::build(app.handle())?;
            tray::set_visible(app.handle(), p.show_tray);
            let args: Vec<String> = std::env::args().collect();
            if !p.start_in_tray(&args) {
                tray::show_main(app.handle());
            }
            // The browser extension works without a terminal step: register its native host
            // on every start. This also fixes the host path after an update.
            let d = app.state::<Arc<Daemon>>().inner().clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = d.register_extension().await {
                    eprintln!("aivory-warden-desktop: browser extension not registered: {e}");
                }
            });
            // The browser extension adds tokens through the daemon, which has no push channel.
            // Poll the counts and tell the UI to refresh when they change. No OS notification:
            // the app has no notification plugin.
            let app_handle = app.handle().clone();
            let d = app.state::<Arc<Daemon>>().inner().clone();
            tauri::async_runtime::spawn(async move {
                let mut last: Option<(u64, u64)> = None;
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    let Ok(s) = d.call(serde_json::json!({ "type": "status" })).await else {
                        continue;
                    };
                    let now = (
                        s["item_count"].as_u64().unwrap_or(0),
                        s["inbox_count"].as_u64().unwrap_or(0),
                    );
                    if last.is_some_and(|l| l != now) {
                        let _ = app_handle.emit("state-changed", ());
                    }
                    last = Some(now);
                }
            });
            Ok(())
        })
        .run(tauri::generate_context!())
        .unwrap_or_else(|e| {
            eprintln!("aivory-warden-desktop: {e}");
            std::process::exit(1);
        });
}
