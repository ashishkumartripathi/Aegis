//! CodeGuard AI shell.
//!
//! Desktop (`windows`, `macOS`, `linux`):
//! 1. start the frozen engine sidecar on 127.0.0.1:8000 (unless something already
//!    serves that port), wait until it accepts connections, and kill it on exit;
//!    the sidecar also watches our PID, so a forced kill of the app cannot orphan
//!    the engine;
//! 2. provide a system tray so closing the window keeps protection running;
//! 3. hand the webview a normal browser-like environment for the React console.
//!
//! Mobile (`android`, `ios`) is a **companion**, not a scanner: there is no Python
//! sidecar and no tray, so neither the shell plugin nor the process supervision
//! exists in the mobile build. The app talks to a paired workstation's sync
//! endpoint over the network instead. Everything desktop-only lives behind
//! `#[cfg(not(any(target_os = "android", target_os = "ios")))]` so the mobile
//! target links without dragging in a sidecar it could never run.

pub fn run() {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    desktop::run();

    #[cfg(any(target_os = "android", target_os = "ios"))]
    mobile::run();
}

// ---------------------------------------------------------------------------
// Desktop
// ---------------------------------------------------------------------------
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod desktop {
    use std::net::{SocketAddr, TcpStream};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::TrayIconBuilder;
    use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};
    use tauri_plugin_shell::process::CommandChild;
    use tauri_plugin_shell::ShellExt;

    const ENGINE_HOST: &str = "127.0.0.1";
    const ENGINE_PORT: u16 = 8000;
    const READY_TIMEOUT: Duration = Duration::from_secs(45);

    /// Keeps the spawned sidecar handle so it can be terminated when the app exits.
    #[derive(Default)]
    struct EngineState(Mutex<Option<CommandChild>>);

    fn engine_addr() -> String {
        format!("{ENGINE_HOST}:{ENGINE_PORT}")
    }

    fn engine_port_open() -> bool {
        let Ok(addr) = engine_addr().parse::<SocketAddr>() else {
            return false;
        };
        TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
    }

    fn show_console(app: &AppHandle) {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.show();
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
    }

    /// Spawn the engine and block until it answers, or give up after the timeout.
    fn start_engine(app: &AppHandle) -> Result<(), String> {
        if engine_port_open() {
            // A previous instance (or the developer's own server) already serves the API.
            return Ok(());
        }

        let sidecar = app
            .shell()
            .sidecar("codeguard-engine")
            .map_err(|error| format!("sidecar not found: {error}"))?;

        // Hand the engine our own PID so it can outlive no one: the Python watchdog
        // polls this process and exits when it disappears, which covers a forced kill
        // where RunEvent::Exit never runs.
        let host_pid = std::process::id().to_string();

        let (mut rx, child) = sidecar
            .args([
                "serve",
                "--host",
                ENGINE_HOST,
                "--port",
                "8000",
                "--parent-pid",
                host_pid.as_str(),
            ])
            .spawn()
            .map_err(|error| format!("could not start engine: {error}"))?;

        if let Some(state) = app.try_state::<EngineState>() {
            if let Ok(mut guard) = state.0.lock() {
                *guard = Some(child);
            }
        }

        // Drain the pipe: a full stdout buffer would block the child process.
        tauri::async_runtime::spawn(async move {
            while rx.recv().await.is_some() {}
        });

        let deadline = Instant::now() + READY_TIMEOUT;
        while Instant::now() < deadline {
            if engine_port_open() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(250));
        }

        Err(format!(
            "engine did not answer on {ENGINE_HOST}:{ENGINE_PORT} within {}s",
            READY_TIMEOUT.as_secs()
        ))
    }

    fn build_tray(app: &AppHandle) -> tauri::Result<()> {
        let open = MenuItem::with_id(app, "open", "Open Guardian Console", true, None::<&str>)?;
        let scan = MenuItem::with_id(app, "scan", "Run Quick Scan", true, None::<&str>)?;
        let separator = PredefinedMenuItem::separator(app)?;
        let quit = MenuItem::with_id(app, "quit", "Quit CodeGuard", true, None::<&str>)?;
        let menu = Menu::with_items(app, &[&open, &scan, &separator, &quit])?;

        let mut builder = TrayIconBuilder::with_id("guardian")
            .tooltip("CodeGuard AI — guardian active")
            .menu(&menu)
            .on_menu_event(|app, event| match event.id.as_ref() {
                "open" => show_console(app),
                "scan" => {
                    show_console(app);
                    let _ = app.emit("codeguard:quick-scan", ());
                }
                "quit" => app.exit(0),
                _ => {}
            });

        if let Some(icon) = app.default_window_icon().cloned() {
            builder = builder.icon(icon);
        }
        builder.build(app)?;
        Ok(())
    }

    pub fn run() {
        tauri::Builder::default()
            .plugin(tauri_plugin_shell::init())
            .plugin(tauri_plugin_dialog::init())
            .plugin(tauri_plugin_notification::init())
            .manage(EngineState::default())
            .setup(|app| {
                let handle = app.handle().clone();
                build_tray(&handle)?;
                // The engine takes a few seconds to boot; never block the window on it.
                std::thread::spawn(move || {
                    if let Err(error) = start_engine(&handle) {
                        eprintln!("[codeguard] {error}");
                    }
                });
                Ok(())
            })
            .on_window_event(|window, event| {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    // Closing the console must not switch agent protection off.
                    api.prevent_close();
                    let _ = window.hide();
                }
            })
            .build(tauri::generate_context!())
            .expect("error while building the CodeGuard AI desktop app")
            .run(|app_handle, event| {
                if let RunEvent::Exit = event {
                    if let Some(state) = app_handle.try_state::<EngineState>() {
                        if let Ok(mut guard) = state.0.lock() {
                            if let Some(child) = guard.take() {
                                let _ = child.kill();
                            }
                        }
                    }
                }
            });
    }
}

// ---------------------------------------------------------------------------
// Mobile companion
// ---------------------------------------------------------------------------
#[cfg(any(target_os = "android", target_os = "ios"))]
mod mobile {
    use tauri::Manager;

    pub fn run() {
        tauri::Builder::default()
            .plugin(tauri_plugin_dialog::init())
            .plugin(tauri_plugin_notification::init())
            // Registers the `codeguard://` scheme declared in
            // `tauri.mobile.conf.json`, so scanning the pairing QR opens the app.
            .plugin(tauri_plugin_deep_link::init())
            .setup(|app| {
                let _window = app.get_webview_window("main");
                Ok(())
            })
            .build(tauri::generate_context!())
            .expect("error while building the CodeGuard AI companion")
            .run(|_app_handle, _event| {});
    }
}
