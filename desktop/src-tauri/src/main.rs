// Hide the console window in release builds; the app lives in the tray.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    codeguard_desktop_lib::run()
}
