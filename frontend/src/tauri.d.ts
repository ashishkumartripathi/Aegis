export {};

declare global {
  interface Window {
    /** Present only when the app is running inside the Tauri webview. */
    __TAURI_INTERNALS__?: unknown;
  }
}
