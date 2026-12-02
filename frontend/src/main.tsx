import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";

/**
 * A Tauri window that fails to boot is indistinguishable from a hung one: the
 * viewport is just background colour. Everything below exists to turn a silent
 * failure into a readable one.
 */

const PANEL_STYLE: Partial<CSSStyleDeclaration> = {
  minHeight: "100vh",
  display: "flex",
  flexDirection: "column",
  alignItems: "center",
  justifyContent: "center",
  gap: "12px",
  padding: "32px",
  boxSizing: "border-box",
  fontFamily:
    'ui-sans-serif, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
  textAlign: "center",
};

function isDark(): boolean {
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
}

/** Replace the whole tree with a legible error card. Safe to call twice. */
function showFatalPanel(title: string, detail: string): void {
  const root = document.getElementById("root");
  if (!root) return;

  const dark = isDark();
  const panel = document.createElement("div");
  Object.assign(panel.style, PANEL_STYLE, {
    background: dark ? "#090d16" : "#f8fafc",
    color: dark ? "#cbd5e1" : "#334155",
  });
  panel.setAttribute("role", "alert");

  const heading = document.createElement("p");
  heading.textContent = title;
  Object.assign(heading.style, {
    margin: "0",
    fontSize: "15px",
    fontWeight: "600",
  });

  const body = document.createElement("pre");
  body.textContent = detail;
  Object.assign(body.style, {
    margin: "0",
    maxWidth: "720px",
    maxHeight: "240px",
    overflow: "auto",
    padding: "12px 14px",
    borderRadius: "10px",
    border: `1px solid ${dark ? "#1e293b" : "#e2e8f0"}`,
    background: dark ? "#0f172a" : "#ffffff",
    fontSize: "12px",
    lineHeight: "1.55",
    textAlign: "left",
    whiteSpace: "pre-wrap",
    wordBreak: "break-word",
  });

  const hint = document.createElement("p");
  hint.textContent =
    "The console could not start. Reload to retry; if it keeps failing, run `aegis health` in a terminal.";
  Object.assign(hint.style, { margin: "0", fontSize: "12.5px", opacity: "0.72" });

  const reload = document.createElement("button");
  reload.textContent = "Reload console";
  reload.addEventListener("click", () => window.location.reload());
  Object.assign(reload.style, {
    marginTop: "4px",
    padding: "8px 16px",
    borderRadius: "8px",
    border: "1px solid transparent",
    background: "#4d7c0f",
    color: "#f8fafc",
    fontSize: "13px",
    fontWeight: "600",
    cursor: "pointer",
  });

  panel.append(heading, body, hint, reload);
  root.replaceChildren(panel);
  console.error(`[aegis] ${title}`, detail);
}

/** Errors thrown outside React's tree still deserve to be visible. */
function installGlobalErrorHandlers(): void {
  window.addEventListener("error", (event) => {
    // Resource errors (a <link> or <script> that 404s) arrive without `error`.
    if (!event.error) return;
    const error = event.error as Error;
    showFatalPanel("Aegis console crashed on startup", error.stack ?? String(error));
  });

  window.addEventListener("unhandledrejection", (event) => {
    const reason = event.reason as unknown;
    const detail =
      reason instanceof Error ? (reason.stack ?? reason.message) : String(reason);
    showFatalPanel("Aegis console hit an unhandled error", detail);
  });
}

type BoundaryProps = { children: React.ReactNode };
type BoundaryState = { error: Error | null };

/** Catches render-time failures so the fallback is a card, not a blank window. */
class ConsoleErrorBoundary extends React.Component<BoundaryProps, BoundaryState> {
  state: BoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): BoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    console.error("[aegis] console render failed", error, info.componentStack);
  }

  render(): React.ReactNode {
    if (this.state.error) {
      return (
        <div style={PANEL_STYLE as React.CSSProperties}>
          <p style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>
            Aegis console failed to render
          </p>
          <pre
            style={{
              margin: 0,
              maxWidth: 720,
              maxHeight: 240,
              overflow: "auto",
              padding: "12px 14px",
              borderRadius: 10,
              border: "1px solid #1e293b",
              fontSize: 12,
              lineHeight: 1.55,
              textAlign: "left",
              whiteSpace: "pre-wrap",
            }}
          >
            {this.state.error.stack ?? this.state.error.message}
          </pre>
          <button
            type="button"
            onClick={() => window.location.reload()}
            style={{
              padding: "8px 16px",
              borderRadius: 8,
              border: "1px solid transparent",
              background: "#4d7c0f",
              color: "#f8fafc",
              fontSize: 13,
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            Reload console
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

installGlobalErrorHandlers();

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ConsoleErrorBoundary>
      <App />
    </ConsoleErrorBoundary>
  </React.StrictMode>,
);
