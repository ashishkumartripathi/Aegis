import { useEffect, useState } from "react";

/**
 * A `codeguard://pair?...` link, however it reached the app.
 *
 * Two delivery paths matter:
 *
 * - **Browser / `tauri://` webview**: the link arrives as ordinary query params
 *   (`?code=123456&host=127.0.0.1:8000`), e.g. after a redirect or a manual paste.
 * - **Installed iOS/Android app**: the OS hands the URL to the deep-link plugin,
 *   which is only present inside the Tauri shell - hence the guarded dynamic
 *   import. A plain web deploy must not pull the plugin into the bundle.
 */
export interface PairingLink {
  code: string;
  host: string | null;
  raw: string;
}

/** `codeguard://pair?code=482913&host=127.0.0.1:8000&v=1` */
export function parsePairingUrl(raw: string): PairingLink | null {
  if (!raw.toLowerCase().startsWith("codeguard:")) return null;
  try {
    const url = new URL(raw);
    const code = url.searchParams.get("code")?.trim() ?? "";
    if (!/^\d{6}$/.test(code)) return null;
    return { code, host: url.searchParams.get("host"), raw };
  } catch {
    return null;
  }
}

function fromLocation(): PairingLink | null {
  if (typeof window === "undefined") return null;
  const params = new URLSearchParams(window.location.search);
  const code = params.get("code")?.trim() ?? "";
  if (!/^\d{6}$/.test(code)) return null;
  return { code, host: params.get("host"), raw: window.location.href };
}

interface DeepLinkModule {
  onOpenUrl: (handler: (urls: string[]) => void) => Promise<() => void>;
  getCurrent: () => Promise<string[] | null>;
}

export function usePairingLink(): PairingLink | null {
  const [link, setLink] = useState<PairingLink | null>(() => fromLocation());

  useEffect(() => {
    const fromQuery = fromLocation();
    if (fromQuery) setLink(fromQuery);

    if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) return;

    let dispose: (() => void) | undefined;
    let cancelled = false;

    void (async () => {
      try {
        const plugin = (await import("@tauri-apps/plugin-deep-link")) as unknown as DeepLinkModule;
        const pending = await plugin.getCurrent();
        const cold = pending?.find((url) => url.startsWith("codeguard:"));
        if (cold && !cancelled) setLink(parsePairingUrl(cold));

        const unlisten = await plugin.onOpenUrl((urls) => {
          const warm = urls.find((url) => url.startsWith("codeguard:"));
          if (warm) setLink(parsePairingUrl(warm));
        });
        if (cancelled) unlisten();
        else dispose = unlisten;
      } catch {
        /* plugin not installed (web build) - query params are the only path */
      }
    })();

    return () => {
      cancelled = true;
      dispose?.();
    };
  }, []);

  return link;
}
