export type OsId = "windows" | "macos" | "linux" | "ios" | "android";

export interface DetectedOs {
  id: OsId;
  label: string;
  arch: string;
}

/**
 * Detect the visitor's platform so the primary CTA names the right build.
 * Anything unrecognised falls back to Windows rather than guessing, and mobile
 * platforms are resolved before desktop ones because Android UAs contain "Linux".
 */
export function detectOs(): DetectedOs {
  if (typeof navigator === "undefined") {
    return { id: "windows", label: "Windows", arch: "x64" };
  }

  const ua = navigator.userAgent;
  const platform = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData
    ?.platform;

  if (/Android/i.test(ua)) return { id: "android", label: "Android", arch: "Google Play" };
  if (/iPhone|iPad|iPod/i.test(ua) || (platform === "iOS" && /Mobile/i.test(ua))) {
    return { id: "ios", label: "iOS", arch: "iPhone & iPad" };
  }
  if (/Macintosh|Mac OS X/i.test(ua) || platform === "macOS") {
    return { id: "macos", label: "macOS", arch: "Universal" };
  }
  if (/Linux|X11/i.test(ua) || platform === "Linux") {
    return { id: "linux", label: "Linux", arch: "x64" };
  }
  return { id: "windows", label: "Windows", arch: "x64" };
}

export const OS_ORDER: OsId[] = ["windows", "macos", "linux", "ios", "android"];
