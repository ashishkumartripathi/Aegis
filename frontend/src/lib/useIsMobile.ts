import { useEffect, useState } from "react";

const QUERY = "(max-width: 767px)";

/**
 * True below 768px, or whenever the console is opened with `?remote=1`.
 *
 * The query flag matters for the Tauri/desktop case: a 1400px browser can still
 * be a "remote companion" window pointed at a workstation on the LAN, and the
 * user should get the touch layout there too.
 */
export function useIsMobile(): boolean {
  const forced =
    typeof window !== "undefined" && new URLSearchParams(window.location.search).get("remote") === "1";

  const [matches, setMatches] = useState(() => {
    if (typeof window === "undefined") return false;
    return window.matchMedia(QUERY).matches;
  });

  useEffect(() => {
    const media = window.matchMedia(QUERY);
    const onChange = (event: MediaQueryListEvent) => setMatches(event.matches);
    media.addEventListener("change", onChange);
    setMatches(media.matches);
    return () => media.removeEventListener("change", onChange);
  }, []);

  return forced || matches;
}

export default useIsMobile;
