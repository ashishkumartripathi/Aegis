import { Moon, Sun } from "lucide-react";
import { useTheme } from "./ThemeProvider";

/** Two-state segmented switch. Both icons stay visible so the target is obvious. */
export default function ThemeToggle({ compact = false }: { compact?: boolean }) {
  const { theme, toggle } = useTheme();
  const dark = theme === "dark";

  return (
    <button
      type="button"
      onClick={toggle}
      aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}
      aria-pressed={dark}
      data-cursor={dark ? "light" : "dark"}
      className={`group relative flex items-center border border-hair bg-carbon/60 transition-colors hover:border-hair-strong ${
        compact ? "h-9 w-9 justify-center" : "gap-1 p-1"
      }`}
    >
      {compact ? (
        dark ? (
          <Moon className="h-3.5 w-3.5 text-chalk" strokeWidth={2} />
        ) : (
          <Sun className="h-3.5 w-3.5 text-chalk" strokeWidth={2} />
        )
      ) : (
        <>
          <span
            className={`grid h-7 w-7 place-items-center transition-colors ${
              dark ? "text-ash" : "bg-lime/15 text-lime"
            }`}
          >
            <Sun className="h-3.5 w-3.5" strokeWidth={2} />
          </span>
          <span
            className={`grid h-7 w-7 place-items-center transition-colors ${
              dark ? "bg-lime/15 text-lime" : "text-ash"
            }`}
          >
            <Moon className="h-3.5 w-3.5" strokeWidth={2} />
          </span>
        </>
      )}
    </button>
  );
}
