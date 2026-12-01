import { useEffect, useState } from "react";
import { ArrowDownToLine, ShieldCheck } from "lucide-react";
import { scrollToId } from "../motion/SmoothScroll";
import ThemeToggle from "../../theme/ThemeToggle";

const LINKS = [
  { id: "architecture", label: "Architecture" },
  { id: "showcase", label: "The app" },
  { id: "mcp", label: "MCP & CLI" },
  { id: "download", label: "Download" },
];

export default function TelemetryNav() {
  const [scrolled, setScrolled] = useState(false);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const go = (id: string) => {
    setOpen(false);
    scrollToId(id);
  };

  return (
    <header
      className={`fixed inset-x-0 top-0 z-50 transition-colors duration-300 ${
        scrolled
          ? "border-b border-hair bg-obsidian/85 backdrop-blur-xl"
          : "border-b border-transparent"
      }`}
    >
      <div className="mx-auto flex h-16 max-w-[1280px] items-center gap-5 px-5 md:px-8">
        <button
          onClick={() => window.scrollTo({ top: 0, behavior: "smooth" })}
          data-cursor="top"
          className="flex shrink-0 items-center gap-2.5"
          aria-label="CodeGuard AI — back to top"
        >
          <span className="relative grid h-8 w-8 place-items-center rounded-lg border border-lime/35 bg-lime/8">
            <ShieldCheck className="h-4 w-4 text-lime" strokeWidth={2.1} />
          </span>
          <span className="flex flex-col leading-none">
            <span className="text-[15px] font-semibold tracking-[-0.02em] text-chalk">
              CodeGuard <span className="text-lime">AI</span>
            </span>
            <span className="mt-1 font-mono text-[8px] uppercase tracking-[0.18em] text-ash/80">
              verification layer
            </span>
          </span>
        </button>

        <div className="mx-auto hidden items-center gap-2 rounded-full border border-hair bg-carbon/60 px-3 py-1.5 lg:flex">
          <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-lime" />
          <span className="font-mono text-[9.5px] uppercase tracking-[0.14em] text-ash">
            sys online
            <span className="mx-1.5 text-hair-strong">/</span>
            hook <span className="text-lime">&lt;3ms</span>
            <span className="mx-1.5 text-hair-strong">/</span>
            local-first
          </span>
        </div>

        <nav className="ml-auto hidden items-center gap-6 md:flex">
          {LINKS.map((link) => (
            <button
              key={link.id}
              onClick={() => go(link.id)}
              className="group relative py-1 text-[13px] font-medium text-ash transition-colors hover:text-chalk"
            >
              {link.label}
              <span className="absolute inset-x-0 -bottom-0.5 h-px w-0 bg-lime transition-[width] duration-300 group-hover:w-full" />
            </button>
          ))}
        </nav>

        <div className="ml-auto flex items-center gap-2 md:ml-0">
          <ThemeToggle />
          <button
            onClick={() => go("download")}
            className="hidden items-center gap-2 rounded-lg bg-lime px-3.5 py-2 text-[12.5px] font-semibold text-[color:var(--accent-contrast)] transition-transform duration-200 hover:-translate-y-0.5 sm:flex"
          >
            <ArrowDownToLine className="h-3.5 w-3.5" strokeWidth={2.3} />
            Download
          </button>

          <button
            onClick={() => setOpen((value) => !value)}
            className="grid h-9 w-9 place-items-center rounded-lg border border-hair md:hidden"
            aria-expanded={open}
            aria-label="Toggle navigation"
          >
            <span className="flex flex-col gap-1">
              <span
                className={`h-px w-4 bg-chalk transition-transform ${open ? "translate-y-[3px] rotate-45" : ""}`}
              />
              <span
                className={`h-px w-4 bg-chalk transition-transform ${open ? "-translate-y-[3px] -rotate-45" : ""}`}
              />
            </span>
          </button>
        </div>
      </div>

      {open && (
        <div className="border-t border-hair bg-obsidian/95 px-5 py-4 backdrop-blur-xl md:hidden">
          <div className="flex flex-col gap-1">
            {LINKS.map((link) => (
              <button
                key={link.id}
                onClick={() => go(link.id)}
                className="flex items-center justify-between border-b border-hair py-3 text-[13px] font-medium text-ash"
              >
                {link.label}
                <span className="font-mono text-[10px] text-lime">→</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </header>
  );
}
