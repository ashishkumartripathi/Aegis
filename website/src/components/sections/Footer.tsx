import { ShieldCheck } from "lucide-react";
import { scrollToId } from "../motion/SmoothScroll";

const COLUMNS = [
  {
    title: "Product",
    links: [
      { label: "Architecture", id: "architecture" },
      { label: "Vibe suite", id: "vibe" },
      { label: "Download", id: "download" },
    ],
  },
  {
    title: "Integrations",
    links: [
      { label: "Antigravity", id: "mcp" },
      { label: "Claude Code", id: "mcp" },
      { label: "Codex", id: "mcp" },
      { label: "Cursor & Windsurf", id: "mcp" },
    ],
  },
  {
    title: "Docs",
    links: [
      { label: "MCP & CLI", id: "mcp" },
      { label: "Simulator", id: "theatre" },
      { label: "Top", id: "top" },
    ],
  },
];

export default function Footer() {
  return (
    <footer className="relative overflow-hidden border-t border-hair bg-carbon/30">
      {/* Kinetic band */}
      <div className="overflow-hidden border-b border-hair py-4">
        <div className="marquee-track">
          {[0, 1].map((copy) => (
            <div key={copy} className="flex shrink-0 items-center gap-6 pr-6">
              {[0, 1, 2].map((item) => (
                <span
                  key={item}
                  className="flex items-center gap-6 whitespace-nowrap font-display text-[13px] font-bold uppercase tracking-[0.18em] text-ash/45"
                >
                  let ai build
                  <span className="h-1 w-1 bg-lime/60" />
                  let codeguard verify
                  <span className="h-1 w-1 bg-crimson/60" />
                </span>
              ))}
            </div>
          ))}
        </div>
      </div>

      <div className="mx-auto max-w-[1600px] px-5 py-12 md:px-8">
        <div className="grid gap-10 md:grid-cols-[1.4fr_1fr_1fr_1fr]">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="grid h-9 w-9 place-items-center border border-lime/40 bg-lime/5">
                <ShieldCheck className="h-4.5 w-4.5 text-lime" strokeWidth={2.2} />
              </span>
              <span className="font-display text-[17px] font-bold tracking-[-0.02em] text-chalk">
                CODEGUARD<span className="text-lime">AI</span>
              </span>
            </div>
            <p className="mt-4 max-w-[300px] text-[13px] leading-relaxed text-ash">
              The verification layer for AI-written code. Local by default, deterministic by design.
            </p>
            <div className="mt-5 flex items-center gap-2 border border-hair px-3 py-2">
              <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-lime" />
              <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-ash">
                all systems nominal
              </span>
            </div>
          </div>

          {COLUMNS.map((column) => (
            <div key={column.title}>
              <p className="font-mono text-[9px] uppercase tracking-[0.22em] text-ash/80">
                {column.title}
              </p>
              <ul className="mt-4 space-y-2.5">
                {column.links.map((link) => (
                  <li key={`${column.title}-${link.label}`}>
                    <button
                      onClick={() => {
                        if (link.id === "top") window.scrollTo({ top: 0, behavior: "smooth" });
                        else scrollToId(link.id);
                      }}
                      className="font-mono text-[10px] uppercase tracking-[0.12em] text-ash transition-colors hover:text-lime"
                    >
                      {link.label}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>

        <div className="mt-12 flex flex-wrap items-center justify-between gap-4 border-t border-hair pt-6">
          <p className="font-mono text-[9px] uppercase tracking-[0.16em] text-ash/80">
            © 2026 CodeGuard AI — local-first
          </p>
          <div className="flex items-center gap-5 font-mono text-[9px] uppercase tracking-[0.16em] text-ash/80">
            <span>hook &lt;3ms</span>
            <span>zero network</span>
            <span>apache-2.0</span>
          </div>
        </div>
      </div>
    </footer>
  );
}
