import { useEffect, useMemo, useRef, useState } from "react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { prefersReducedMotion } from "../motion/SmoothScroll";

gsap.registerPlugin(ScrollTrigger);

const ACTS = [
  {
    index: "01",
    tag: "hook interception",
    title: "Sub-3ms guard, before the disk",
    body: "Every tool call an agent makes is inspected first. Shell commands and file writes get a verdict — allow, warn, ask, or block — while the decision still costs less than a keystroke.",
    points: ["PreToolUse + PostToolUse", "no agent plugin required", "verdicts in 0.9ms median"],
  },
  {
    index: "02",
    tag: "ast symbol shield",
    title: "Code that references ghosts",
    body: "A static index of every class, function and export in your repo, plus the standard library and your declared manifests. Invented imports are rejected before they are ever written.",
    points: ["zero execution", "18k symbols indexed", "closest-match suggestions"],
  },
  {
    index: "03",
    tag: "libcst remediation",
    title: "Fixes that survive a sandbox",
    body: "Deterministic syntax-tree patches, applied in a throwaway copy, compiled, tested and re-scanned. Only a patch that proves itself is offered for your approval.",
    points: ["formatting preserved", "pytest gate", "human approval required"],
  },
  {
    index: "04",
    tag: "offline first + sync",
    title: "Local speed, portable memory",
    body: "SQLite on every machine keeps scans instant with the network unplugged. Encrypted policy and audit continuity travel with you across desktop and mobile.",
    points: ["zero network calls", "encrypted policy", "audit continuity"],
  },
];

function HookVisual() {
  return (
    <div className="space-y-2">
      {[
        { tool: "write_to_file", verdict: "ALLOW", ms: "1.4ms", tone: "lime" },
        { tool: "run_command rm -rf", verdict: "BLOCK", ms: "0.8ms", tone: "crimson" },
        { tool: "read_file .env", verdict: "ASK", ms: "1.1ms", tone: "chalk" },
        { tool: "edit src/app.py", verdict: "ALLOW", ms: "0.9ms", tone: "lime" },
      ].map((row) => (
        <div key={row.tool} className="flex items-center gap-3 border border-hair bg-obsidian/50 px-3 py-2">
          <code className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-chalk">{row.tool}</code>
          <span
            className={`font-mono text-[9px] uppercase tracking-[0.14em] ${
              row.tone === "lime" ? "text-lime" : row.tone === "crimson" ? "text-crimson" : "text-chalk/70"
            }`}
          >
            {row.verdict}
          </span>
          <span className="font-mono text-[9px] tabular-nums text-ash/80">{row.ms}</span>
        </div>
      ))}
    </div>
  );
}

function AstVisual() {
  return (
    <div className="space-y-2">
      {[
        { code: "from database import Database", ok: true },
        { code: "from database import UserAuthManager", ok: false },
        { code: "from models import User, Session", ok: true },
      ].map((row) => (
        <div
          key={row.code}
          className={`border px-3 py-2 ${
            row.ok ? "border-lime/25 bg-lime/[0.04]" : "border-crimson/40 bg-crimson/[0.06]"
          }`}
        >
          <code className={`font-mono text-[10.5px] ${row.ok ? "text-chalk/85" : "text-crimson"}`}>
            {row.code}
          </code>
          <p className="mt-1 font-mono text-[8.5px] uppercase tracking-[0.14em] text-ash/80">
            {row.ok ? "resolved in symbol index" : "not found · closest: Database, get_connection"}
          </p>
        </div>
      ))}
    </div>
  );
}

function PatchVisual() {
  return (
    <div className="space-y-3">
      <div className="border border-hair bg-obsidian/60">
        <div className="border-b border-hair px-3 py-1.5">
          <span className="font-mono text-[8.5px] uppercase tracking-[0.16em] text-ash">utils.py:12</span>
        </div>
        <div className="bg-crimson/10 px-3 py-1.5">
          <code className="font-mono text-[10.5px] text-crimson/90">− yaml.load(raw)</code>
        </div>
        <div className="bg-lime/[0.07] px-3 py-1.5">
          <code className="font-mono text-[10.5px] text-lime">+ yaml.safe_load(raw)</code>
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {["syntax ok", "tests ok", "re-scan verified"].map((badge) => (
          <span
            key={badge}
            className="border border-lime/30 bg-lime/5 px-2 py-1 font-mono text-[8.5px] uppercase tracking-[0.14em] text-lime"
          >
            {badge}
          </span>
        ))}
      </div>
    </div>
  );
}

function SyncVisual() {
  return (
    <div className="grid grid-cols-2 gap-2">
      {["windows", "linux", "macos", "ios"].map((os) => (
        <div key={os} className="border border-hair bg-obsidian/50 px-3 py-3">
          <p className="font-mono text-[8.5px] uppercase tracking-[0.16em] text-ash/80">{os}</p>
          <p className="mt-1 font-mono text-[11px] text-chalk">local sqlite</p>
          <div className="mt-2 h-px w-full bg-lime/30" />
        </div>
      ))}
      <div className="col-span-2 flex items-center justify-between border border-lime/25 bg-lime/[0.04] px-3 py-2">
        <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-lime">encrypted sync</span>
        <span className="font-mono text-[9px] text-ash/80">wal · 0 requests</span>
      </div>
    </div>
  );
}

const VISUALS = [HookVisual, AstVisual, PatchVisual, SyncVisual];

export default function PinnedStory() {
  const sectionRef = useRef<HTMLDivElement>(null);
  const contentRef = useRef<HTMLDivElement>(null);
  const reduced = useMemo(prefersReducedMotion, []);
  const [act, setAct] = useState(0);
  const actRef = useRef(0);

  useEffect(() => {
    if (reduced || !sectionRef.current) return;

    const trigger = ScrollTrigger.create({
      trigger: sectionRef.current,
      start: "top top",
      end: "+=320%",
      pin: true,
      scrub: 1,
      anticipatePin: 1,
      onUpdate: (self) => {
        const next = Math.min(ACTS.length - 1, Math.floor(self.progress * ACTS.length));
        if (next !== actRef.current) {
          actRef.current = next;
          setAct(next);
          if (contentRef.current) {
            gsap.fromTo(
              contentRef.current,
              { yPercent: 4, opacity: 0.2 },
              { yPercent: 0, opacity: 1, duration: 0.6, ease: "power3.out" },
            );
          }
        }
      },
    });

    return () => trigger.kill();
  }, [reduced]);

  // A pinned section keeps the spacer measured at the old width; without this,
  // resizing (or a phone rotating) leaves the document wider than the viewport.
  useEffect(() => {
    if (reduced) return;
    let frame = 0;
    const onResize = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => ScrollTrigger.refresh());
    };
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      cancelAnimationFrame(frame);
    };
  }, [reduced]);

  if (reduced) {
    return (
      <section id="architecture" className="border-t border-hair bg-obsidian py-20">
        <div className="mx-auto max-w-[1600px] px-5 md:px-8">
          <p className="font-mono text-[10px] uppercase tracking-[0.26em] text-ash">
            03 · Architecture
          </p>
          <div className="mt-10 space-y-10">
            {ACTS.map((item, index) => {
              const Visual = VISUALS[index];
              return (
                <div key={item.index} className="grid gap-6 border-t border-hair pt-8 lg:grid-cols-2">
                  <div>
                    <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-lime">
                      {item.index} / 04 · {item.tag}
                    </p>
                    <h3 className="mt-3 font-display text-[26px] font-bold leading-tight text-chalk">
                      {item.title}
                    </h3>
                    <p className="mt-3 max-w-[420px] text-[13.5px] leading-relaxed text-ash">{item.body}</p>
                  </div>
                  <Visual />
                </div>
              );
            })}
          </div>
        </div>
      </section>
    );
  }

  const current = ACTS[act];
  const Visual = VISUALS[act];

  return (
    <section id="architecture" ref={sectionRef} className="relative border-t border-hair bg-obsidian">
      <div className="relative flex min-h-screen items-center overflow-hidden">
        <div className="telemetry-grid-fine pointer-events-none absolute inset-0 opacity-40" />

        <div className="mx-auto w-full max-w-[1600px] px-5 py-24 md:px-8">
          <div className="flex items-center justify-between border-b border-hair pb-5">
            <p className="font-mono text-[10px] uppercase tracking-[0.26em] text-ash">
              03 · Architecture
            </p>
            <div className="flex items-center gap-3">
              <span className="font-mono text-[11px] tabular-nums text-lime">
                {current.index}
                <span className="text-ash/80"> / 04</span>
              </span>
              <div className="flex gap-1">
                {ACTS.map((item, index) => (
                  <span key={item.index} className="h-0.5 w-8 bg-chalk/10">
                    <span
                      className={`block h-full origin-left bg-lime transition-transform duration-500 ${
                        index <= act ? "scale-x-100" : "scale-x-0"
                      }`}
                    />
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div ref={contentRef} className="mt-12 grid items-center gap-10 lg:grid-cols-[1.1fr_0.9fr]">
            <div>
              <p className="font-mono text-[10px] uppercase tracking-[0.22em] text-lime">{current.tag}</p>
              <h2 className="mt-4 max-w-[560px] font-display text-[clamp(1.9rem,3.6vw,3.2rem)] font-bold leading-[0.95] tracking-[-0.035em] text-chalk">
                {current.title}
              </h2>
              <p className="mt-5 max-w-[460px] text-[13.5px] leading-relaxed text-ash">{current.body}</p>

              <ul className="mt-7 space-y-2">
                {current.points.map((point) => (
                  <li key={point} className="flex items-center gap-2.5 font-mono text-[10.5px] uppercase tracking-[0.1em] text-ash">
                    <span className="h-1 w-1 bg-lime" />
                    {point}
                  </li>
                ))}
              </ul>
            </div>

            <div className="border border-hair bg-carbon/50 p-4 backdrop-blur sm:p-5">
              <div className="mb-3 flex items-center justify-between">
                <span className="font-mono text-[9px] uppercase tracking-[0.2em] text-ash/80">
                  act {current.index}
                </span>
                <span className="flex gap-1">
                  <span className="h-1.5 w-1.5 rounded-full bg-crimson/60" />
                  <span className="h-1.5 w-1.5 rounded-full bg-white/20" />
                  <span className="h-1.5 w-1.5 rounded-full bg-lime/70" />
                </span>
              </div>
              <Visual />
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
