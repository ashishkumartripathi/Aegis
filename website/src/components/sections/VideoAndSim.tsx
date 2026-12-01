import { useEffect, useMemo, useRef, useState } from "react";
import { Pause, Play, RotateCcw, ShieldAlert, ShieldCheck } from "lucide-react";
import { prefersReducedMotion } from "../motion/SmoothScroll";
import { scenarioWith, scenarioWithout, simVerdict, type SimKind, type SimLine } from "../../data/integrations";

const GLYPH: Record<SimKind, string> = {
  cmd: "›",
  agent: "◆",
  block: "×",
  ok: "✓",
  warn: "!",
  patch: "±",
  info: "$",
};

const TONE: Record<SimKind, string> = {
  cmd: "text-chalk",
  agent: "text-chalk/80",
  block: "text-crimson",
  ok: "text-lime",
  warn: "text-crimson/80",
  patch: "text-lime/90",
  info: "text-ash",
};

function TerminalLine({ line, animate }: { line: SimLine; animate: boolean }) {
  return (
    <div
      className={`flex items-start gap-2.5 border-b border-hair/50 px-3 py-2 last:border-0 ${
        animate ? "animate-[fadeUp_0.35s_ease-out]" : ""
      }`}
    >
      <span className={`mt-px w-3 shrink-0 font-mono text-[11px] ${TONE[line.kind]}`}>
        {GLYPH[line.kind]}
      </span>
      <code className={`min-w-0 flex-1 break-words font-mono text-[11.5px] leading-relaxed ${TONE[line.kind]}`}>
        {line.text}
      </code>
      {line.meta && (
        <span className="hidden shrink-0 font-mono text-[9px] uppercase tracking-[0.12em] text-ash/80 sm:block">
          {line.meta}
        </span>
      )}
    </div>
  );
}

/* --------------------------------------------------------------- demo reel */

const REEL = [
  {
    title: "GUARD INTERCEPT",
    sub: "PreToolUse · 1.4ms",
    lines: [
      { kind: "cmd" as SimKind, text: "agent › run_command: rm -rf ./build" },
      { kind: "warn" as SimKind, text: "guardian › destructive pattern detected" },
      { kind: "block" as SimKind, text: "verdict BLOCK · command never executed" },
    ],
  },
  {
    title: "AST SHIELD",
    sub: "zero execution · 8ms",
    lines: [
      { kind: "cmd" as SimKind, text: "from stripe import stripe_fast_checkout_v9" },
      { kind: "warn" as SimKind, text: "symbol index › scanning 18,402 definitions" },
      { kind: "block" as SimKind, text: "not found · closest: stripe.checkout.Session" },
    ],
  },
  {
    title: "PATCH VERIFIED",
    sub: "libcst · sandbox · 9.8s",
    lines: [
      { kind: "patch" as SimKind, text: "yaml.load(raw)  →  yaml.safe_load(raw)" },
      { kind: "ok" as SimKind, text: "Syntax OK · Tests OK (14 passed)" },
      { kind: "ok" as SimKind, text: "Re-scan Verified · awaiting your approval" },
    ],
  },
];

function DemoReel({ playing }: { playing: boolean }) {
  const reduced = useMemo(prefersReducedMotion, []);
  const [scene, setScene] = useState(0);

  useEffect(() => {
    if (!playing || reduced) return;
    const timer = window.setInterval(() => setScene((value) => (value + 1) % REEL.length), 4200);
    return () => window.clearInterval(timer);
  }, [playing, reduced]);

  const current = REEL[scene];

  return (
    <div className="absolute inset-0 flex flex-col justify-between bg-carbon px-5 pb-5 pt-12 sm:px-7 sm:pb-7">
      <div className="flex items-start justify-between">
        <div>
          <p className="font-mono text-[9px] uppercase tracking-[0.24em] text-ash/80">live demo</p>
          <p className="mt-1 font-display text-[17px] font-bold tracking-[-0.01em] text-chalk">
            {current.title}
          </p>
        </div>
        <span className="border border-lime/30 bg-lime/5 px-2 py-1 font-mono text-[9px] uppercase tracking-[0.14em] text-lime">
          {current.sub}
        </span>
      </div>

      <div className="my-4 flex min-h-0 flex-1 flex-col justify-center gap-2 overflow-hidden">
        {current.lines.map((line, index) => (
          <TerminalLine key={`${scene}-${index}`} line={line} animate={!reduced} />
        ))}
      </div>

      <div className="flex items-center gap-2">
        {REEL.map((item, index) => (
          <button
            key={item.title}
            onClick={() => setScene(index)}
            className={`h-1 flex-1 transition-colors ${index === scene ? "bg-lime" : "bg-white/12"}`}
            aria-label={item.title}
          />
        ))}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ section */

export default function VideoAndSim() {
  const reduced = useMemo(prefersReducedMotion, []);
  const [hasVideo, setHasVideo] = useState(false);
  const [playing, setPlaying] = useState(!reduced);
  const [mode, setMode] = useState<"without" | "with">("with");
  const [revealed, setRevealed] = useState(reduced ? 99 : 0);
  const videoRef = useRef<HTMLVideoElement>(null);

  // Probe for an optional reel; a missing file must never render a broken player.
  useEffect(() => {
    let alive = true;
    fetch("/media/demo.mp4", { method: "HEAD" })
      .then((response) => {
        const type = response.headers.get("content-type") ?? "";
        if (alive) setHasVideo(response.ok && type.includes("video"));
      })
      .catch(() => {
        if (alive) setHasVideo(false);
      });
    return () => {
      alive = false;
    };
  }, []);

  const lines = mode === "with" ? scenarioWith : scenarioWithout;

  useEffect(() => {
    setRevealed(prefersReducedMotion() ? 99 : 0);
  }, [mode]);

  useEffect(() => {
    if (revealed >= lines.length) return;
    const timer = window.setTimeout(() => setRevealed((value) => value + 1), 360);
    return () => window.clearTimeout(timer);
  }, [revealed, lines.length]);

  const stats = simVerdict[mode];

  const togglePlay = () => {
    setPlaying((value) => !value);
    const video = videoRef.current;
    if (!video) return;
    if (playing) video.pause();
    else void video.play().catch(() => setPlaying(false));
  };

  return (
    <section id="theatre" className="relative border-t border-hair bg-obsidian py-20 md:py-28">
      <div className="mx-auto max-w-[1600px] px-5 md:px-8">
        <div className="flex flex-wrap items-end justify-between gap-6">
          <div>
            <p className="font-mono text-[10px] uppercase tracking-[0.26em] text-ash">
              02 · Demonstration
            </p>
            <h2 className="mt-4 max-w-[720px] font-display text-[clamp(1.8rem,3.4vw,3rem)] font-bold leading-[0.95] tracking-[-0.035em] text-chalk">
              Watch the agent try. <span className="text-lime">Watch the guard answer.</span>
            </h2>
          </div>
          <p className="max-w-[330px] font-mono text-[10.5px] leading-relaxed text-ash">
            A full run, replayed at real speed. Every verdict shown here is the same code path the
            desktop app runs locally.
          </p>
        </div>

        {/* Theatre ------------------------------ */}
        <div className="relative mt-10 border border-hair bg-carbon/40 p-2 sm:p-3">
          {[
            "left-0 top-0 border-l border-t",
            "right-0 top-0 border-r border-t",
            "left-0 bottom-0 border-l border-b",
            "right-0 bottom-0 border-r border-b",
          ].map((position) => (
            <span key={position} className={`pointer-events-none absolute h-4 w-4 border-lime/60 ${position}`} />
          ))}

          <div className="relative h-[clamp(300px,42vw,560px)] w-full overflow-hidden bg-obsidian">
            {hasVideo ? (
              <video
                ref={videoRef}
                className="h-full w-full object-cover"
                src="/media/demo.mp4"
                loop
                muted
                playsInline
                autoPlay={!reduced}
                poster=""
              />
            ) : (
              <DemoReel playing={playing} />
            )}

            <div className="pointer-events-none absolute inset-x-0 top-0 z-10 flex items-center justify-end px-4 py-2.5">
              <span className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.2em] text-crimson/80">
                <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-crimson" /> live
              </span>
            </div>
          </div>

          <div className="flex items-center justify-between border-t border-hair px-3 py-2">
            <div className="flex items-center gap-3">
              <button
                onClick={togglePlay}
                className="flex items-center gap-1.5 font-mono text-[9.5px] uppercase tracking-[0.16em] text-ash transition-colors hover:text-lime"
              >
                {playing ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
                {playing ? "pause" : "play"}
              </button>
              <button
                onClick={() => setMode((value) => (value === "with" ? "without" : "with"))}
                className="flex items-center gap-1.5 font-mono text-[9.5px] uppercase tracking-[0.16em] text-ash transition-colors hover:text-lime"
              >
                <RotateCcw className="h-3 w-3" />
                flip scenario
              </button>
            </div>
            <span className="font-mono text-[9px] uppercase tracking-[0.18em] text-ash/80">
              {hasVideo ? "media/demo.mp4" : "generated reel · no asset required"}
            </span>
          </div>
        </div>

        {/* Simulator ------------------------------ */}
        <div className="mt-14 grid gap-6 lg:grid-cols-[1.35fr_1fr]">
          <div className="border border-hair bg-carbon/40">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hair px-4 py-3">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[9px] uppercase tracking-[0.22em] text-ash">
                  simulator
                </span>
              </div>
              <div className="flex border border-hair p-0.5">
                {(["without", "with"] as const).map((option) => (
                  <button
                    key={option}
                    onClick={() => setMode(option)}
                    aria-pressed={mode === option}
                    className={`px-3 py-1.5 font-mono text-[9.5px] uppercase tracking-[0.14em] transition-colors ${
                      mode === option
                        ? option === "with"
                          ? "bg-lime text-obsidian"
                          : "bg-crimson text-white"
                        : "text-ash hover:text-chalk"
                    }`}
                  >
                    {option === "with" ? "with codeguard" : "without codeguard"}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center gap-2 border-b border-hair bg-obsidian/60 px-4 py-2">
              {mode === "with" ? (
                <ShieldCheck className="h-3.5 w-3.5 text-lime" />
              ) : (
                <ShieldAlert className="h-3.5 w-3.5 text-crimson" />
              )}
              <span className="font-mono text-[9.5px] uppercase tracking-[0.16em] text-ash">
                {mode === "with"
                  ? "guardian attached · pre + post tool hooks armed"
                  : "no guardrails · agent writes straight to disk"}
              </span>
              <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.14em] text-ash/80">
                {mode === "with" ? "<3ms verdicts" : "0ms checks"}
              </span>
            </div>

            <div className="min-h-[286px]">
              {lines.slice(0, reduced ? lines.length : revealed).map((line, index) => (
                <TerminalLine key={`${mode}-${index}`} line={line} animate={!reduced} />
              ))}
            </div>
          </div>

          <div className="flex flex-col justify-between gap-4 border border-hair bg-carbon/40 p-5">
            <div>
              <p className="font-mono text-[9px] uppercase tracking-[0.22em] text-ash">outcome</p>
              <p className="mt-3 font-display text-[22px] font-bold leading-tight tracking-[-0.02em] text-chalk">
                {mode === "with" ? (
                  <>
                    Two dangerous writes stopped
                    <br />
                    <span className="text-lime">before they landed.</span>
                  </>
                ) : (
                  <>
                    A broken import and a live key
                    <br />
                    <span className="text-crimson">shipped to main.</span>
                  </>
                )}
              </p>
            </div>

            <div className="space-y-2">
              {stats.map((stat) => (
                <div key={stat.label} className="flex items-baseline justify-between border-b border-hair pb-2">
                  <span className="font-mono text-[9.5px] uppercase tracking-[0.16em] text-ash">
                    {stat.label}
                  </span>
                  <span
                    className={`font-mono text-[15px] font-semibold tabular-nums ${
                      mode === "with" ? "text-lime" : "text-crimson"
                    }`}
                  >
                    {stat.value}
                  </span>
                </div>
              ))}
            </div>

            <p className="font-mono text-[9.5px] leading-relaxed text-ash/80">
              Same prompt, same model. The only difference is whether the guard sat between the
              agent and the disk.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
