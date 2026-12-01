import { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  Check,
  ChevronDown,
  Laptop,
  Monitor,
  ShieldCheck,
  Smartphone,
  Tablet,
  Terminal,
} from "lucide-react";
import SecurityCoreScene from "../canvas/SecurityCoreScene";
import KineticHeading from "../motion/KineticHeading";
import { scrollToId } from "../motion/SmoothScroll";
import { detectOs, OS_ORDER, type OsId } from "../../lib/os";
import { installerHref, installers, release } from "../../data/integrations";

const OS_ICON: Record<OsId, typeof Monitor> = {
  windows: Monitor,
  macos: Laptop,
  linux: Terminal,
  ios: Smartphone,
  android: Tablet,
};

const TELEMETRY = [
  { label: "Hook latency", value: "0.9ms" },
  { label: "Symbols indexed", value: "18,402" },
  { label: "Test suite", value: "230" },
  { label: "Network calls", value: "0" },
];

export default function HeroSection() {
  const detected = useMemo(detectOs, []);
  const [selected, setSelected] = useState<OsId>(detected.id);
  const [showChecksum, setShowChecksum] = useState(false);

  useEffect(() => setSelected(detected.id), [detected.id]);

  const installer = installers.find((item) => item.id === selected) ?? installers[0];
  const isStore = installer.id === "ios" || installer.id === "android";
  const downloadHref = isStore ? "#download" : installerHref(installer);

  return (
    <section className="relative pt-16">
      <div className="telemetry-grid pointer-events-none absolute inset-0 opacity-70" />
      <div
        className="pointer-events-none absolute inset-x-0 top-0 h-[520px]"
        style={{
          background:
            "radial-gradient(60% 60% at 78% 38%, color-mix(in oklab, var(--accent) 12%, transparent) 0%, transparent 70%)",
        }}
      />

      <div className="relative mx-auto max-w-[1280px] px-5 pb-20 pt-14 md:px-8 md:pb-24 md:pt-20">
        <div className="grid items-center gap-12 lg:grid-cols-[1.02fr_0.98fr] lg:gap-16">
          {/* ---------------------------------------------------------- copy */}
          <div className="min-w-0">
            <div className="mb-6 flex flex-wrap items-center gap-2.5">
              <span className="flex items-center gap-1.5 rounded-full border border-lime/30 bg-lime/[0.07] px-2.5 py-1">
                <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-lime" />
                <span className="font-mono text-[10.5px] uppercase tracking-[0.14em] text-lime">
                  {release.version} · {release.channel}
                </span>
              </span>
              <span className="font-mono text-[10.5px] uppercase tracking-[0.14em] text-ash">
                Windows · macOS · Linux · iOS · Android
              </span>
            </div>

            <KineticHeading
              as="h1"
              lines={["Let AI build.", "Let CodeGuard verify."]}
              accent={["verify."]}
              className="display-xl"
            />

            <p className="mt-6 max-w-[540px] text-[17px] leading-[1.6] text-ash">
              A native app, a CLI and an MCP server that check what your AI agents write — before it
              reaches the disk. Audit a folder offline, review a GitHub repository, and approve every
              fix with proof attached.
            </p>

            {/* Primary CTA + platform switch */}
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <a
                href={downloadHref}
                download={isStore ? undefined : ""}
                data-cursor="download"
                className="group inline-flex items-center gap-2.5 rounded-lg bg-lime px-5 py-3.5 text-[14px] font-semibold text-white shadow-[0_10px_30px_-12px_color-mix(in_oklab,var(--accent)_60%,transparent)] transition-transform duration-200 hover:-translate-y-0.5"
                style={{ color: "var(--accent-contrast)" }}
              >
                {installer.cta}
                <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-0.5" />
              </a>

              <div className="flex items-center gap-0.5 rounded-lg border border-hair bg-carbon/50 p-0.5">
                {OS_ORDER.filter((id) => id !== selected).map((id) => {
                  const Icon = OS_ICON[id];
                  const active = selected === id;
                  return (
                    <button
                      key={id}
                      onClick={() => setSelected(id)}
                      aria-pressed={active}
                      aria-label={installers.find((item) => item.id === id)?.os}
                      className={`grid h-9 w-9 place-items-center rounded-md transition-colors ${
                        active ? "bg-lime/12 text-lime" : "text-ash hover:text-chalk"
                      }`}
                    >
                      <Icon className="h-4 w-4" strokeWidth={1.9} />
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Release metadata */}
            <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2 font-mono text-[11px] text-ash">
              <span className="text-chalk">{installer.os}</span>
              <span className="text-hair-strong">/</span>
              <span>{installer.arch}</span>
              <span className="text-hair-strong">/</span>
              <span>{installer.formats.join(" · ")}</span>
              <span className="text-hair-strong">/</span>
              <span>{installer.size}</span>
              <button
                onClick={() => setShowChecksum((value) => !value)}
                className="inline-flex items-center gap-1 rounded border border-hair px-1.5 py-0.5 text-[10px] uppercase tracking-[0.12em] transition-colors hover:border-lime/40 hover:text-lime"
              >
                sha-256
                <ChevronDown className={`h-3 w-3 transition-transform ${showChecksum ? "rotate-180" : ""}`} />
              </button>
            </div>

            {showChecksum && (
              <div className="mt-3 rounded-lg border border-hair bg-carbon/60 p-3">
                <p className="font-mono text-[11px] text-chalk">{installer.filename}</p>
                <p className="mt-1.5 font-mono text-[10.5px] leading-relaxed text-ash">
                  Checksums ship in{" "}
                  <a
                    href={release.checksumsUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="text-chalk underline decoration-hair-strong underline-offset-2 transition-colors hover:text-lime"
                  >
                    SHA256SUMS
                  </a>{" "}
                  on the release. Verify after download:
                </p>
                <code className="mt-2 block rounded bg-carbon-2 px-2 py-1.5 font-mono text-[10.5px] text-chalk">
                  shasum -a 256 {installer.filename}
                </code>
              </div>
            )}

            <div className="mt-7 flex flex-wrap items-center gap-x-5 gap-y-2 font-mono text-[10.5px] uppercase tracking-[0.1em] text-ash">
              <span className="flex items-center gap-1.5">
                <ShieldCheck className="h-3.5 w-3.5 text-lime/80" />
                zero execution
              </span>
              <span className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-lime/80" />
                offline by default
              </span>
              <span className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-lime/80" />
                human approval gate
              </span>
            </div>
          </div>

          {/* ------------------------------------------------- 3D inspection stack */}
          <div className="relative">
            <div className="relative h-[420px] w-full overflow-hidden rounded-xl border border-hair bg-carbon/30 sm:h-[480px] lg:h-[560px]">
              <div
                className="pointer-events-none absolute inset-0"
                style={{
                  background:
                    "radial-gradient(70% 60% at 50% 45%, var(--accent-soft) 0%, transparent 72%)",
                }}
              />
              <SecurityCoreScene />

              <div className="pointer-events-none absolute inset-x-0 bottom-0 flex items-center justify-between border-t border-hair px-3 py-2">
                <span className="font-mono text-[9.5px] uppercase tracking-[0.16em] text-ash">
                  inspection stack
                </span>
                <span className="flex items-center gap-1.5 font-mono text-[9.5px] uppercase tracking-[0.16em] text-ash">
                  <span className="h-1.5 w-1.5 rounded-full bg-lime" />
                  beam scanning
                </span>
              </div>
            </div>

            <p className="mt-3 text-center font-mono text-[10px] uppercase tracking-[0.14em] text-ash/70">
              front: code · middle: live scan beam · rear: AST graph
            </p>
          </div>
        </div>

        {/* ------------------------------------------------------- telemetry */}
        <div className="mt-16 grid grid-cols-2 gap-x-6 gap-y-6 border-t border-hair pt-7 md:grid-cols-4">
          {TELEMETRY.map((item) => (
            <div key={item.label}>
              <p className="font-mono text-[20px] font-semibold tabular-nums text-chalk">{item.value}</p>
              <p className="mt-1 font-mono text-[10px] uppercase tracking-[0.16em] text-ash">
                {item.label}
              </p>
            </div>
          ))}
        </div>

        <button
          onClick={() => scrollToId("showcase")}
          className="mt-8 inline-flex items-center gap-2 font-mono text-[10.5px] uppercase tracking-[0.16em] text-ash transition-colors hover:text-lime"
        >
          <span className="grid h-7 w-7 place-items-center rounded-full border border-hair">
            <ArrowRight className="h-3.5 w-3.5 rotate-90" />
          </span>
          see the app in action
        </button>
      </div>
    </section>
  );
}
