import { useState } from "react";
import { ArrowUpRight, Check, ChevronDown, Laptop, Monitor, Smartphone, Tablet, Terminal } from "lucide-react";
import { checksums, installerHref, installers, release } from "../../data/integrations";
import type { OsId } from "../../lib/os";

const OS_ICON: Record<OsId, typeof Monitor> = {
  windows: Monitor,
  macos: Laptop,
  linux: Terminal,
  ios: Smartphone,
  android: Tablet,
};

export default function DownloadMatrix() {
  const [checksumFor, setChecksumFor] = useState<OsId | null>(null);

  return (
    <section id="download" className="relative border-t border-hair bg-obsidian py-20 md:py-28">
      <div className="mx-auto max-w-[1280px] px-5 md:px-8">
        <div className="flex flex-wrap items-end justify-between gap-6">
          <div>
            <p className="font-mono text-[10.5px] uppercase tracking-[0.2em] text-ash">
              06 · Download
            </p>
            <h2 className="mt-4 max-w-[680px] text-[clamp(1.75rem,3vw,2.5rem)]">
              Six native installers across Windows, macOS and Linux.
            </h2>
            <p className="mt-3 max-w-[560px] text-[13.5px] leading-relaxed text-ash">
              Every desktop build is a signed release asset with a published SHA-256. The iOS and
              Android companions are in preview — build them from source.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="rounded-full border border-lime/30 bg-lime/[0.07] px-2.5 py-1 font-mono text-[10.5px] uppercase tracking-[0.12em] text-lime">
              {release.version}
            </span>
            <span className="font-mono text-[10.5px] uppercase tracking-[0.12em] text-ash">
              {release.channel} · {release.date}
            </span>
          </div>
        </div>

        <div className="mt-10 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
          {installers.map((item) => {
            const Icon = OS_ICON[item.id];
            const isPreview = item.status === "preview";
            const href = installerHref(item);
            const open = checksumFor === item.id;
            // `checksums` is the manifest the release published; an item-level
            // `sha256` wins if one is ever set for a single build.
            const digest = item.sha256 ?? checksums[item.filename];

            return (
              <article
                key={item.id}
                className="group flex flex-col rounded-xl border border-hair bg-carbon p-4 shadow-[var(--surface-shadow)] transition-colors duration-300 hover:border-lime/40"
              >
                <div className="flex items-start justify-between">
                  <span className="grid h-9 w-9 place-items-center rounded-lg border border-hair bg-carbon-2 text-lime">
                    <Icon className="h-4 w-4" strokeWidth={1.9} />
                  </span>
                  <span
                    className={`font-mono text-[9px] uppercase tracking-[0.1em] ${
                      isPreview ? "text-lime/80" : "text-ash"
                    }`}
                  >
                    {isPreview ? "Coming soon" : item.size}
                  </span>
                </div>

                <h3 className="mt-4 text-[17px]">{item.os}</h3>
                <p className="mt-1 text-[11.5px] leading-relaxed text-ash">{item.arch}</p>

                <div className="mt-2.5 flex flex-wrap gap-1">
                  {item.formats.map((format) => (
                    <span
                      key={format}
                      className="rounded border border-hair px-1.5 py-0.5 font-mono text-[8.5px] uppercase tracking-[0.08em] text-ash"
                    >
                      {format}
                    </span>
                  ))}
                </div>

                <ul className="mt-3.5 flex-1 space-y-1.5">
                  {item.features.map((feature) => (
                    <li key={feature} className="flex items-start gap-1.5 text-[11.5px] leading-snug text-ash">
                      <Check className="mt-0.5 h-3 w-3 shrink-0 text-lime/80" strokeWidth={2.4} />
                      {feature}
                    </li>
                  ))}
                </ul>

                <a
                  href={href}
                  download={isPreview ? undefined : ""}
                  target={isPreview ? "_blank" : undefined}
                  rel={isPreview ? "noreferrer" : undefined}
                  data-cursor="get"
                  className="mt-4 flex items-center justify-between rounded-lg bg-lime px-3 py-2.5 text-[12px] font-semibold text-[color:var(--accent-contrast)] transition-transform duration-200 hover:-translate-y-0.5"
                >
                  {item.cta}
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </a>

                {!isPreview && (
                  <>
                    <button
                      onClick={() => setChecksumFor(open ? null : item.id)}
                      aria-expanded={open}
                      className="mt-2 flex items-center justify-between rounded border border-hair px-2 py-1 font-mono text-[9px] uppercase tracking-[0.1em] text-ash transition-colors hover:border-hair-strong hover:text-chalk"
                    >
                      sha-256
                      <ChevronDown className={`h-3 w-3 transition-transform ${open ? "rotate-180" : ""}`} />
                    </button>
                    {open && (
                      <div className="mt-2 rounded border border-hair bg-carbon-2 p-2">
                        <p className="break-all font-mono text-[9.5px] text-chalk">{item.filename}</p>
                        {digest ? (
                          <>
                            <p className="mt-1.5 font-mono text-[8.5px] uppercase tracking-[0.1em] text-ash">
                              sha-256 of this build
                            </p>
                            <p className="break-all font-mono text-[9px] text-lime">{digest}</p>
                          </>
                        ) : (
                          <p className="mt-1 font-mono text-[9px] text-ash">
                            listed in SHA256SUMS with the artifact
                          </p>
                        )}
                      </div>
                    )}
                  </>
                )}
              </article>
            );
          })}
        </div>

        <p className="mt-6 text-[13px] leading-relaxed text-ash">
          Artifacts are unsigned, so the OS may warn on first launch. Every platform's SHA-256 is
          published in{" "}
          <a
            href={release.checksumsUrl}
            target="_blank"
            rel="noreferrer"
            className="font-mono text-[12px] text-chalk underline decoration-hair-strong underline-offset-2 transition-colors hover:text-lime"
          >
            SHA256SUMS
          </a>{" "}
          on the{" "}
          <a
            href={release.releaseUrl}
            target="_blank"
            rel="noreferrer"
            className="text-chalk underline decoration-hair-strong underline-offset-2 transition-colors hover:text-lime"
          >
            {release.version} release
          </a>
          .
        </p>
      </div>
    </section>
  );
}
