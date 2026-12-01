import { useState } from "react";
import { Check, Copy, Plug } from "lucide-react";
import { copyText } from "../../lib/clipboard";
import { mcpTabs } from "../../data/integrations";

/** Minimal token tinting — enough to read as a code viewer, no highlighter dep. */
function highlight(code: string, language: "json" | "bash") {
  if (language === "bash") {
    return code.split("\n").map((line, index) => {
      const trimmed = line.trimStart();
      const isComment = trimmed.startsWith("#");
      const isPrompt = /^(codeguard|claude|brew|winget|pipx)\b/.test(trimmed);
      return (
        <div key={index} className="whitespace-pre">
          {isComment ? (
            <span className="text-ash/80">{line || " "}</span>
          ) : isPrompt ? (
            <>
              <span className="text-lime">{trimmed.split(" ")[0]}</span>
              <span className="text-chalk/85">{line.slice(line.indexOf(trimmed) + trimmed.split(" ")[0].length)}</span>
            </>
          ) : (
            <span className="text-chalk/85">{line || " "}</span>
          )}
        </div>
      );
    });
  }

  return code.split("\n").map((line, index) => {
    const parts = line.split(/("(?:[^"\\]|\\.)*")/g);
    return (
      <div key={index} className="whitespace-pre">
        {parts.map((part, partIndex) =>
          part.startsWith('"') ? (
            <span key={partIndex} className={part.includes("codeguard") ? "text-lime" : "text-chalk/85"}>
              {part}
            </span>
          ) : (
            <span key={partIndex} className="text-ash/55">
              {part}
            </span>
          ),
        )}
        {line === "" ? " " : null}
      </div>
    );
  });
}

export default function McpCliHub() {
  const [active, setActive] = useState(mcpTabs[0].id);
  const [copied, setCopied] = useState(false);
  const tab = mcpTabs.find((item) => item.id === active) ?? mcpTabs[0];

  const handleCopy = async () => {
    const ok = await copyText(tab.code);
    if (!ok) return;
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  };

  return (
    <section id="mcp" className="relative border-t border-hair bg-obsidian py-20 md:py-28">
      <div className="mx-auto max-w-[1600px] px-5 md:px-8">
        <div className="flex flex-wrap items-end justify-between gap-6">
          <div>
            <p className="font-mono text-[10px] uppercase tracking-[0.26em] text-ash">
              05 · Integration
            </p>
            <h2 className="mt-4 max-w-[720px] font-display text-[clamp(1.8rem,3.4vw,3rem)] font-bold leading-[0.95] tracking-[-0.035em] text-chalk">
              First-class <span className="text-lime">MCP server</span> and a CLI that pipes.
            </h2>
          </div>
          <span className="flex items-center gap-2 border border-hair px-3 py-2 font-mono text-[9.5px] uppercase tracking-[0.16em] text-ash">
            <Plug className="h-3 w-3 text-lime" />
            stdio transport · no daemon
          </span>
        </div>

        <div className="mt-10 grid gap-0 border border-hair lg:grid-cols-[260px_1fr]">
          {/* Tabs */}
          <div className="border-b border-hair lg:border-b-0 lg:border-r">
            {mcpTabs.map((item) => (
              <button
                key={item.id}
                onClick={() => setActive(item.id)}
                className={`flex w-full items-center justify-between border-b border-hair px-4 py-3.5 text-left transition-colors last:border-b-0 ${
                  active === item.id ? "bg-lime/[0.06]" : "hover:bg-chalk/[0.03]"
                }`}
              >
                <span>
                  <span
                    className={`block font-display text-[13px] font-bold tracking-[-0.01em] ${
                      active === item.id ? "text-lime" : "text-chalk"
                    }`}
                  >
                    {item.label}
                  </span>
                  <span className="mt-0.5 block font-mono text-[8.5px] uppercase tracking-[0.14em] text-ash/80">
                    {item.kicker}
                  </span>
                </span>
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    active === item.id ? "bg-lime" : "bg-chalk/20"
                  }`}
                />
              </button>
            ))}
          </div>

          {/* Code viewer */}
          <div className="min-w-0">
            <div className="flex items-center justify-between border-b border-hair bg-carbon/50 px-4 py-2.5">
              <div className="flex min-w-0 items-center gap-2">
                <span className="flex gap-1">
                  <span className="h-2 w-2 rounded-full bg-crimson/50" />
                  <span className="h-2 w-2 rounded-full bg-chalk/20" />
                  <span className="h-2 w-2 rounded-full bg-lime/50" />
                </span>
                <code className="ml-2 truncate font-mono text-[10.5px] text-ash">{tab.filename}</code>
              </div>
              <button
                onClick={handleCopy}
                data-cursor={copied ? "copied" : "copy"}
                className="flex shrink-0 items-center gap-1.5 border border-hair px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.14em] text-ash transition-colors hover:border-lime/40 hover:text-lime"
              >
                {copied ? <Check className="h-3 w-3 text-lime" /> : <Copy className="h-3 w-3" />}
                {copied ? "copied" : "copy"}
              </button>
            </div>

            <pre className="scanlines relative overflow-x-auto bg-obsidian/70 p-4 font-mono text-[11.5px] leading-[1.75]">
              {highlight(tab.code, tab.language)}
            </pre>

            <div className="border-t border-hair px-4 py-3">
              <p className="font-mono text-[9.5px] leading-relaxed text-ash/70">{tab.hint}</p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
