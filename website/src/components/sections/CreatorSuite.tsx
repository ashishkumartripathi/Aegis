import { History, KeyRound, Map, Radar, Rocket } from "lucide-react";
import { vibeCards } from "../../data/integrations";

const ICONS = {
  checkpoints: History,
  context: Map,
  byok: KeyRound,
  supply: Radar,
  ship: Rocket,
} as const;

const SPAN: Record<string, string> = {
  checkpoints: "md:col-span-3",
  context: "md:col-span-3",
  byok: "md:col-span-2",
  supply: "md:col-span-2",
  ship: "md:col-span-2",
};

export default function CreatorSuite() {
  return (
    <section id="vibe" className="relative border-t border-hair bg-obsidian py-20 md:py-28">
      <div className="mx-auto max-w-[1600px] px-5 md:px-8">
        <div className="flex flex-wrap items-end justify-between gap-6">
          <div>
            <p className="font-mono text-[10px] uppercase tracking-[0.26em] text-ash">
              04 · Vibe suite
            </p>
            <h2 className="mt-4 max-w-[760px] font-display text-[clamp(1.8rem,3.4vw,3rem)] font-bold leading-[0.95] tracking-[-0.035em] text-chalk">
              Built for people who <span className="text-lime">ship with agents</span>, not around them.
            </h2>
          </div>
          <p className="max-w-[330px] font-mono text-[10.5px] leading-relaxed text-ash">
            Security is the floor. These are the things that make a 40-file agent run survivable.
          </p>
        </div>

        <div className="mt-10 grid grid-cols-1 gap-4 md:grid-cols-6">
          {vibeCards.map((card, index) => {
            const Icon = ICONS[card.id as keyof typeof ICONS];
            return (
              <article
                key={card.id}
                data-cursor="read"
                className={`group relative overflow-hidden border border-hair bg-carbon/40 p-5 transition-colors duration-300 hover:border-lime/40 ${
                  SPAN[card.id] ?? "md:col-span-2"
                }`}
              >
                <div className="flex items-start justify-between">
                  <span className="grid h-9 w-9 place-items-center border border-hair bg-obsidian/60 text-lime transition-colors group-hover:border-lime/40">
                    <Icon className="h-4 w-4" strokeWidth={1.9} />
                  </span>
                  <span className="font-mono text-[9px] tabular-nums text-ash/80">
                    0{index + 1}
                  </span>
                </div>

                <h3 className="mt-5 font-display text-[19px] font-bold tracking-[-0.02em] text-chalk">
                  {card.title}
                </h3>
                <p className="mt-1 font-mono text-[9.5px] uppercase tracking-[0.16em] text-lime/80">
                  {card.line}
                </p>
                <p className="mt-3 max-w-[420px] text-[13px] leading-relaxed text-ash">{card.body}</p>

                <div className="mt-6 flex items-center justify-between border-t border-hair pt-3">
                  <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-ash/80">
                    {card.metric}
                  </span>
                  <span className="font-mono text-[9px] text-ash/80 transition-colors group-hover:text-lime">
                    →
                  </span>
                </div>
              </article>
            );
          })}
        </div>
      </div>
    </section>
  );
}
