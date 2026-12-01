import { useEffect, useRef } from "react";
import gsap from "gsap";
import { prefersReducedMotion } from "./SmoothScroll";

interface Props {
  lines: string[];
  as?: "h1" | "h2" | "h3";
  className?: string;
  lineClassName?: string;
  delay?: number;
  /** Words that should pick up the lime accent, matched case-insensitively. */
  accent?: string[];
}

/**
 * Masked word reveal. Each word sits in an overflow-hidden span and travels on
 * `yPercent`, so the whole animation stays on the compositor.
 */
export default function KineticHeading({
  lines,
  as: Tag = "h2",
  className = "",
  lineClassName = "",
  delay = 0,
  accent = [],
}: Props) {
  const ref = useRef<HTMLHeadingElement>(null);
  const accents = accent.map((word) => word.toUpperCase());

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const words = el.querySelectorAll<HTMLElement>("[data-word]");

    if (prefersReducedMotion()) {
      gsap.set(words, { yPercent: 0, opacity: 1 });
      return;
    }

    const tween = gsap.fromTo(
      words,
      { yPercent: 118, opacity: 0 },
      {
        yPercent: 0,
        opacity: 1,
        duration: 0.95,
        ease: "expo.out",
        stagger: 0.05,
        delay,
      },
    );
    return () => {
      tween.kill();
    };
  }, [delay]);

  return (
    <Tag ref={ref} className={className}>
      {lines.map((line, lineIndex) => (
        <span key={lineIndex} className={`block overflow-hidden pb-[0.06em] ${lineClassName}`}>
          {line.split(" ").map((word, wordIndex) => {
            const isAccent = accents.includes(word.replace(/[^A-Z0-9.]/gi, "").toUpperCase());
            return (
              <span key={`${word}-${wordIndex}`} className="inline-block overflow-hidden align-bottom">
                <span
                  data-word
                  className={`inline-block ${isAccent ? "text-lime" : ""}`}
                  style={{ willChange: "transform" }}
                >
                  {word}
                </span>
                {wordIndex < line.split(" ").length - 1 ? "\u00A0" : null}
              </span>
            );
          })}
        </span>
      ))}
    </Tag>
  );
}
