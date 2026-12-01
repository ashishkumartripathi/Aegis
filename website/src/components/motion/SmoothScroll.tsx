import { useEffect } from "react";
import Lenis from "lenis";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";

gsap.registerPlugin(ScrollTrigger);

let lenisInstance: Lenis | null = null;

export const prefersReducedMotion = (): boolean =>
  typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Smooth-scroll to a section, honouring reduced-motion preferences. */
export function scrollToId(id: string): void {
  const target = document.getElementById(id);
  if (!target) return;

  if (lenisInstance && !prefersReducedMotion()) {
    lenisInstance.scrollTo(target, { offset: -72, duration: 1.15 });
    return;
  }
  target.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "start" });
}

/**
 * One clock for the whole page.
 *
 * Lenis is created with `autoRaf: false` and stepped from `gsap.ticker`, and its
 * scroll event feeds `ScrollTrigger.update`. Smooth scrolling and every pinned
 * timeline therefore advance on the same frame — no drift, no double RAF, no
 * jitter between the scrub position and the rendered scroll offset.
 */
export default function SmoothScroll() {
  useEffect(() => {
    if (prefersReducedMotion()) {
      // Native scrolling stays in charge; ScrollTrigger still needs one refresh.
      ScrollTrigger.refresh();
      return;
    }

    const lenis = new Lenis({
      duration: 1.15,
      smoothWheel: true,
      wheelMultiplier: 0.9,
      touchMultiplier: 1.3,
      autoRaf: false,
    });
    lenisInstance = lenis;

    lenis.on("scroll", ScrollTrigger.update);

    gsap.ticker.lagSmoothing(0);
    const tick = (time: number) => lenis.raf(time * 1000);
    gsap.ticker.add(tick);

    const refresh = () => ScrollTrigger.refresh();
    window.addEventListener("load", refresh);
    const timer = window.setTimeout(refresh, 240);
    // Webfonts land after first paint and shift every pinned section by a line.
    document.fonts?.ready.then(refresh).catch(() => undefined);

    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("load", refresh);
      gsap.ticker.remove(tick);
      lenis.destroy();
      lenisInstance = null;
    };
  }, []);

  return null;
}
