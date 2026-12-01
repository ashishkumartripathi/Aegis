import { useEffect, useRef, useState } from "react";
import gsap from "gsap";
import { prefersReducedMotion } from "./SmoothScroll";

/**
 * Magnetic telemetry pill. Only mounted for precise pointers — touch devices
 * keep their native behaviour and never see a floating dot.
 */
export default function CustomCursor() {
  const dotRef = useRef<HTMLDivElement>(null);
  const ringRef = useRef<HTMLDivElement>(null);
  const [enabled, setEnabled] = useState(false);
  const [label, setLabel] = useState("");
  const [pressed, setPressed] = useState(false);

  useEffect(() => {
    const query = window.matchMedia("(pointer: fine)");
    const sync = () => setEnabled(query.matches);
    sync();
    query.addEventListener("change", sync);
    return () => query.removeEventListener("change", sync);
  }, []);

  useEffect(() => {
    if (!enabled || prefersReducedMotion()) return;
    const dot = dotRef.current;
    const ring = ringRef.current;
    if (!dot || !ring) return;

    document.body.dataset.customCursor = "on";

    gsap.set([dot, ring], { xPercent: -50, yPercent: -50, opacity: 0 });
    const moveDot = gsap.quickTo(dot, "x", { duration: 0.1, ease: "power2.out" });
    const moveDotY = gsap.quickTo(dot, "y", { duration: 0.1, ease: "power2.out" });
    const moveRing = gsap.quickTo(ring, "x", { duration: 0.42, ease: "power3.out" });
    const moveRingY = gsap.quickTo(ring, "y", { duration: 0.42, ease: "power3.out" });

    let visible = false;
    const onMove = (event: PointerEvent) => {
      if (!visible) {
        visible = true;
        gsap.to([dot, ring], { opacity: 1, duration: 0.25 });
      }
      moveDot(event.clientX);
      moveDotY(event.clientY);
      moveRing(event.clientX);
      moveRingY(event.clientY);

      const holder = (event.target as HTMLElement | null)?.closest<HTMLElement>("[data-cursor]");
      const nextLabel = holder?.dataset.cursor ?? "";
      setLabel(nextLabel);
    };

    const onLeave = () => {
      visible = false;
      gsap.to([dot, ring], { opacity: 0, duration: 0.2 });
    };

    window.addEventListener("pointermove", onMove, { passive: true });
    document.addEventListener("pointerleave", onLeave);
    window.addEventListener("pointerdown", () => setPressed(true));
    window.addEventListener("pointerup", () => setPressed(false));

    return () => {
      window.removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerleave", onLeave);
      delete document.body.dataset.customCursor;
    };
  }, [enabled]);

  useEffect(() => {
    const ring = ringRef.current;
    if (!ring || !enabled) return;
    gsap.to(ring, {
      scale: pressed ? 0.82 : label ? 1.9 : 1,
      duration: 0.35,
      ease: "power3.out",
    });
  }, [label, pressed, enabled]);

  if (!enabled) return null;

  return (
    <div aria-hidden className="pointer-events-none fixed inset-0 z-[100] hidden md:block">
      <div
        ref={ringRef}
        className={`fixed left-0 top-0 flex h-9 w-9 items-center justify-center rounded-full border transition-colors ${
          label ? "border-lime/80" : "border-[color:var(--border-strong)]"
        }`}
      >
        <span className="font-mono text-[7px] uppercase tracking-[0.18em] text-lime">{label}</span>
      </div>
      <div ref={dotRef} className="fixed left-0 top-0 h-1 w-1 rounded-full bg-lime" />
    </div>
  );
}
