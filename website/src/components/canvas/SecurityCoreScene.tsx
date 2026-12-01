import { Component, useMemo } from "react";
import type { ReactNode } from "react";
import { Canvas } from "@react-three/fiber";
import { InspectionStack, paletteFor } from "./XRayCoreMesh";
import { useTheme } from "../../theme/ThemeProvider";

function webglAvailable(): boolean {
  try {
    const canvas = document.createElement("canvas");
    return Boolean(
      canvas.getContext("webgl2") ||
        canvas.getContext("webgl") ||
        canvas.getContext("experimental-webgl"),
    );
  } catch {
    return false;
  }
}

/** A hard WebGL failure must never take the hero down with it. */
class SceneBoundary extends Component<{ fallback: ReactNode; children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch() {
    /* The static stack below is a complete substitute. */
  }

  render() {
    return this.state.failed ? this.props.fallback : this.props.children;
  }
}

/** GPU-free equivalent: the same three layers drawn with borders and bars. */
function StaticStack() {
  const { theme } = useTheme();
  const dark = theme === "dark";

  return (
    <div className="relative flex h-full w-full items-center justify-center">
      <div className="relative h-[72%] w-[58%] max-w-[320px]">
        {/* AST grid */}
        <div
          className="absolute inset-0 translate-x-6 translate-y-4 rounded-md border border-hair opacity-70"
          style={{
            backgroundImage:
              "radial-gradient(circle, var(--accent) 1px, transparent 1px)",
            backgroundSize: "18px 18px",
            opacity: 0.35,
          }}
        />
        {/* Code card */}
        <div className="relative flex h-full w-full flex-col gap-2 rounded-md border border-hair-strong bg-carbon/90 p-4 shadow-[var(--surface-shadow)]">
          <div className="flex gap-1.5">
            <span className="h-2 w-2 rounded-full bg-crimson/70" />
            <span className="h-2 w-2 rounded-full bg-ash/40" />
            <span className="h-2 w-2 rounded-full bg-lime/70" />
          </div>
          {[0.9, 0.65, 0.8, 0.5, 0.72, 0.58].map((width, index) => (
            <div key={index} className="flex items-center gap-1.5">
              <span
                className={`h-1.5 rounded-sm ${index === 4 ? "bg-crimson/70" : index % 2 ? "bg-ash/30" : "bg-lime/50"}`}
                style={{ width: `${width * 40}%` }}
              />
              <span className="h-1.5 w-1/5 rounded-sm bg-ash/25" />
            </div>
          ))}
          <div className="absolute inset-x-3 bottom-3 h-px bg-lime/60" />
        </div>
      </div>
      <span className="absolute bottom-1 font-mono text-[9px] uppercase tracking-[0.2em] text-ash/80">
        {dark ? "webgl off · static stack" : "static stack"}
      </span>
    </div>
  );
}

export default function SecurityCoreScene({ interactive = true }: { interactive?: boolean }) {
  const { theme } = useTheme();
  const palette = paletteFor(theme);
  const supported = useMemo(webglAvailable, []);

  if (!supported) return <StaticStack />;

  return (
    <SceneBoundary fallback={<StaticStack />}>
      <Canvas
        dpr={[1, 1.75]}
        camera={{ position: [0, 0, 5.4], fov: 42 }}
        gl={{ antialias: true, alpha: true, powerPreference: "high-performance" }}
        style={{ background: "transparent", pointerEvents: interactive ? "auto" : "none" }}
      >
        <ambientLight intensity={theme === "dark" ? 0.85 : 1.35} />
        <directionalLight position={[3, 4, 6]} intensity={theme === "dark" ? 1.1 : 1.6} color="#ffffff" />
        <pointLight position={[5, 3, 4]} intensity={theme === "dark" ? 16 : 10} color={palette.accent} distance={18} />
        <pointLight position={[-5, -2, 2]} intensity={theme === "dark" ? 9 : 5} color={palette.danger} distance={16} />
        <InspectionStack theme={theme} />
      </Canvas>
    </SceneBoundary>
  );
}
