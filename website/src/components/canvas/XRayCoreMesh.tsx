import { useMemo, useRef } from "react";
import * as THREE from "three";
import { useFrame } from "@react-three/fiber";
import type { Theme } from "../../theme/ThemeProvider";

export interface ScenePalette {
  accent: string;
  danger: string;
  ink: string;
  muted: string;
  glass: string;
  edge: string;
  gridLine: string;
}

/** Three.js needs literal colours, so both themes are resolved here, not in CSS. */
export function paletteFor(theme: Theme): ScenePalette {
  return theme === "dark"
    ? {
        accent: "#b8f200",
        danger: "#ff2a54",
        ink: "#f4f4f5",
        muted: "#6e7079",
        glass: "#1b1f27",
        edge: "#4a4f5a",
        gridLine: "#2c313b",
      }
    : {
        accent: "#15803d",
        danger: "#e11d48",
        ink: "#0f172a",
        muted: "#8b95a5",
        glass: "#ffffff",
        edge: "#c9cfd8",
        gridLine: "#d9dee6",
      };
}

/* ---------------------------------------------------------------------------
   Code lines. Rendered as token-width bars rather than real glyphs: no font
   download, no troika dependency, and it still reads as code at a glance.
--------------------------------------------------------------------------- */
type Tone = "kw" | "fn" | "str" | "plain";

interface Row {
  indent: number;
  tokens: Array<{ w: number; tone: Tone }>;
}

const ROWS: Row[] = [
  { indent: 0, tokens: [{ w: 0.34, tone: "kw" }, { w: 0.62, tone: "fn" }, { w: 0.2, tone: "plain" }] },
  { indent: 1, tokens: [{ w: 0.26, tone: "kw" }, { w: 0.5, tone: "plain" }] },
  { indent: 1, tokens: [{ w: 0.44, tone: "fn" }, { w: 0.28, tone: "str" }] },
  { indent: 0, tokens: [{ w: 0.18, tone: "plain" }] },
  { indent: 0, tokens: [{ w: 0.28, tone: "kw" }, { w: 0.54, tone: "fn" }, { w: 0.16, tone: "plain" }] },
  { indent: 1, tokens: [{ w: 0.6, tone: "str" }] },
  { indent: 1, tokens: [{ w: 0.22, tone: "kw" }, { w: 0.7, tone: "plain" }] },
  { indent: 1, tokens: [{ w: 0.38, tone: "fn" }, { w: 0.46, tone: "str" }] },
  { indent: 0, tokens: [{ w: 0.16, tone: "plain" }] },
  { indent: 0, tokens: [{ w: 0.3, tone: "kw" }, { w: 0.42, tone: "fn" }] },
  { indent: 1, tokens: [{ w: 0.5, tone: "plain" }, { w: 0.24, tone: "str" }] },
  { indent: 1, tokens: [{ w: 0.34, tone: "fn" }] },
];

/** Row index that the beam "finds" and repairs. */
const VULNERABLE_ROW = 6;
const ROW_STEP = 0.21;
const TOP_Y = 1.18;

const CARD_W = 2.62;
const CARD_H = 3.24;

export function InspectionStack({ theme }: { theme: Theme }) {
  const palette = paletteFor(theme);
  const group = useRef<THREE.Group>(null);
  const beam = useRef<THREE.Mesh>(null);
  const beamGlow = useRef<THREE.Mesh>(null);
  const flagged = useRef<THREE.Mesh>(null);
  const astNodes = useRef<THREE.Group>(null);

  const nodePositions = useMemo(() => {
    const points: THREE.Vector3[] = [];
    for (let column = 0; column < 5; column += 1) {
      for (let row = 0; row < 7; row += 1) {
        points.push(
          new THREE.Vector3(
            -1.5 + column * 0.75,
            -1.35 + row * 0.45,
            -0.75 - ((column + row) % 3) * 0.08,
          ),
        );
      }
    }
    return points;
  }, []);

  const traceGeometry = useMemo(() => {
    const positions: number[] = [];
    for (let column = 0; column < 5; column += 1) {
      for (let row = 0; row < 7; row += 1) {
        const index = column * 7 + row;
        const from = nodePositions[index];
        if (column < 4) {
          const right = nodePositions[index + 7];
          positions.push(from.x, from.y, from.z, right.x, right.y, right.z);
        }
        if (row < 6) {
          const down = nodePositions[index + 1];
          positions.push(from.x, from.y, from.z, down.x, down.y, down.z);
        }
      }
    }
    const geometry = new THREE.BufferGeometry();
    geometry.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
    return geometry;
  }, [nodePositions]);

  useFrame((state, delta) => {
    const root = group.current;
    if (root) {
      // Pointer parallax, lerped so the card feels weighted rather than twitchy.
      const targetY = state.pointer.x * 0.22;
      const targetX = -state.pointer.y * 0.16;
      root.rotation.y = THREE.MathUtils.damp(root.rotation.y, targetY + 0.18, 3, delta);
      root.rotation.x = THREE.MathUtils.damp(root.rotation.x, targetX - 0.04, 3, delta);
      root.position.y = Math.sin(state.clock.elapsedTime * 0.5) * 0.04;
    }

    // Beam sweeps the card; whatever it has passed is marked verified.
    const sweep = Math.sin(state.clock.elapsedTime * 0.62);
    const beamY = sweep * 1.24;
    if (beam.current) beam.current.position.y = beamY;
    if (beamGlow.current) {
      beamGlow.current.position.y = beamY;
      const material = beamGlow.current.material as THREE.MeshBasicMaterial;
      material.opacity = 0.1 + (1 - Math.abs(sweep)) * 0.12;
    }
    if (flagged.current) {
      const rowY = TOP_Y - VULNERABLE_ROW * ROW_STEP;
      const passed = beamY < rowY;
      const material = flagged.current.material as THREE.MeshBasicMaterial;
      material.color.lerp(new THREE.Color(passed ? palette.accent : palette.danger), 0.08);
      material.opacity = THREE.MathUtils.damp(material.opacity, passed ? 0.16 : 0.28, 4, delta);
    }
    if (astNodes.current) astNodes.current.position.z = -0.75 + Math.sin(state.clock.elapsedTime * 0.4) * 0.03;
  });

  const toneColor: Record<Tone, string> = {
    kw: palette.accent,
    fn: palette.ink,
    str: palette.muted,
    plain: palette.muted,
  };

  return (
    <group ref={group}>
      {/* ------------------------------------------------ rear: AST circuit */}
      <group ref={astNodes}>
        {nodePositions.map((position, index) => (
          <mesh key={index} position={position}>
            <boxGeometry args={[0.075, 0.075, 0.075]} />
            <meshBasicMaterial
              color={index % 11 === 4 ? palette.danger : palette.accent}
              transparent
              opacity={index % 11 === 4 ? 0.85 : 0.42}
            />
          </mesh>
        ))}
        <lineSegments geometry={traceGeometry}>
          <lineBasicMaterial color={palette.accent} transparent opacity={0.16} />
        </lineSegments>
      </group>

      {/* ------------------------------------------- front: frosted code card */}
      <group position={[0, 0, 0]}>
        <mesh>
          <planeGeometry args={[CARD_W, CARD_H]} />
          <meshPhysicalMaterial
            color={palette.glass}
            transparent
            opacity={theme === "dark" ? 0.42 : 0.86}
            roughness={0.18}
            metalness={0.05}
            clearcoat={1}
            clearcoatRoughness={0.12}
            side={THREE.DoubleSide}
          />
        </mesh>
        <lineSegments>
          <edgesGeometry args={[new THREE.PlaneGeometry(CARD_W, CARD_H)]} />
          <lineBasicMaterial color={palette.edge} transparent opacity={theme === "dark" ? 0.5 : 0.9} />
        </lineSegments>

        {/* Window chrome */}
        <mesh position={[-CARD_W / 2 + 0.16, CARD_H / 2 - 0.16, 0.012]}>
          <circleGeometry args={[0.032, 12]} />
          <meshBasicMaterial color={palette.danger} transparent opacity={0.75} />
        </mesh>
        <mesh position={[-CARD_W / 2 + 0.28, CARD_H / 2 - 0.16, 0.012]}>
          <circleGeometry args={[0.032, 12]} />
          <meshBasicMaterial color={palette.muted} transparent opacity={0.6} />
        </mesh>
        <mesh position={[-CARD_W / 2 + 0.4, CARD_H / 2 - 0.16, 0.012]}>
          <circleGeometry args={[0.032, 12]} />
          <meshBasicMaterial color={palette.accent} transparent opacity={0.7} />
        </mesh>

        {/* Flagged row background */}
        <mesh
          ref={flagged}
          position={[-0.02, TOP_Y - VULNERABLE_ROW * ROW_STEP, 0.008]}
        >
          <planeGeometry args={[CARD_W - 0.1, 0.19]} />
          <meshBasicMaterial color={palette.danger} transparent opacity={0.26} />
        </mesh>

        {/* Syntax rows */}
        {ROWS.map((row, rowIndex) => {
          let cursor = -CARD_W / 2 + 0.28 + row.indent * 0.24;
          const y = TOP_Y - rowIndex * ROW_STEP;
          return (
            <group key={rowIndex} position={[0, y, 0.016]}>
              {row.tokens.map((token, tokenIndex) => {
                const x = cursor + token.w / 2;
                cursor += token.w + 0.09;
                const isVulnerable = rowIndex === VULNERABLE_ROW;
                return (
                  <mesh key={tokenIndex} position={[x, 0, 0]}>
                    <planeGeometry args={[token.w, 0.055]} />
                    <meshBasicMaterial
                      color={isVulnerable && token.tone === "str" ? palette.danger : toneColor[token.tone]}
                      transparent
                      opacity={token.tone === "plain" ? 0.45 : 0.85}
                    />
                  </mesh>
                );
              })}
            </group>
          );
        })}
      </group>

      {/* ------------------------------------------------- middle: scan beam */}
      <mesh ref={beam} position={[0, 0, 0.03]}>
        <boxGeometry args={[CARD_W - 0.04, 0.012, 0.012]} />
        <meshBasicMaterial color={palette.accent} transparent opacity={0.95} />
      </mesh>
      <mesh ref={beamGlow} position={[0, 0, 0.026]}>
        <planeGeometry args={[CARD_W - 0.04, 0.5]} />
        <meshBasicMaterial color={palette.accent} transparent opacity={0.12} depthWrite={false} />
      </mesh>
    </group>
  );
}
