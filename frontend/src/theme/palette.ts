/**
 * Chart + diff palettes. Recharts needs literal colours (SVG presentation
 * attributes do not resolve CSS variables), so each theme gets a concrete set.
 * Presentation only: no API/contract data lives here.
 */

export type Theme = "light" | "dark";

export interface ChartPalette {
  axis: string;
  grid: string;
  tooltipBg: string;
  tooltipBorder: string;
  tooltipText: string;
  confidence: { high: string; medium: string; low: string };
  source: Record<string, string>;
}

export const CHART_PALETTES: Record<Theme, ChartPalette> = {
  light: {
    axis: "#475569",
    grid: "#E2E8F0",
    tooltipBg: "#FFFFFF",
    tooltipBorder: "#CBD5E1",
    tooltipText: "#0F172A",
    confidence: { high: "#0B2559", medium: "#2B95D6", low: "#F58220" },
    source: {
      "custom-ast": "#0B2559",
      bandit: "#F58220",
      gitleaks: "#2B95D6",
      "pip-audit": "#FBBF24",
    },
  },
  dark: {
    axis: "#94A3B8",
    grid: "#1F2C46",
    tooltipBg: "#0B1120",
    tooltipBorder: "#1F2C46",
    tooltipText: "#E2E8F0",
    confidence: { high: "#93C5FD", medium: "#38BDF8", low: "#FB923C" },
    source: {
      "custom-ast": "#93C5FD",
      bandit: "#FB923C",
      gitleaks: "#38BDF8",
      "pip-audit": "#FBBF24",
    },
  },
};

export const THEME_STORAGE_KEY = "codeguard-theme-v2";
