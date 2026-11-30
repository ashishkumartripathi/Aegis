/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // Semantic tokens: values live in index.css so the theme toggle still works.
        page: "var(--page)",
        surface: "var(--surface)",
        "surface-alt": "var(--surface-alt)",
        line: "var(--line)",
        heading: "var(--heading)",
        body: "var(--body)",
        muted: "var(--muted)",

        accent: "var(--accent)",
        "accent-hover": "var(--accent-hover)",
        "accent-fg": "var(--accent-fg)",
        "accent-soft": "var(--accent-soft)",

        info: "var(--info)",
        "info-hover": "var(--info-hover)",
        "info-tint": "var(--info-tint)",
        "info-border": "var(--info-border)",
        "info-fg": "var(--info-fg)",

        warn: "var(--warn)",
        "warn-deep": "var(--warn-deep)",
        "warn-tint": "var(--warn-tint)",
        "warn-border": "var(--warn-border)",
        "warn-fg": "var(--warn-fg)",
        gold: "var(--gold)",

        "head-bg": "var(--head-bg)",
        "row-hover": "var(--row-hover)",
        "code-bg": "var(--code-bg)",
        "code-border": "var(--code-border)",

        // App mark colours (stable in both themes).
        navy: "#0B2559",
        "navy-hover": "#13387C",
        sky: "#2B95D6",
        flame: "#F58220",
        "flame-deep": "#EA580C",
      },
      fontFamily: {
        // Body / UI copy.
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        // Geometric display face for headings and the brand lockup.
        display: ["Plus Jakarta Sans", "Inter", "sans-serif"],
        // Every technical identifier: paths, rule ids, diffs, telemetry.
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      fontSize: {
        // Developer-console scale. Names avoid collisions with the colour tokens
        // (`body`, `heading`, `muted` are colours, so they are not reused here).
        micro: ["11px", { lineHeight: "1.45", letterSpacing: "0.06em" }],
        caption: ["11.5px", { lineHeight: "1.5", letterSpacing: "0.06em" }],
        code: ["12.5px", { lineHeight: "1.6" }],
        copy: ["13.5px", { lineHeight: "1.55" }],
        lead: ["14px", { lineHeight: "1.55" }],
        title: ["16px", { lineHeight: "1.35", letterSpacing: "-0.02em" }],
        "title-lg": ["20px", { lineHeight: "1.25", letterSpacing: "-0.02em" }],
      },
      boxShadow: {
        card: "var(--shadow-card)",
        drawer: "var(--shadow-drawer)",
        pill: "0 1px 2px rgba(11, 37, 89, 0.06)",
      },
      backgroundImage: {
        "top-accent": "linear-gradient(90deg, #F58220 0%, #0B2559 52%, #2B95D6 100%)",
        "warn-gradient": "linear-gradient(135deg, #F58220 0%, #EA580C 100%)",
      },
      keyframes: {
        "fade-up": {
          "0%": { opacity: "0", transform: "translateY(6px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
      },
      animation: {
        "fade-up": "fade-up 180ms ease-out",
      },
    },
  },
  plugins: [],
};
