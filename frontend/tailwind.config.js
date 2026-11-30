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
        sans: [
          "Inter",
          "ui-sans-serif",
          "system-ui",
          "-apple-system",
          "Segoe UI",
          "Roboto",
          "sans-serif",
        ],
        mono: [
          "JetBrains Mono",
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Consolas",
          "Liberation Mono",
          "monospace",
        ],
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
