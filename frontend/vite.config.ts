import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  // Relative, not "/app/". One build has to load from two different origins: the
  // Tauri shell serves dist at the webview root (http://tauri.localhost/), while
  // FastAPI mounts the same dist under /app. An absolute base made every asset
  // resolve to tauri.localhost/app/assets/... which does not exist, so the module
  // script never loaded and the window stayed black (#090d16) with an empty #root.
  base: "./",
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
    chunkSizeWarningLimit: 700,
    rollupOptions: {
      output: {
        manualChunks: {
          react: ["react", "react-dom"],
          charts: ["recharts"],
        },
      },
    },
  },
});
