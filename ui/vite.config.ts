import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Pure client-side SPA: the browser talks to the spike Control API directly
// (no BFF, no SSR). System fonts keep the embedded console self-contained.
export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": fileURLToPath(new URL(".", import.meta.url)),
    },
  },
  build: {
    target: "es2020",
    sourcemap: false,
    rollupOptions: {
      output: {
        // Fixed names: the SPA ships inside the spike binary, so the content
        // hash buys nothing and a stable path keeps the embed table trivial.
        entryFileNames: "assets/ui.js",
        assetFileNames: "assets/ui.css",
        chunkFileNames: "assets/[name].js",
      },
    },
  },
});
