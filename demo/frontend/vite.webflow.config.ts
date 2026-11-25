import { resolve } from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Single-file build of the two-wallet demo (the `/` page, via src/demo/webflow.tsx, which adds
// a reset against the host page's element styles) for hosting on a site that serves
// static assets from a flat, hash-prefixed CDN (Webflow): exactly one JS file and one CSS
// file, no chunks, no lazy imports, no root-relative asset URLs.
//
//   npm run build:webflow   ->  dist-webflow/mps-demo.js, dist-webflow/mps-demo.css
//
// The host page loads them with
//   <link rel="stylesheet" href=".../mps-demo.css">
//   <script type="module" crossorigin="anonymous" src=".../mps-demo.js"></script>
// plus the Google Fonts <link> from index.html, and mounts on <div id="root"></div>.
// The Railway build (vite.config.ts, `npm run build`) is unchanged.
export default defineConfig({
  plugins: [react()],
  // No public/ assets are used; keep it from copying anything next to the bundle.
  publicDir: false,
  build: {
    outDir: "dist-webflow",
    emptyOutDir: true,
    // The whole app is one file by design (~600 kB, ~185 kB gzipped).
    chunkSizeWarningLimit: 1024,
    // One stylesheet for the whole page, not one per chunk.
    cssCodeSplit: false,
    // Inline anything small enough (there are no imported assets today); a URL to a
    // separate file would break on the CDN.
    assetsInlineLimit: Number.MAX_SAFE_INTEGER,
    // A JS entry (not index.html), so no HTML and no modulepreload polyfill are emitted.
    rollupOptions: {
      input: resolve(__dirname, "src/demo/webflow.tsx"),
      output: {
        format: "es",
        // viem lazily imports its CCIP-read helper; fold it (and any other dynamic import)
        // into the one file, since the CDN cannot resolve `import("./chunk.js")`.
        inlineDynamicImports: true,
        entryFileNames: "mps-demo.js",
        assetFileNames: (asset) => (asset.names?.some((n) => n.endsWith(".css")) ? "mps-demo.css" : "[name][extname]"),
      },
    },
  },
});
