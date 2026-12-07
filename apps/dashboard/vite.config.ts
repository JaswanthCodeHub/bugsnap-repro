import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:4000",
        rewrite: (path) => path.replace(/^\/api(?=\/)/, ""),
        configure(proxy) {
          proxy.on("error", (_error, _request, response) => {
            if (!("writeHead" in response) || response.headersSent || response.writableEnded) return;
            response.writeHead(503, {
              "Content-Type": "application/json",
              "Cache-Control": "no-store",
            }).end(JSON.stringify({
              error: "Cannot reach the BugSnap API. In the project folder, run pnpm --filter @bugsnap/api dev and keep that terminal open.",
            }));
          });
        },
      },
    },
  },
});
