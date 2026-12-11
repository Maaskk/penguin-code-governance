import { readFileSync } from "node:fs";
import { join } from "node:path";
import { defineConfig, type ProxyOptions } from "vite";

// Development only: proxy API reads to a disposable local backend
// (frontend/scripts/dev_backend.py). The production bundle is served
// same-origin by the FastAPI service; no API origin or credential is embedded.
const backend = process.env.WORKSPACE_BACKEND || "http://127.0.0.1:8765";

// Optional: WORKSPACE_STATE=<dev_backend state dir> [WORKSPACE_DEV_USER=dev-reviewer]
// makes the dev proxy sign in with a disposable test account so the preview
// opens without a Basic-auth prompt. Never used by `vite build`.
function devAuth(): string | undefined {
  const state = process.env.WORKSPACE_STATE;
  if (!state) return;
  const { password } = JSON.parse(readFileSync(join(state, "credentials.json"), "utf8"));
  const user = process.env.WORKSPACE_DEV_USER || "dev-reviewer";
  return "Basic " + Buffer.from(`${user}:${password}`).toString("base64");
}
const auth = devAuth();

const route: ProxyOptions = {
  target: backend,
  changeOrigin: false,
  configure: (proxy) => {
    if (auth) proxy.on("proxyReq", (req) => req.setHeader("Authorization", auth));
  },
};

export default defineConfig({
  base: "/workspace/app/",
  build: { outDir: "../deploy/frontend-dist", emptyOutDir: true },
  server: {
    port: 5173,
    strictPort: true,
    proxy: { "/api": route, "/report.md": route, "/report.sarif": route },
  },
});
