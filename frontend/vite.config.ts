import { readFileSync } from "node:fs";
import { join } from "node:path";
import { defineConfig, type ProxyOptions } from "vite";

export default defineConfig(({ command }) => {
  const bundle = {
    base: "/workspace/app/",
    envDir: false as const,
    envPrefix: [],
    build: { outDir: "../deploy/frontend-dist", emptyOutDir: true },
  };
  if (command === "build") return bundle;

  const target = new URL(
    process.env.WORKSPACE_BACKEND || "http://127.0.0.1:8765",
  );
  if (target.protocol !== "http:" || target.hostname !== "127.0.0.1" ||
      target.username || target.password || target.pathname !== "/" ||
      target.search || target.hash) throw new Error("Use a local disposable backend");
  const state = process.env.WORKSPACE_STATE;
  let authorization: string | undefined;
  if (state) {
    if (readFileSync(join(state, ".workspace-dev"), "utf8") !== "disposable-v1\n")
      throw new Error("Use state created by dev_backend.py");
    const { base, accounts, password } = JSON.parse(
      readFileSync(join(state, "credentials.json"), "utf8"),
    );
    const user = process.env.WORKSPACE_DEV_USER || "dev-reviewer";
    if (base !== target.origin || !user.startsWith("dev-") || !accounts.includes(user))
      throw new Error("Fixture credentials must match the disposable backend");
    authorization = "Basic " + Buffer.from(`${user}:${password}`).toString("base64");
  }
  const route: ProxyOptions = {
    target: target.origin,
    changeOrigin: false,
    configure(proxy) {
      if (authorization)
        proxy.on("proxyReq", (req) => req.setHeader("Authorization", authorization));
    },
  };
  return {
    ...bundle,
    server: {
      host: "127.0.0.1",
      port: 5173,
      strictPort: true,
      proxy: { "/api": route, "/report.md": route, "/report.sarif": route },
    },
  };
});
