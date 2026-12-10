import { defineConfig } from "vite";
export default defineConfig({
  base: "/workspace/app/",
  build: { outDir: "../deploy/frontend-dist", emptyOutDir: true },
});
