import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync } from "fs";
import path from "path";
import { defineConfig } from "vite";

const root = path.resolve(".");

function copyTree(from, to) {
  if (!existsSync(from)) return;
  mkdirSync(to, { recursive: true });
  for (const name of readdirSync(from)) {
    const src = path.join(from, name);
    const dest = path.join(to, name);
    if (statSync(src).isDirectory()) copyTree(src, dest);
    else copyFileSync(src, dest);
  }
}

function serveRepoFiles() {
  return {
    name: "serve-repo-files",
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const url = (req.url || "").split("?")[0];
        if (!url.startsWith("/examples/") && !url.startsWith("/docs/") && !url.startsWith("/contracts/")) {
          next();
          return;
        }
        const file = path.normalize(path.join(root, decodeURIComponent(url.slice(1))));
        const rel = path.relative(root, file);
        const top = rel.split(path.sep)[0];
        if (
          rel.startsWith("..") ||
          path.isAbsolute(rel) ||
          !["examples", "docs", "contracts"].includes(top) ||
          rel.includes(".local.") ||
          !existsSync(file) ||
          !statSync(file).isFile()
        ) {
          next();
          return;
        }
        res.setHeader("Content-Type", contentType(file));
        res.end(readFileSync(file));
      });
    },
    closeBundle() {
      mkdirSync("dist/docs", { recursive: true });
      mkdirSync("dist/contracts", { recursive: true });
      copyTree("docs", "dist/docs");
      copyTree("examples", "dist/examples");
      copyFileSync("contracts/genbounty.py", "dist/contracts/genbounty.py");
      if (existsSync("README.md")) copyFileSync("README.md", "dist/README.md");
    },
  };
}

function contentType(file) {
  if (file.endsWith(".json")) return "application/json; charset=utf-8";
  if (file.endsWith(".md")) return "text/markdown; charset=utf-8";
  if (file.endsWith(".py")) return "text/plain; charset=utf-8";
  if (file.endsWith(".pdf")) return "application/pdf";
  return "text/plain; charset=utf-8";
}

export default defineConfig({
  server: { port: 5191, open: false },
  preview: { port: 4191 },
  build: { target: "esnext", sourcemap: true },
  optimizeDeps: { include: ["genlayer-js", "viem"] },
  plugins: [serveRepoFiles()],
});
