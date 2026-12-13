import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SRC_DIR = join(ROOT, "src");
const OUT_DIR = join(ROOT, "api", "_dist");

rmSync(OUT_DIR, { recursive: true, force: true });

function walk(dir) {
  const entries = readdirSync(dir);
  const files = [];
  for (const name of entries) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      files.push(...walk(full));
    } else if (name.endsWith(".ts")) {
      files.push(full);
    }
  }
  return files;
}

let count = 0;
for (const srcFile of walk(SRC_DIR)) {
  const rel = relative(SRC_DIR, srcFile);
  // Skip CLI stdio/standalone server files not needed by Vercel API handler
  if (rel === "demo/server.ts" || rel === "demo/run-e2e.ts" || rel === "mcp/server.ts") {
    continue;
  }
  const tsCode = readFileSync(srcFile, "utf8");
  const stripped = stripTypeScriptTypes(tsCode, { mode: "strip" });
  // Rewrite relative `.ts` imports to `.mjs` for pure-ESM execution across all Node versions
  const rewritten = stripped.replace(
    /(from\s+["'])(\.\.?\/[^"']+)\.ts(["'])/g,
    "$1$2.mjs$3"
  );
  const outFile = join(OUT_DIR, rel.replace(/\.ts$/, ".mjs"));
  mkdirSync(dirname(outFile), { recursive: true });
  writeFileSync(outFile, rewritten, "utf8");
  count++;
}

console.log(`Built ${count} pure-ESM modules into api/_dist/`);
