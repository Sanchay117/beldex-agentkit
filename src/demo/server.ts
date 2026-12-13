import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { ServerResponse } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { handleApiRequest } from "./handler.ts";

const PORT = Number(process.env.PORT ?? 4020);
// Bind 0.0.0.0 automatically on cloud hosts (Render, Railway, Fly.io) when PORT is injected.
const HOST = process.env.HOST ?? (process.env.PORT ? "0.0.0.0" : "127.0.0.1");
const PUBLIC_DIR = fileURLToPath(new URL("../../public/", import.meta.url));

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

async function serveStatic(res: ServerResponse, relPath: string): Promise<boolean> {
  const safePath = normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, "");
  const fullPath = join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR)) {
    return false;
  }
  try {
    const file = await readFile(fullPath);
    const mime = MIME_TYPES[extname(fullPath)] ?? "application/octet-stream";
    res.writeHead(200, {
      "content-type": mime,
      "cache-control":
        mime.startsWith("font/") || mime.startsWith("image/")
          ? "public, max-age=86400"
          : "no-cache",
    });
    res.end(file);
    return true;
  } catch {
    return false;
  }
}

const server = createServer(async (req, res) => {
  const path = (req.url ?? "/").split("?")[0];

  if (path.startsWith("/api/")) {
    await handleApiRequest(req, res);
    return;
  }

  if ((req.method ?? "GET") === "GET") {
    const target = path === "/" ? "index.html" : path.slice(1);
    if (await serveStatic(res, target)) {
      return;
    }
  }

  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: `Not found: ${path}` }));
});

server.listen(PORT, HOST, () => {
  console.log(`Beldex AgentKit Playground running at http://${HOST}:${PORT}`);
  console.log("Mode: HF-PROTO Sandbox (zero external node required)");
});
