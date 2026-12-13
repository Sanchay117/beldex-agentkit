import { generateKeyPairSync } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { signBnsAgentCard, verifyBnsAgentCard } from "../bns/agent-identity.ts";
import { BDX_DECIMALS, fromAtomic, toAtomic } from "../crypto/units.ts";
import { BeldexMcpRouter } from "../mcp/tools.ts";
import { AgentPolicyFirewall } from "../policy/firewall.ts";
import { BeldexSandboxBackend } from "../rpc/sandbox.ts";
import { X402BeldexClient } from "../x402/client.ts";
import { X402BeldexGate } from "../x402/middleware.ts";
import { X402_HEADER_PROOF, encodeHeaderJson } from "../x402/protocol.ts";

const PORT = Number(process.env.PORT ?? 4020);
const HOST = process.env.HOST ?? "127.0.0.1";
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

const backend = new BeldexSandboxBackend("250");
const firewall = new AgentPolicyFirewall({
  maxPerTxAtomic: toAtomic("10", 9),
  maxWindowSpendAtomic: toAtomic("50", 9),
  windowMs: 24 * 60 * 60 * 1000,
  humanApprovalThresholdAtomic: toAtomic("5", 9),
  assetLimits: {
    [backend.pusdcTokenId]: {
      maxPerTxAtomic: toAtomic("25", 6),
      maxWindowSpendAtomic: toAtomic("100", 6),
      humanApprovalThresholdAtomic: toAtomic("10", 6),
    },
  },
  allowedAssets: ["BDX", backend.pusdcTokenId],
  allowedRecipients: ["research-oracle.bdx", "fhe-inference.bdx"],
  requireFlash: true,
  paused: false,
});

const gate = new X402BeldexGate(backend);
const client = new X402BeldexClient(backend, firewall);
const mcpRouter = new BeldexMcpRouter(backend, firewall);

const oracleKeyPair = generateKeyPairSync("ed25519");
const oracleAgentCard = signBnsAgentCard(
  {
    schema: "beldex-agent-card/v1",
    bns_name: "research-oracle.bdx",
    wallet_address: backend.oracleAddress,
    bchat_id: "bd" + "a1".repeat(32),
    belnet_address: "research-oracle.bdx",
    endpoints: [
      {
        path: "/api/x402/research",
        method: "GET",
        price_atomic: toAtomic("1.5", 9).toString(),
        asset: "BDX",
        description: "Confidential research report (1.5 BDX Flash)",
      },
      {
        path: "/api/x402/high-value",
        method: "GET",
        price_atomic: toAtomic("7.0", 9).toString(),
        asset: "BDX",
        description: "High-value institutional brief (7 BDX, triggers human approval)",
      },
    ],
    public_key_pem: oracleKeyPair.publicKey.export({ type: "spki", format: "pem" }).toString(),
    issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 7 * 24 * 3600_000).toISOString(),
  },
  oracleKeyPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString()
);

let lastValidProof: {
  url: string;
  invoice_id: string;
  txid: string;
  signature: string;
  asset: string;
} | null = null;

function json(res: ServerResponse, status: number, data: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(
    JSON.stringify(
      data,
      (_k, v) => (typeof v === "bigint" ? v.toString() : v),
      2
    )
  );
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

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
      "cache-control": mime.startsWith("font/") || mime.startsWith("image/")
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
  const fullUrl = new URL(req.url ?? "/", `http://${HOST}:${PORT}`);
  const path = fullUrl.pathname;
  const body = await readBody(req);

  try {
    if (req.method === "GET" && !path.startsWith("/api/")) {
      const target = path === "/" ? "index.html" : path.slice(1);
      if (await serveStatic(res, target)) {
        return;
      }
    }

    // Paid x402-bdx demo routes
    if (path === "/api/x402/research") {
      await gate.handleNodeHttp(
        req,
        res,
        {
          recipientAddress: backend.oracleAddress,
          recipientBns: "research-oracle.bdx",
          asset: "BDX",
          assetDecimals: 9,
          amountAtomic: toAtomic("1.5", 9),
          requireFlash: true,
          description: "Private threat-intel report (1.5 BDX Flash)",
        },
        body,
        () => ({
          report_id: "bdx-alpha-2026-12",
          insight: "Confidential agent settlement verified with zero sender metadata leakage.",
          rail: "Beldex Flash TX + check_tx_proof",
        })
      );
      return;
    }

    if (path === "/api/x402/fhe-inference") {
      await gate.handleNodeHttp(
        req,
        res,
        {
          recipientAddress: backend.inferenceAddress,
          recipientBns: "fhe-inference.bdx",
          asset: backend.pusdcTokenId,
          assetDecimals: 6,
          amountAtomic: toAtomic("2.5", 6),
          requireFlash: true,
          description: "Confidential AI inference paid in HF-PROTO pUSDC Privacy Token",
        },
        body,
        () => ({
          model: "beldex-fhe-v1",
          prediction: { classification: "low_risk", confidence: 0.96 },
          asset_settled: "pUSDC",
        })
      );
      return;
    }

    if (path === "/api/x402/high-value") {
      await gate.handleNodeHttp(
        req,
        res,
        {
          recipientAddress: backend.oracleAddress,
          recipientBns: "research-oracle.bdx",
          asset: "BDX",
          assetDecimals: 9,
          amountAtomic: toAtomic("7.0", 9),
          requireFlash: true,
          description: "Institutional private dataset (7 BDX, >5 BDX autonomous threshold)",
        },
        body,
        () => ({
          dataset: "confidential-market-depth-q4-2026",
          rows: 12400,
        })
      );
      return;
    }

    if (path === "/api/x402/over-cap") {
      await gate.handleNodeHttp(
        req,
        res,
        {
          recipientAddress: backend.oracleAddress,
          recipientBns: "research-oracle.bdx",
          asset: "BDX",
          assetDecimals: 9,
          amountAtomic: toAtomic("25", 9),
          requireFlash: true,
          description: "Oversized charge (25 BDX, exceeds 10 BDX policy cap)",
        },
        body,
        () => ({ ok: true })
      );
      return;
    }

    if (path === "/api/x402/untrusted") {
      await gate.handleNodeHttp(
        req,
        res,
        {
          recipientAddress: backend.unapprovedAddress,
          asset: "BDX",
          assetDecimals: 9,
          amountAtomic: toAtomic("1", 9),
          requireFlash: true,
          description: "Unlisted merchant outside Policy Firewall allowlist",
        },
        body,
        () => ({ ok: true })
      );
      return;
    }

    // Playground control & inspector routes
    if (path === "/api/playground/state" && req.method === "GET") {
      const [bal, pusdc, daemon] = await Promise.all([
        backend.getBalance(),
        backend.getTokenBalance(backend.pusdcTokenId),
        backend.getDaemonInfo(),
      ]);
      const cfg = firewall.getConfig();
      json(res, 200, {
        daemon,
        pusdc_token_id: backend.pusdcTokenId,
        oracle_agent_card: oracleAgentCard,
        balances: {
          bdx: fromAtomic(bal.unlocked_balance, BDX_DECIMALS),
          pUSDC: fromAtomic(pusdc, 6),
        },
        policy: {
          paused: Boolean(cfg.paused),
          max_per_tx_bdx: fromAtomic(cfg.maxPerTxAtomic, BDX_DECIMALS),
          max_window_bdx: fromAtomic(cfg.maxWindowSpendAtomic, BDX_DECIMALS),
          human_threshold_bdx: cfg.humanApprovalThresholdAtomic
            ? fromAtomic(cfg.humanApprovalThresholdAtomic, BDX_DECIMALS)
            : "none",
          remaining_bdx: fromAtomic(firewall.getRemainingBudgetAtomic("BDX"), BDX_DECIMALS),
          allowed_recipients: cfg.allowedRecipients ?? [],
        },
        audit: firewall.getAuditLog(),
        mcp_tools: mcpRouter.listTools().map((t) => ({
          name: t.name,
          description: t.description,
        })),
      });
      return;
    }

    if (path === "/api/playground/policy" && req.method === "POST") {
      const input = JSON.parse(body || "{}") as {
        maxTxBdx?: string;
        humanBdx?: string;
        paused?: boolean;
      };
      const updated = firewall.updateConfig({
        ...(input.maxTxBdx ? { maxPerTxAtomic: toAtomic(input.maxTxBdx, BDX_DECIMALS) } : {}),
        ...(input.humanBdx
          ? { humanApprovalThresholdAtomic: toAtomic(input.humanBdx, BDX_DECIMALS) }
          : {}),
        ...(typeof input.paused === "boolean" ? { paused: input.paused } : {}),
      });
      json(res, 200, { updated: true, config: updated });
      return;
    }

    if (path === "/api/playground/bns" && req.method === "GET") {
      const name = fullUrl.searchParams.get("name") ?? "research-oracle.bdx";
      const resolved = await backend.resolveBns(name);
      json(res, 200, resolved);
      return;
    }

    if (path === "/api/playground/mcp-call" && req.method === "POST") {
      const input = JSON.parse(body || "{}") as {
        name?: string;
        arguments?: Record<string, unknown>;
      };
      const result = await mcpRouter.callTool(input.name ?? "", input.arguments ?? {});
      json(res, 200, result);
      return;
    }

    if (path === "/api/playground/run-scenario" && req.method === "POST") {
      const { scenario } = JSON.parse(body || "{}") as { scenario?: string };
      const base = `http://${HOST}:${PORT}`;

      if (scenario === "bdx-research") {
        const trace = await client.fetchPaid(`${base}/api/x402/research`, {
          reason: "Playground BDX Flash x402 call",
        });
        if (trace.ok && trace.challenge && trace.txHash && trace.proofSignature) {
          lastValidProof = {
            url: `${base}/api/x402/research`,
            invoice_id: trace.challenge.invoice_id,
            txid: trace.txHash,
            signature: trace.proofSignature,
            asset: "BDX",
          };
        }
        json(res, 200, trace);
        return;
      }

      if (scenario === "pusdc-inference") {
        const trace = await client.fetchPaid(`${base}/api/x402/fhe-inference`, {
          method: "POST",
          body: JSON.stringify({ task: "confidential-risk-check" }),
          reason: "Playground pUSDC Privacy Token x402 call",
        });
        json(res, 200, trace);
        return;
      }

      if (scenario === "human-escalation") {
        const trace = await client.fetchPaid(`${base}/api/x402/high-value`, {
          reason: "High-value institutional brief (unapproved)",
          humanApproved: false,
        });
        json(res, 200, trace);
        return;
      }

      if (scenario === "human-approved") {
        const trace = await client.fetchPaid(`${base}/api/x402/high-value`, {
          reason: "High-value institutional brief (human confirmed)",
          humanApproved: true,
        });
        json(res, 200, trace);
        return;
      }

      if (scenario === "over-cap") {
        const trace = await client.fetchPaid(`${base}/api/x402/over-cap`, {
          reason: "Test overspend cap",
        });
        json(res, 200, trace);
        return;
      }

      if (scenario === "untrusted-merchant") {
        const trace = await client.fetchPaid(`${base}/api/x402/untrusted`, {
          reason: "Test allowlist protection",
        });
        json(res, 200, trace);
        return;
      }

      if (scenario === "replay-attack") {
        if (!lastValidProof) {
          const seed = await client.fetchPaid(`${base}/api/x402/research`, {
            reason: "Seed tx_proof before replay test",
          });
          if (seed.challenge && seed.txHash && seed.proofSignature) {
            lastValidProof = {
              url: `${base}/api/x402/research`,
              invoice_id: seed.challenge.invoice_id,
              txid: seed.txHash,
              signature: seed.proofSignature,
              asset: "BDX",
            };
          }
        }
        const replayRes = await fetch(lastValidProof!.url, {
          headers: {
            [X402_HEADER_PROOF]: encodeHeaderJson({
              scheme: "x402-bdx-v1",
              invoice_id: lastValidProof!.invoice_id,
              txid: lastValidProof!.txid,
              signature: lastValidProof!.signature,
              asset: lastValidProof!.asset,
            }),
          },
        });
        json(res, 200, {
          scenario: "replay-attack",
          replayed_txid: lastValidProof!.txid,
          httpStatus: replayRes.status,
          blocked: replayRes.status === 402,
          server_response: await replayRes.json(),
        });
        return;
      }

      if (scenario === "bns-card") {
        const verification = await verifyBnsAgentCard(oracleAgentCard, backend);
        json(res, 200, { card: oracleAgentCard, verification });
        return;
      }

      json(res, 400, { error: `Unknown scenario "${scenario}"` });
      return;
    }

    json(res, 404, { error: `Route not found: ${path}` });
  } catch (err) {
    json(res, 500, { error: err instanceof Error ? err.message : String(err) });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Beldex AgentKit Playground running at http://${HOST}:${PORT}`);
  console.log("Mode: HF-PROTO Sandbox (zero external node required)");
});
