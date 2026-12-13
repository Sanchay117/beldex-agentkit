import { generateKeyPairSync } from "node:crypto";
                                                                 
import { signBnsAgentCard, verifyBnsAgentCard } from "../bns/agent-identity.mjs";
import { BDX_DECIMALS, fromAtomic, toAtomic } from "../crypto/units.mjs";
import { BeldexMcpRouter } from "../mcp/tools.mjs";
import { AgentPolicyFirewall } from "../policy/firewall.mjs";
import { BeldexSandboxBackend } from "../rpc/sandbox.mjs";
import { X402BeldexClient } from "../x402/client.mjs";
import { X402BeldexGate } from "../x402/middleware.mjs";
import { X402_HEADER_PROOF, encodeHeaderJson } from "../x402/protocol.mjs";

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

let lastValidProof   
              
                     
               
                    
                
         = null;

/**
 * In-process Fetch handler for paid x402-bdx routes.
 * Avoids self-HTTP loopback so the Playground works identically on
 * Vercel serverless, Render, Railway, Fly.io, and localhost.
 */
async function handleX402Fetch(input                   , init              )                    {
  const req = new Request(input, init);
  const { pathname } = new URL(req.url);

  if (pathname === "/api/x402/research") {
    return gate.handleFetchRequest(
      req,
      {
        recipientAddress: backend.oracleAddress,
        recipientBns: "research-oracle.bdx",
        asset: "BDX",
        assetDecimals: 9,
        amountAtomic: toAtomic("1.5", 9),
        requireFlash: true,
        description: "Private threat-intel report (1.5 BDX Flash)",
      },
      () => ({
        report_id: "bdx-alpha-2026-12",
        insight: "Confidential agent settlement verified with zero sender metadata leakage.",
        rail: "Beldex Flash TX + check_tx_proof",
      })
    );
  }

  if (pathname === "/api/x402/fhe-inference") {
    return gate.handleFetchRequest(
      req,
      {
        recipientAddress: backend.inferenceAddress,
        recipientBns: "fhe-inference.bdx",
        asset: backend.pusdcTokenId,
        assetDecimals: 6,
        amountAtomic: toAtomic("2.5", 6),
        requireFlash: true,
        description: "Confidential AI inference paid in HF-PROTO pUSDC Privacy Token",
      },
      () => ({
        model: "beldex-fhe-v1",
        prediction: { classification: "low_risk", confidence: 0.96 },
        asset_settled: "pUSDC",
      })
    );
  }

  if (pathname === "/api/x402/high-value") {
    return gate.handleFetchRequest(
      req,
      {
        recipientAddress: backend.oracleAddress,
        recipientBns: "research-oracle.bdx",
        asset: "BDX",
        assetDecimals: 9,
        amountAtomic: toAtomic("7.0", 9),
        requireFlash: true,
        description: "Institutional private dataset (7 BDX, >5 BDX autonomous threshold)",
      },
      () => ({
        dataset: "confidential-market-depth-q4-2026",
        rows: 12400,
      })
    );
  }

  if (pathname === "/api/x402/over-cap") {
    return gate.handleFetchRequest(
      req,
      {
        recipientAddress: backend.oracleAddress,
        recipientBns: "research-oracle.bdx",
        asset: "BDX",
        assetDecimals: 9,
        amountAtomic: toAtomic("25", 9),
        requireFlash: true,
        description: "Oversized charge (25 BDX, exceeds 10 BDX policy cap)",
      },
      () => ({ ok: true })
    );
  }

  if (pathname === "/api/x402/untrusted") {
    return gate.handleFetchRequest(
      req,
      {
        recipientAddress: backend.unapprovedAddress,
        asset: "BDX",
        assetDecimals: 9,
        amountAtomic: toAtomic("1", 9),
        requireFlash: true,
        description: "Unlisted merchant outside Policy Firewall allowlist",
      },
      () => ({ ok: true })
    );
  }

  return new Response(JSON.stringify({ error: `Unknown x402 route: ${pathname}` }), {
    status: 404,
    headers: { "content-type": "application/json" },
  });
}

const internalClient = new X402BeldexClient(backend, firewall, handleX402Fetch);

function writeJson(res                , status        , data         )       {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(
    JSON.stringify(
      data,
      (_k, v) => (typeof v === "bigint" ? v.toString() : v),
      2
    )
  );
}

async function readRequestBody(req                 )                  {
  // Support platforms (like Vercel) that pre-parse `req.body`.
  const preParsed = (req                                        ).body;
  if (typeof preParsed === "string") return preParsed;
  if (preParsed !== undefined && preParsed !== null) {
    return JSON.stringify(preParsed);
  }
  const chunks           = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Handles all `/api/*` requests for both standalone Node HTTP (`src/demo/server.ts`)
 * and Vercel Serverless Functions (`api/index.ts`).
 */
export async function handleApiRequest(
  req                 ,
  res                
)                {
  const proto = (req.headers["x-forwarded-proto"]          ) ?? "http";
  const host = (req.headers.host          ) ?? "127.0.0.1:4020";
  const fullUrl = new URL(req.url ?? "/api", `${proto}://${host}`);
  const rewrittenPath = fullUrl.searchParams.get("__path");
  const path = rewrittenPath
    ? `/api/${rewrittenPath.replace(/^\/+/, "")}`
    : fullUrl.pathname;
  const method = (req.method ?? "GET").toUpperCase();
  const body = method === "GET" || method === "HEAD" ? "" : await readRequestBody(req);

  try {
    // External direct HTTP access to `/api/x402/*` routes
    if (path.startsWith("/api/x402/")) {
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === "string") headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(", "));
      }
      const response = await handleX402Fetch(fullUrl.toString(), {
        method,
        headers,
        ...(body ? { body } : {}),
      });
      const outHeaders                         = {};
      response.headers.forEach((v, k) => {
        outHeaders[k] = v;
      });
      res.writeHead(response.status, outHeaders);
      res.end(await response.text());
      return;
    }

    if (path === "/api/playground/state" && method === "GET") {
      const [bal, pusdc, daemon] = await Promise.all([
        backend.getBalance(),
        backend.getTokenBalance(backend.pusdcTokenId),
        backend.getDaemonInfo(),
      ]);
      const cfg = firewall.getConfig();
      writeJson(res, 200, {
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

    if (path === "/api/playground/policy" && method === "POST") {
      const input = JSON.parse(body || "{}")     
                          
                          
                         
       ;
      const updated = firewall.updateConfig({
        ...(input.maxTxBdx ? { maxPerTxAtomic: toAtomic(input.maxTxBdx, BDX_DECIMALS) } : {}),
        ...(input.humanBdx
          ? { humanApprovalThresholdAtomic: toAtomic(input.humanBdx, BDX_DECIMALS) }
          : {}),
        ...(typeof input.paused === "boolean" ? { paused: input.paused } : {}),
      });
      writeJson(res, 200, { updated: true, config: updated });
      return;
    }

    if (path === "/api/playground/bns" && method === "GET") {
      const name = fullUrl.searchParams.get("name") ?? "research-oracle.bdx";
      const resolved = await backend.resolveBns(name);
      writeJson(res, 200, resolved);
      return;
    }

    if (path === "/api/playground/mcp-call" && method === "POST") {
      const input = JSON.parse(body || "{}")     
                      
                                            
       ;
      // Route beldex_x402_fetch to local in-process x402 routes cleanly when targeting /api/x402/*
      if (input.name === "beldex_x402_fetch") {
        const targetUrl = String(input.arguments?.url ?? `${proto}://${host}/api/x402/research`);
        const parsed = new URL(targetUrl);
        if (parsed.pathname.startsWith("/api/x402/")) {
          const trace = await internalClient.fetchPaid(targetUrl, {
            method: input.arguments?.method === "POST" ? "POST" : "GET",
            body: typeof input.arguments?.body === "string" ? input.arguments.body : undefined,
            reason: typeof input.arguments?.reason === "string" ? input.arguments.reason : "MCP x402 fetch",
            humanApproved: Boolean(input.arguments?.human_approved),
          });
          writeJson(res, 200, {
            isError: !trace.ok,
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  trace,
                  (_k, v) => (typeof v === "bigint" ? v.toString() : v),
                  2
                ),
              },
            ],
          });
          return;
        }
      }
      const result = await mcpRouter.callTool(input.name ?? "", input.arguments ?? {});
      writeJson(res, 200, result);
      return;
    }

    if (path === "/api/playground/run-scenario" && method === "POST") {
      const { scenario } = JSON.parse(body || "{}")                         ;
      const base = "https://sandbox.beldex-agentkit.local";

      if (scenario === "bdx-research") {
        const trace = await internalClient.fetchPaid(`${base}/api/x402/research`, {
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
        writeJson(res, 200, trace);
        return;
      }

      if (scenario === "pusdc-inference") {
        const trace = await internalClient.fetchPaid(`${base}/api/x402/fhe-inference`, {
          method: "POST",
          body: JSON.stringify({ task: "confidential-risk-check" }),
          reason: "Playground pUSDC Privacy Token x402 call",
        });
        writeJson(res, 200, trace);
        return;
      }

      if (scenario === "human-escalation") {
        const trace = await internalClient.fetchPaid(`${base}/api/x402/high-value`, {
          reason: "High-value institutional brief (unapproved)",
          humanApproved: false,
        });
        writeJson(res, 200, trace);
        return;
      }

      if (scenario === "human-approved") {
        const trace = await internalClient.fetchPaid(`${base}/api/x402/high-value`, {
          reason: "High-value institutional brief (human confirmed)",
          humanApproved: true,
        });
        writeJson(res, 200, trace);
        return;
      }

      if (scenario === "over-cap") {
        const trace = await internalClient.fetchPaid(`${base}/api/x402/over-cap`, {
          reason: "Test overspend cap",
        });
        writeJson(res, 200, trace);
        return;
      }

      if (scenario === "untrusted-merchant") {
        const trace = await internalClient.fetchPaid(`${base}/api/x402/untrusted`, {
          reason: "Test allowlist protection",
        });
        writeJson(res, 200, trace);
        return;
      }

      if (scenario === "replay-attack") {
        if (!lastValidProof) {
          const seed = await internalClient.fetchPaid(`${base}/api/x402/research`, {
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
        const replayRes = await handleX402Fetch(lastValidProof .url, {
          headers: {
            [X402_HEADER_PROOF]: encodeHeaderJson({
              scheme: "x402-bdx-v1",
              invoice_id: lastValidProof .invoice_id,
              txid: lastValidProof .txid,
              signature: lastValidProof .signature,
              asset: lastValidProof .asset,
            }),
          },
        });
        writeJson(res, 200, {
          scenario: "replay-attack",
          replayed_txid: lastValidProof .txid,
          httpStatus: replayRes.status,
          blocked: replayRes.status === 402,
          server_response: await replayRes.json(),
        });
        return;
      }

      if (scenario === "bns-card") {
        const verification = await verifyBnsAgentCard(oracleAgentCard, backend);
        writeJson(res, 200, { card: oracleAgentCard, verification });
        return;
      }

      writeJson(res, 400, { error: `Unknown scenario "${scenario}"` });
      return;
    }

    writeJson(res, 404, { error: `API route not found: ${path}` });
  } catch (err) {
    writeJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
  }
}
