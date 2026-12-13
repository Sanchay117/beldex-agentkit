#!/usr/bin/env node
import { createInterface } from "node:readline";
import { toAtomic } from "../crypto/units.ts";
import { AgentPolicyFirewall } from "../policy/firewall.ts";
import { BeldexLiveBackend } from "../rpc/live.ts";
import { BeldexSandboxBackend } from "../rpc/sandbox.ts";
import type { BeldexBackend, SpendPolicyConfig } from "../types.ts";
import { BeldexMcpRouter } from "./tools.ts";

const SERVER_INFO = {
  name: "beldex-agentkit-mcp",
  version: "0.1.0",
};

const PROTOCOL_VERSION = "2024-11-05";

interface McpJsonRpcMessage {
  jsonrpc: "2.0";
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export async function handleMcpJsonRpc(
  router: BeldexMcpRouter,
  msg: McpJsonRpcMessage
): Promise<Record<string, unknown> | null> {
  // Notifications carry no `id` and expect no reply.
  if (msg.id === undefined) {
    return null;
  }

  const respond = (result: unknown) => ({
    jsonrpc: "2.0",
    id: msg.id,
    result,
  });

  const respondError = (code: number, message: string) => ({
    jsonrpc: "2.0",
    id: msg.id,
    error: { code, message },
  });

  switch (msg.method) {
    case "initialize":
      return respond({
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: SERVER_INFO,
      });

    case "ping":
      return respond({});

    case "tools/list":
      return respond({
        tools: router.listTools(),
      });

    case "tools/call": {
      const name = String(msg.params?.name ?? "");
      const args = (msg.params?.arguments ?? {}) as Record<string, unknown>;
      const result = await router.callTool(name, args);
      return respond(result);
    }

    default:
      return respondError(-32601, `Method not found: ${msg.method ?? "unknown"}`);
  }
}

export function buildDefaultBackendFromEnv(argv = process.argv): {
  backend: BeldexBackend;
  firewall: AgentPolicyFirewall;
} {
  const modeArgIdx = argv.indexOf("--mode");
  const mode =
    (modeArgIdx !== -1 ? argv[modeArgIdx + 1] : undefined) ??
    process.env.BELDEX_MODE ??
    "sandbox";

  let backend: BeldexBackend;
  let defaultAllowedAssets: string[] = ["BDX"];
  let defaultAllowedRecipients: string[] | undefined;

  if (mode === "live") {
    backend = new BeldexLiveBackend({
      daemonRpcUrl: process.env.BELDEX_DAEMON_RPC_URL ?? "http://127.0.0.1:38157/json_rpc",
      walletRpcUrl: process.env.BELDEX_WALLET_RPC_URL ?? "http://127.0.0.1:19092/json_rpc",
      network: (process.env.BELDEX_NETWORK as "mainnet" | "testnet") ?? "testnet",
      ...(process.env.BELDEX_WALLET_RPC_USER
        ? {
            walletAuth: {
              username: process.env.BELDEX_WALLET_RPC_USER,
              password: process.env.BELDEX_WALLET_RPC_PASS ?? "",
            },
          }
        : {}),
    });
  } else {
    const sandbox = new BeldexSandboxBackend();
    backend = sandbox;
    defaultAllowedAssets = ["BDX", sandbox.pusdcTokenId];
    defaultAllowedRecipients = ["research-oracle.bdx", "fhe-inference.bdx"];
  }

  let defaultAssetLimits: SpendPolicyConfig["assetLimits"];
  if (mode !== "live" && backend instanceof BeldexSandboxBackend) {
    defaultAssetLimits = {
      [backend.pusdcTokenId]: {
        maxPerTxAtomic: toAtomic("25", 6),
        maxWindowSpendAtomic: toAtomic("100", 6),
        humanApprovalThresholdAtomic: toAtomic("10", 6),
      },
    };
  }

  const policy: SpendPolicyConfig = {
    maxPerTxAtomic: toAtomic(process.env.BELDEX_POLICY_MAX_TX_BDX ?? "10", 9),
    maxWindowSpendAtomic: toAtomic(process.env.BELDEX_POLICY_WINDOW_BDX ?? "50", 9),
    windowMs: Number(process.env.BELDEX_POLICY_WINDOW_MS ?? 24 * 60 * 60 * 1000),
    humanApprovalThresholdAtomic: toAtomic(
      process.env.BELDEX_POLICY_HUMAN_THRESHOLD_BDX ?? "5",
      9
    ),
    ...(defaultAssetLimits ? { assetLimits: defaultAssetLimits } : {}),
    allowedAssets: defaultAllowedAssets,
    allowedRecipients: process.env.BELDEX_POLICY_ALLOWLIST
      ? process.env.BELDEX_POLICY_ALLOWLIST.split(",").map((s) => s.trim()).filter(Boolean)
      : defaultAllowedRecipients,
    requireFlash: true,
    paused: false,
  };

  return { backend, firewall: new AgentPolicyFirewall(policy) };
}

function startStdioServer(): void {
  const { backend, firewall } = buildDefaultBackendFromEnv();
  const router = new BeldexMcpRouter(backend, firewall);

  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed) as McpJsonRpcMessage;
      const reply = await handleMcpJsonRpc(router, msg);
      if (reply) {
        process.stdout.write(`${JSON.stringify(reply)}\n`);
      }
    } catch (err) {
      const errorReply = {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32700,
          message: `Parse error: ${err instanceof Error ? err.message : String(err)}`,
        },
      };
      process.stdout.write(`${JSON.stringify(errorReply)}\n`);
    }
  });
}

// Only start stdio transport when executed directly as CLI entry point.
const isDirectRun =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith("server.ts") || process.argv[1].endsWith("beldex-mcp"));

if (isDirectRun) {
  startStdioServer();
}
