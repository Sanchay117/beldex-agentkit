import { verifyBnsAgentCard } from "../bns/agent-identity.mjs";
import { BDX_DECIMALS, fromAtomic, toAtomic } from "../crypto/units.mjs";
import { AgentPolicyFirewall } from "../policy/firewall.mjs";
import { BELDEX_TRANSFER_PRIORITY } from "../types.mjs";
                                                               
import { X402BeldexClient } from "../x402/client.mjs";

                                    
               
                      
                
                   
                                        
                        
    
 

                                    
                                                 
                    
 

export const BELDEX_MCP_TOOLS                               = [
  {
    name: "beldex_daemon_info",
    description:
      "Query Beldex daemon status, current block height, hard fork version, and network mode.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "beldex_get_balance",
    description:
      "Get the agent wallet's BDX balance (and optional HF-PROTO Privacy Token balance) plus address.",
    inputSchema: {
      type: "object",
      properties: {
        token_id: {
          type: "string",
          description: "Optional 64-char hex HF-PROTO Privacy Token ID to also query.",
        },
      },
    },
  },
  {
    name: "beldex_list_tokens",
    description:
      "List registered HF-PROTO Privacy Tokens on the Beldex daemon (`get_token_list`).",
    inputSchema: {
      type: "object",
      properties: {
        offset: { type: "number", description: "Pagination offset (default 0)." },
        count: { type: "number", description: "Max results (default 25)." },
      },
    },
  },
  {
    name: "beldex_get_token_info",
    description:
      "Fetch on-chain Privacy Token descriptor (ticker, supply, decimals, owner, meta_info) via `get_token_info`.",
    inputSchema: {
      type: "object",
      properties: {
        token_id: { type: "string", description: "64-char hex Privacy Token ID." },
      },
      required: ["token_id"],
    },
  },
  {
    name: "beldex_resolve_bns",
    description:
      "Resolve a human-readable `.bdx` Beldex Name Service identity via RFC 7693 BLAKE2b-256 hash and daemon RPC (`bns_resolve`).",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "BNS name such as research-oracle.bdx." },
      },
      required: ["name"],
    },
  },
  {
    name: "beldex_verify_agent_card",
    description:
      "Verify a signed BNS Agent Capability Card (Ed25519 signature, expiry, and live daemon BNS wallet binding).",
    inputSchema: {
      type: "object",
      properties: {
        card: { type: "object", description: "BnsAgentCard JSON object." },
      },
      required: ["card"],
    },
  },
  {
    name: "beldex_policy_status",
    description:
      "Inspect the active Agent Policy Firewall limits, remaining rolling budget, kill-switch state, and recent audit log.",
    inputSchema: {
      type: "object",
      properties: {
        asset: { type: "string", description: 'Asset identifier (default "BDX").' },
      },
    },
  },
  {
    name: "beldex_send_private_payment",
    description:
      "Send a confidential BDX or Privacy Token transfer through the Agent Policy Firewall and optionally return a cryptographic `get_tx_proof` receipt.",
    inputSchema: {
      type: "object",
      properties: {
        to: {
          type: "string",
          description: "Destination Beldex address or `.bdx` BNS name.",
        },
        amount_display: {
          type: "string",
          description: 'Human-readable decimal amount (e.g., "2.5").',
        },
        asset: {
          type: "string",
          description: '"BDX" (default) or 64-char hex Privacy Token ID.',
        },
        flash: {
          type: "boolean",
          description: "Use instant Flash TX priority=0 (default true).",
        },
        proof_message: {
          type: "string",
          description: "Optional message bound inside `get_tx_proof` for selective disclosure.",
        },
        reason: { type: "string", description: "Audit log justification." },
        human_approved: {
          type: "boolean",
          description: "Explicit human confirmation if amount exceeds autonomous threshold.",
        },
      },
      required: ["to", "amount_display"],
    },
  },
  {
    name: "beldex_verify_tx_proof",
    description:
      "Verify a Beldex selective-disclosure payment proof via `check_tx_proof` without revealing sender identity.",
    inputSchema: {
      type: "object",
      properties: {
        txid: { type: "string" },
        address: { type: "string" },
        signature: { type: "string" },
        message: { type: "string" },
      },
      required: ["txid", "address", "signature"],
    },
  },
  {
    name: "beldex_verify_reserve_proof",
    description:
      "Verify a Beldex Proof-of-Reserve signature via `check_reserve_proof`.",
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string" },
        signature: { type: "string" },
        message: { type: "string" },
      },
      required: ["address", "signature"],
    },
  },
  {
    name: "beldex_x402_fetch",
    description:
      "Call a confidential HTTP 402 (`x402-bdx`) endpoint: verifies BNS, checks Policy Firewall, settles via Flash TX, attaches `get_tx_proof`, and returns unlocked data.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target HTTP(S) endpoint URL." },
        method: { type: "string", enum: ["GET", "POST"] },
        body: { type: "string", description: "Optional JSON string request body." },
        reason: { type: "string", description: "Audit log reason." },
        human_approved: { type: "boolean" },
      },
      required: ["url"],
    },
  },
];

function okJson(data         )                    {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(
          data,
          (_k, v) => (typeof v === "bigint" ? v.toString() : v),
          2
        ),
      },
    ],
  };
}

function errJson(message        , details          )                    {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify(
          { error: message, ...(details !== undefined ? { details } : {}) },
          (_k, v) => (typeof v === "bigint" ? v.toString() : v),
          2
        ),
      },
    ],
  };
}

export class BeldexMcpRouter {
                   backend               ;
                   firewall                     ;
                   x402Client                  ;

  constructor(backend               , firewall                     ) {
    this.backend = backend;
    this.firewall = firewall;
    this.x402Client = new X402BeldexClient(backend, firewall);
  }

  listTools()                               {
    return BELDEX_MCP_TOOLS;
  }

  async callTool(name        , args                          = {})                             {
    try {
      switch (name) {
        case "beldex_daemon_info": {
          const info = await this.backend.getDaemonInfo();
          return okJson({ mode: this.backend.mode, network: this.backend.network, ...info });
        }

        case "beldex_get_balance": {
          const [{ address }, bal] = await Promise.all([
            this.backend.getWalletAddress(),
            this.backend.getBalance(),
          ]);
          const out                          = {
            mode: this.backend.mode,
            address,
            bdx_balance: fromAtomic(bal.balance, BDX_DECIMALS),
            bdx_unlocked: fromAtomic(bal.unlocked_balance, BDX_DECIMALS),
            bdx_balance_atomic: bal.balance.toString(),
          };
          if (typeof args.token_id === "string" && args.token_id.trim()) {
            const info = await this.backend.getTokenInfo(args.token_id);
            const tbal = await this.backend.getTokenBalance(args.token_id);
            out.token = {
              token_id: info.token_id,
              ticker: info.ticker,
              balance: fromAtomic(tbal, info.decimal_point),
              balance_atomic: tbal.toString(),
              decimal_point: info.decimal_point,
            };
          }
          return okJson(out);
        }

        case "beldex_list_tokens": {
          const offset = typeof args.offset === "number" ? args.offset : 0;
          const count = typeof args.count === "number" ? args.count : 25;
          const list = await this.backend.listTokens(offset, count);
          return okJson(list);
        }

        case "beldex_get_token_info": {
          const tokenId = String(args.token_id ?? "");
          const info = await this.backend.getTokenInfo(tokenId);
          return okJson(info);
        }

        case "beldex_resolve_bns": {
          const record = await this.backend.resolveBns(String(args.name ?? ""));
          return okJson(record);
        }

        case "beldex_verify_agent_card": {
          const card = args.card                ;
          const result = await verifyBnsAgentCard(card, this.backend);
          return okJson(result);
        }

        case "beldex_policy_status": {
          const asset = typeof args.asset === "string" ? args.asset : "BDX";
          const cfg = this.firewall.getConfig();
          const remaining = this.firewall.getRemainingBudgetAtomic(asset);
          const spent = this.firewall.getWindowSpentAtomic(asset);
          return okJson({
            asset,
            paused: Boolean(cfg.paused),
            require_flash: Boolean(cfg.requireFlash),
            max_per_tx_atomic: cfg.maxPerTxAtomic.toString(),
            max_window_spend_atomic: cfg.maxWindowSpendAtomic.toString(),
            human_approval_threshold_atomic:
              cfg.humanApprovalThresholdAtomic?.toString() ?? null,
            window_ms: cfg.windowMs,
            window_spent_atomic: spent.toString(),
            remaining_window_budget_atomic: remaining.toString(),
            allowed_assets: cfg.allowedAssets ?? ["BDX"],
            allowed_recipients: cfg.allowedRecipients ?? [],
            denied_recipients: cfg.deniedRecipients ?? [],
            recent_audit_entries: this.firewall.getAuditLog().slice(-10),
          });
        }

        case "beldex_send_private_payment": {
          const toRaw = String(args.to ?? "").trim();
          const asset = typeof args.asset === "string" && args.asset.trim() ? args.asset.trim() : "BDX";
          const flash = typeof args.flash === "boolean" ? args.flash : true;
          const amountDisplay = String(args.amount_display ?? "");

          let decimals = BDX_DECIMALS;
          if (asset !== "BDX") {
            const tokenInfo = await this.backend.getTokenInfo(asset);
            decimals = tokenInfo.decimal_point;
          }
          const amountAtomic = toAtomic(amountDisplay, decimals);

          let recipientAddress = toRaw;
          let recipientBns                    ;
          if (toRaw.toLowerCase().endsWith(".bdx")) {
            const resolved = await this.backend.resolveBns(toRaw);
            if (!resolved.wallet) {
              return errJson(`BNS name "${toRaw}" has no mapped wallet address`);
            }
            recipientAddress = resolved.wallet;
            recipientBns = resolved.name;
          }

          const decision = this.firewall.evaluate({
            recipientAddress,
            recipientBns,
            amountAtomic,
            asset,
            flash,
            reason: typeof args.reason === "string" ? args.reason : "MCP direct private payment",
            humanApproved: Boolean(args.human_approved),
          });

          if (decision.status !== "ALLOW") {
            return errJson(`Transfer blocked by Policy Firewall (${decision.status})`, decision);
          }

          const tx = await this.backend.transfer({
            destinations: [{ address: recipientAddress, amount: amountAtomic }],
            priority: flash
              ? BELDEX_TRANSFER_PRIORITY.flash
              : BELDEX_TRANSFER_PRIORITY.unimportant,
            get_tx_key: true,
            ...(asset !== "BDX" ? { token_id: asset } : {}),
          });

          this.firewall.recordSettlement(asset, amountAtomic, tx.tx_hash);

          let txProof                    ;
          if (typeof args.proof_message === "string") {
            const proof = await this.backend.getTxProof(
              tx.tx_hash,
              recipientAddress,
              args.proof_message
            );
            txProof = proof.signature;
          }

          return okJson({
            status: "SETTLED",
            tx_hash: tx.tx_hash,
            recipient_address: recipientAddress,
            recipient_bns: recipientBns ?? null,
            asset,
            amount_display: amountDisplay,
            amount_atomic: amountAtomic.toString(),
            fee_bdx: fromAtomic(tx.fee, BDX_DECIMALS),
            flash: tx.flash,
            tx_proof: txProof ?? null,
            remaining_window_budget_atomic:
              this.firewall.getRemainingBudgetAtomic(asset).toString(),
          });
        }

        case "beldex_verify_tx_proof": {
          const res = await this.backend.checkTxProof(
            String(args.txid ?? ""),
            String(args.address ?? ""),
            String(args.signature ?? ""),
            typeof args.message === "string" ? args.message : ""
          );
          return okJson({
            good: res.good,
            in_pool: res.in_pool,
            confirmations: res.confirmations,
            received_atomic: res.received.toString(),
            received_bdx: fromAtomic(res.received, BDX_DECIMALS),
          });
        }

        case "beldex_verify_reserve_proof": {
          const res = await this.backend.checkReserveProof(
            String(args.address ?? ""),
            String(args.signature ?? ""),
            typeof args.message === "string" ? args.message : ""
          );
          return okJson({
            good: res.good,
            total_atomic: res.total.toString(),
            total_bdx: fromAtomic(res.total, BDX_DECIMALS),
            spent_atomic: res.spent.toString(),
            spent_bdx: fromAtomic(res.spent, BDX_DECIMALS),
          });
        }

        case "beldex_x402_fetch": {
          const trace = await this.x402Client.fetchPaid(String(args.url ?? ""), {
            method: args.method === "POST" ? "POST" : "GET",
            body: typeof args.body === "string" ? args.body : undefined,
            reason: typeof args.reason === "string" ? args.reason : undefined,
            humanApproved: Boolean(args.human_approved),
          });
          return trace.ok ? okJson(trace) : errJson(trace.error ?? "x402 fetch failed", trace);
        }

        default:
          return errJson(`Unknown MCP tool: "${name}"`);
      }
    } catch (err) {
      return errJson(err instanceof Error ? err.message : String(err));
    }
  }
}
