![Beldex AgentKit](public/assets/hero-prism.jpg)

# Beldex AgentKit

**Confidential AI Agent Payment Rail, Policy Firewall, Private `x402-bdx` Gateway, BNS Agent Identity, and MCP Server for Beldex.**

**Live Interactive Playground:** https://beldex-agentkit.vercel.app/

Built with zero runtime dependencies in pure TypeScript for Node 22.6+ / Node 24, matching Beldex's live `docs.beldex.io` JSON-RPC 2.0 specifications (`beldexd`, `beldex-wallet-rpc`, Flash TXs, `get_tx_proof` / `check_tx_proof`, `bns_resolve`, and Proto Testnet `HF-PROTO` Privacy Tokens).

## Why Beldex AgentKit Exists

1. **Confidential AI Commerce (Not Transparent Ledgers):** Existing HTTP 402 (`x402`) agent payment stacks settle on public chains, exposing corporate API spend, tool-call frequency, and counterparty graphs. `x402-bdx` settles privately via Beldex Flash transactions (`priority: 0`) and verifies payment server-side using Beldex's native `check_tx_proof` bound to a single-use invoice challenge.
2. **Safe Autonomous Spending:** `@bdxi/web3js` is browser-extension-only (interactive human popups). Giving an LLM raw access to `beldex-wallet-rpc` spend keys is unsafe. Beldex AgentKit puts a deterministic **Policy Firewall** (per-asset atomic caps, rolling 24h budgets, BNS/address allowlists, Flash-only enforcement, human-approval escalation thresholds, and kill switch) between the agent and wallet spend keys.
3. **Daemon-Verified BNS Agent Identities:** `@bdxi/web3js` returns `verified: false` on BNS resolution and notes that raw `SigV1` messages lack cross-origin domain binding. Beldex AgentKit implements exact **RFC 7693 BLAKE2b-256** BNS hashing, daemon `bns_resolve` verification, signed **BNS Agent Capability Cards**, and structured **`SIBDX`** (Sign-In with Beldex) auth challenges.
4. **Zero-Friction Local Testing + Live RPC Parity:** Because `docs.beldex.io` currently publishes no public remote testnet JSON-RPC URL and syncing `beldexd` takes 44.8+ GB, Beldex AgentKit ships with both:
   - `--mode sandbox`: deterministic HF-PROTO Proto Testnet simulator (real RFC 7693 BLAKE2b-256 BNS hashes, real Ed25519 payment/reserve proofs, exact `testnet.beldex.dev` Flash fee schedule `0.03 BDX/output + 0.019998 BDX/kB`, and seeded `pUSDC` Privacy Token).
   - `--mode live`: spec-exact JSON-RPC 2.0 adapter pointing at your `beldexd` (`127.0.0.1:38157/json_rpc`) and `beldex-wallet-rpc` (`127.0.0.1:19092/json_rpc`).

## Quickstart (Node 22.6+ / Node 24)

```bash
# 1. Run full unit + end-to-end integration test suite
npm test

# 2. Run the end-to-end CLI demo (BNS Card + BDX Flash x402 + pUSDC x402 + Policy Block + Anti-Replay)
npm run demo

# 3. Launch the interactive Web Playground on http://127.0.0.1:4020
npm run playground

# 4. Run the MCP stdio server for Claude Desktop / Claude Code / Cursor
npm run mcp:sandbox
```

## Connecting to Live `beldexd` + `beldex-wallet-rpc`

```bash
BELDEX_MODE=live \
BELDEX_NETWORK=testnet \
BELDEX_DAEMON_RPC_URL=http://127.0.0.1:38157/json_rpc \
BELDEX_WALLET_RPC_URL=http://127.0.0.1:19092/json_rpc \
BELDEX_POLICY_MAX_TX_BDX=10 \
BELDEX_POLICY_WINDOW_BDX=50 \
BELDEX_POLICY_HUMAN_THRESHOLD_BDX=5 \
npm run mcp:live
```

## MCP Client Configuration (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "beldex-agentkit": {
      "command": "node",
      "args": ["/path/to/beldex-agentkit/src/mcp/server.ts", "--mode", "sandbox"]
    }
  }
}
```

## Exposed MCP Tools (11)

| Tool | Type | Description |
|---|---|---|
| `beldex_daemon_info` | Read | Daemon block height, hard fork version, and network mode |
| `beldex_get_balance` | Read | Agent BDX unlocked balance and optional HF-PROTO Privacy Token balance |
| `beldex_list_tokens` | Read | List registered Privacy Token IDs via `get_token_list` |
| `beldex_get_token_info` | Read | Fetch Privacy Token descriptor via `get_token_info` |
| `beldex_resolve_bns` | Read | Resolve `.bdx` name via RFC 7693 BLAKE2b-256 hash + `bns_resolve` |
| `beldex_verify_agent_card` | Read | Verify Ed25519 signature, expiry, and daemon BNS wallet binding |
| `beldex_policy_status` | Read | Inspect active spend caps, rolling budget, kill switch, and audit trail |
| `beldex_send_private_payment` | Policy-Gated | Confidential BDX or Privacy Token transfer + optional `get_tx_proof` |
| `beldex_verify_tx_proof` | Read | Selective-disclosure payment verification via `check_tx_proof` |
| `beldex_verify_reserve_proof` | Read | Proof-of-Reserve verification via `check_reserve_proof` |
| `beldex_x402_fetch` | Policy-Gated | Autonomous confidential HTTP 402 request with BNS + proof verification |

## Architecture Overview

```text
AI Agent (Claude / Cursor / LangChain / Custom Loop)
        |  MCP JSON-RPC 2.0 (stdio) or TypeScript SDK
        v
+--------------------------------------------------------+
|               Beldex AgentKit Core                     |
|  1. Policy Firewall (per-asset caps, 24h budget,       |
|     BNS allowlist, human escalation, kill switch)      |
|  2. BNS Identity & SIBDX Auth (RFC 7693 BLAKE2b-256)   |
|  3. Confidential x402-bdx Client & Server Gate         |
+--------------------------------------------------------+
        |  Exact docs.beldex.io JSON-RPC 2.0
        v
+---------------------------+  +-------------------------+
| beldexd (Daemon RPC)      |  | beldex-wallet-rpc       |
| - bns_resolve / decrypt   |  | - transfer (priority=0) |
| - bns_names_to_owners     |  | - get_tx_proof          |
| - get_token_info / list   |  | - check_tx_proof        |
|                           |  | - get_reserve_proof     |
|                           |  | - register/mint/burn    |
+---------------------------+  +-------------------------+
```

## License

MIT
