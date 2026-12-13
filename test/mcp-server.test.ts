import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { describe, it } from "node:test";
import { buildSibdxChallenge, signBnsAgentCard } from "../src/bns/agent-identity.ts";
import { toAtomic } from "../src/crypto/units.ts";
import { handleMcpJsonRpc } from "../src/mcp/server.ts";
import { BeldexMcpRouter } from "../src/mcp/tools.ts";
import { AgentPolicyFirewall } from "../src/policy/firewall.ts";
import { BeldexSandboxBackend } from "../src/rpc/sandbox.ts";

describe("Beldex MCP JSON-RPC 2.0 Server & Tools", () => {
  const backend = new BeldexSandboxBackend("250");
  const firewall = new AgentPolicyFirewall({
    maxPerTxAtomic: toAtomic("10", 9),
    maxWindowSpendAtomic: toAtomic("50", 9),
    windowMs: 24 * 60 * 60 * 1000,
    allowedAssets: ["BDX", backend.pusdcTokenId],
    allowedRecipients: ["research-oracle.bdx", "fhe-inference.bdx"],
    requireFlash: true,
  });
  const router = new BeldexMcpRouter(backend, firewall);

  it("handles MCP initialize, ping, and tools/list with all 11 tools", async () => {
    const init = await handleMcpJsonRpc(router, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {},
    });
    assert.equal((init?.result as { protocolVersion: string }).protocolVersion, "2024-11-05");

    const list = await handleMcpJsonRpc(router, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    const tools = (list?.result as { tools: Array<{ name: string }> }).tools;
    assert.equal(tools.length, 11);
    assert.ok(tools.some((t) => t.name === "beldex_x402_fetch"));
    assert.ok(tools.some((t) => t.name === "beldex_send_private_payment"));
  });

  it("resolves BNS, verifies signed Agent Card, and rejects tampered cards", async () => {
    const kp = generateKeyPairSync("ed25519");
    const card = signBnsAgentCard(
      {
        schema: "beldex-agent-card/v1",
        bns_name: "research-oracle.bdx",
        wallet_address: backend.oracleAddress,
        bchat_id: "bd" + "a1".repeat(32),
        endpoints: [
          {
            path: "/api/x402/research",
            method: "GET",
            price_atomic: toAtomic("1.5", 9).toString(),
            asset: "BDX",
            description: "Research report",
          },
        ],
        public_key_pem: kp.publicKey.export({ type: "spki", format: "pem" }).toString(),
        issued_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
      },
      kp.privateKey.export({ type: "pkcs8", format: "pem" }).toString()
    );

    const okReply = await router.callTool("beldex_verify_agent_card", { card });
    assert.equal(okReply.isError, undefined);
    const parsedOk = JSON.parse(okReply.content[0].text) as { valid: boolean };
    assert.equal(parsedOk.valid, true);

    // Tamper with wallet_address after signing
    const tampered = { ...card, wallet_address: backend.unapprovedAddress };
    const badReply = await router.callTool("beldex_verify_agent_card", { card: tampered });
    const parsedBad = JSON.parse(badReply.content[0].text) as { valid: boolean; reasons: string[] };
    assert.equal(parsedBad.valid, false);
    assert.ok(parsedBad.reasons.length >= 2);
  });

  it("sends policy-approved private payment with proof and verifies via check_tx_proof", async () => {
    const payRes = await router.callTool("beldex_send_private_payment", {
      to: "research-oracle.bdx",
      amount_display: "2.25",
      asset: "BDX",
      flash: true,
      proof_message: "invoice-42",
      reason: "MCP unit test",
    });
    assert.equal(payRes.isError, undefined);
    const paid = JSON.parse(payRes.content[0].text) as {
      tx_hash: string;
      recipient_address: string;
      tx_proof: string;
    };
    assert.ok(paid.tx_hash);
    assert.ok(paid.tx_proof.startsWith("OutProofV2"));

    const verifyRes = await router.callTool("beldex_verify_tx_proof", {
      txid: paid.tx_hash,
      address: paid.recipient_address,
      signature: paid.tx_proof,
      message: "invoice-42",
    });
    const verified = JSON.parse(verifyRes.content[0].text) as {
      good: boolean;
      received_bdx: string;
    };
    assert.equal(verified.good, true);
    assert.equal(verified.received_bdx, "2.25");
  });

  it("generates and verifies Proof-of-Reserve and SIBDX domain-bound challenges", async () => {
    const reserveProof = await backend.getReserveProof(false, toAtomic("50", 9), "audit-q4-2026");
    const check = await router.callTool("beldex_verify_reserve_proof", {
      address: backend.agentAddress,
      signature: reserveProof.signature,
      message: "audit-q4-2026",
    });
    const parsed = JSON.parse(check.content[0].text) as { good: boolean; total_bdx: string };
    assert.equal(parsed.good, true);
    assert.equal(parsed.total_bdx, "50");

    const sibdx = buildSibdxChallenge({
      domain: "agent.beldex.dev",
      uri: "https://agent.beldex.dev/auth",
      address: backend.agentAddress,
      bnsName: "agent-treasury.bdx",
      network: "testnet",
      statement: "Authenticate AI agent operator session",
    });
    assert.match(sibdx.message, /agent\.beldex\.dev/);
    assert.match(sibdx.message, /BNS: agent-treasury\.bdx/);
    assert.match(sibdx.message, /Expiration Time:/);
  });
});
