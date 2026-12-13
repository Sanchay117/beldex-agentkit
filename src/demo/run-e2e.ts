import { generateKeyPairSync } from "node:crypto";
import { signBnsAgentCard, verifyBnsAgentCard } from "../bns/agent-identity.ts";
import { fromAtomic, toAtomic } from "../crypto/units.ts";
import { AgentPolicyFirewall } from "../policy/firewall.ts";
import { BeldexSandboxBackend } from "../rpc/sandbox.ts";
import { X402BeldexClient } from "../x402/client.ts";
import { X402BeldexGate } from "../x402/middleware.ts";
import { X402_HEADER_PROOF, encodeHeaderJson } from "../x402/protocol.ts";

async function main(): Promise<void> {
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
  const baseUrl = "https://research-oracle.bdx.local";

  const x402Fetch: typeof fetch = async (input, init) => {
    const req = new Request(input, init);
    const { pathname } = new URL(req.url);

    if (pathname === "/api/private-research") {
      return gate.handleFetchRequest(
        req,
        {
          recipientAddress: backend.oracleAddress,
          recipientBns: "research-oracle.bdx",
          asset: "BDX",
          assetDecimals: 9,
          amountAtomic: toAtomic("1.5", 9),
          requireFlash: true,
          description: "Private threat-intel research report",
        },
        () => ({
          report: "Zero-leak confidential alpha delivered via Beldex Flash x402",
          privacy_guarantee:
            "Sender address, balance, and spend graph hidden by CLSAG + Bulletproofs++",
        })
      );
    }

    if (pathname === "/api/fhe-inference") {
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
          model: "beldex-fhe-classifier-v1",
          output: { risk_score: 0.04, verdict: "SAFE" },
          settled_asset: "pUSDC (HF-PROTO Confidential Asset)",
        })
      );
    }

    if (pathname === "/api/over-budget") {
      return gate.handleFetchRequest(
        req,
        {
          recipientAddress: backend.oracleAddress,
          recipientBns: "research-oracle.bdx",
          asset: "BDX",
          assetDecimals: 9,
          amountAtomic: toAtomic("25", 9),
          requireFlash: true,
          description: "Expensive call exceeding 10 BDX per-tx Policy Firewall cap",
        },
        () => ({ ok: true })
      );
    }

    return new Response(JSON.stringify({ error: "Not found" }), {
      status: 404,
      headers: { "content-type": "application/json" },
    });
  };

  const client = new X402BeldexClient(backend, firewall, x402Fetch);

  console.log("=== Beldex AgentKit E2E Demo (HF-PROTO Sandbox) ===\n");

  // 1. BNS Agent Identity & Capability Card verification
  const kp = generateKeyPairSync("ed25519");
  const card = signBnsAgentCard(
    {
      schema: "beldex-agent-card/v1",
      bns_name: "research-oracle.bdx",
      wallet_address: backend.oracleAddress,
      bchat_id: "bd" + "a1".repeat(32),
      endpoints: [
        {
          path: "/api/private-research",
          method: "GET",
          price_atomic: toAtomic("1.5", 9).toString(),
          asset: "BDX",
          description: "Private research report",
        },
      ],
      public_key_pem: kp.publicKey.export({ type: "spki", format: "pem" }).toString(),
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 3600_000).toISOString(),
    },
    kp.privateKey.export({ type: "pkcs8", format: "pem" }).toString()
  );
  const cardCheck = await verifyBnsAgentCard(card, backend);
  console.log("1) BNS Agent Card Verification:", {
    bns_name: card.bns_name,
    blake2b_name_hash: cardCheck.bnsRecord?.name_hash,
    valid: cardCheck.valid,
  });

  // 2. Autonomous BDX Flash x402 call
  const res1 = await client.fetchPaid(`${baseUrl}/api/private-research`, {
    reason: "Fetch confidential research brief",
  });
  console.log("\n2) x402-bdx Paid Call (1.5 BDX Flash):", {
    ok: res1.ok,
    httpStatus: res1.httpStatus,
    bnsVerified: res1.bnsVerified,
    txHash: res1.txHash?.slice(0, 16) + "...",
    feeBdx: res1.feeAtomic ? fromAtomic(res1.feeAtomic, 9) : null,
    receiptVerified: Boolean(res1.receipt),
    data: (res1.responseBody as { data?: unknown })?.data,
  });

  // 3. Autonomous HF-PROTO Privacy Token (pUSDC) x402 call
  const res2 = await client.fetchPaid(`${baseUrl}/api/fhe-inference`, {
    method: "POST",
    body: JSON.stringify({ prompt: "score private invoice risk" }),
    reason: "Run FHE inference via pUSDC",
  });
  console.log("\n3) x402-bdx Paid Call (2.5 pUSDC Privacy Token):", {
    ok: res2.ok,
    httpStatus: res2.httpStatus,
    bnsVerified: res2.bnsVerified,
    txHash: res2.txHash?.slice(0, 16) + "...",
    data: (res2.responseBody as { data?: unknown })?.data,
  });

  // 4. Policy Firewall hard block (25 BDX > 10 BDX cap)
  const res3 = await client.fetchPaid(`${baseUrl}/api/over-budget`, {
    reason: "Attempt overspend",
  });
  console.log("\n4) Policy Firewall Block Test (25 BDX > 10 BDX cap):", {
    ok: res3.ok,
    paid: res3.paid,
    decision: res3.policyDecision?.status,
    reasons: res3.policyDecision?.reasons,
  });

  // 5. Anti-Replay test: re-submitting valid proof from call #2 must fail with 402
  const replayRes = await x402Fetch(`${baseUrl}/api/private-research`, {
    headers: {
      [X402_HEADER_PROOF]: encodeHeaderJson({
        scheme: "x402-bdx-v1",
        invoice_id: res1.challenge!.invoice_id,
        txid: res1.txHash!,
        signature: res1.proofSignature!,
        asset: "BDX",
      }),
    },
  });
  const replayBody = (await replayRes.json()) as { error?: string };
  console.log("\n5) Anti-Replay Proof Reuse Test:", {
    httpStatus: replayRes.status,
    rejected: replayRes.status === 402,
    error: replayBody.error,
  });

  const bal = await backend.getBalance();
  const pusdcBal = await backend.getTokenBalance(backend.pusdcTokenId);
  console.log("\nFinal Sandbox Balances:", {
    bdx: fromAtomic(bal.unlocked_balance, 9),
    pUSDC: fromAtomic(pusdcBal, 6),
    auditEntries: firewall.getAuditLog().length,
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
