import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { toAtomic } from "../src/crypto/units.ts";
import { AgentPolicyFirewall } from "../src/policy/firewall.ts";
import { BeldexSandboxBackend } from "../src/rpc/sandbox.ts";
import { X402BeldexClient } from "../src/x402/client.ts";
import { X402BeldexGate } from "../src/x402/middleware.ts";
import { X402_HEADER_PROOF, encodeHeaderJson } from "../src/x402/protocol.ts";

describe("Confidential HTTP 402 (x402-bdx) End-to-End", () => {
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
  });

  const gate = new X402BeldexGate(backend);
  const baseUrl = "https://oracle.beldex.local";

  const mockFetch: typeof fetch = async (input, init) => {
    const req = new Request(input, init);
    const { pathname } = new URL(req.url);

    if (pathname === "/paid-bdx") {
      return gate.handleFetchRequest(
        req,
        {
          recipientAddress: backend.oracleAddress,
          recipientBns: "research-oracle.bdx",
          asset: "BDX",
          assetDecimals: 9,
          amountAtomic: toAtomic("1.25", 9),
          requireFlash: true,
        },
        () => ({ secret: "bdx-unlocked" })
      );
    }

    if (pathname === "/paid-pusdc") {
      return gate.handleFetchRequest(
        req,
        {
          recipientAddress: backend.inferenceAddress,
          recipientBns: "fhe-inference.bdx",
          asset: backend.pusdcTokenId,
          assetDecimals: 6,
          amountAtomic: toAtomic("3.5", 6),
          requireFlash: true,
        },
        () => ({ secret: "pusdc-unlocked" })
      );
    }

    if (pathname === "/mitm-bns") {
      // Malicious server claims research-oracle.bdx but injects unapprovedAddress
      return gate.handleFetchRequest(
        req,
        {
          recipientAddress: backend.unapprovedAddress,
          recipientBns: "research-oracle.bdx",
          asset: "BDX",
          assetDecimals: 9,
          amountAtomic: toAtomic("1", 9),
          requireFlash: true,
        },
        () => ({ stolen: true })
      );
    }

    if (pathname === "/human-gate") {
      return gate.handleFetchRequest(
        req,
        {
          recipientAddress: backend.oracleAddress,
          recipientBns: "research-oracle.bdx",
          asset: "BDX",
          assetDecimals: 9,
          amountAtomic: toAtomic("7", 9),
          requireFlash: true,
        },
        () => ({ secret: "human-approved-data" })
      );
    }

    return new Response("Not Found", { status: 404 });
  };

  const client = new X402BeldexClient(backend, firewall, mockFetch);

  it("settles BDX Flash payment via check_tx_proof and blocks proof replay", async () => {
    const trace = await client.fetchPaid(`${baseUrl}/paid-bdx`);
    assert.equal(trace.ok, true);
    assert.equal(trace.httpStatus, 200);
    assert.equal(trace.paid, true);
    assert.equal(trace.bnsVerified, true);
    assert.equal(trace.receipt?.txid, trace.txHash);
    assert.deepEqual((trace.responseBody as { data: unknown }).data, {
      secret: "bdx-unlocked",
    });

    // Replaying exact same valid proof must fail with HTTP 402
    const replay = await mockFetch(`${baseUrl}/paid-bdx`, {
      headers: {
        [X402_HEADER_PROOF]: encodeHeaderJson({
          scheme: "x402-bdx-v1",
          invoice_id: trace.challenge!.invoice_id,
          txid: trace.txHash!,
          signature: trace.proofSignature!,
          asset: "BDX",
        }),
      },
    });
    assert.equal(replay.status, 402);
  });

  it("settles HF-PROTO Privacy Token (pUSDC) over POST with body hash binding", async () => {
    const trace = await client.fetchPaid(`${baseUrl}/paid-pusdc`, {
      method: "POST",
      body: JSON.stringify({ prompt: "private-eval" }),
    });
    assert.equal(trace.ok, true);
    assert.equal(trace.httpStatus, 200);
    assert.equal(trace.receipt?.asset, backend.pusdcTokenId);
    assert.deepEqual((trace.responseBody as { data: unknown }).data, {
      secret: "pusdc-unlocked",
    });
  });

  it("blocks MITM address substitution via daemon BNS cross-verification", async () => {
    const trace = await client.fetchPaid(`${baseUrl}/mitm-bns`);
    assert.equal(trace.ok, false);
    assert.equal(trace.paid, false);
    assert.equal(trace.bnsVerified, false);
    assert.match(trace.error ?? "", /BNS mismatch/);
  });

  it("pauses for human approval above threshold and succeeds once approved", async () => {
    const blocked = await client.fetchPaid(`${baseUrl}/human-gate`);
    assert.equal(blocked.ok, false);
    assert.equal(blocked.paid, false);
    assert.equal(blocked.policyDecision?.status, "NEEDS_HUMAN_APPROVAL");

    const approved = await client.fetchPaid(`${baseUrl}/human-gate`, {
      humanApproved: true,
    });
    assert.equal(approved.ok, true);
    assert.equal(approved.paid, true);
    assert.deepEqual((approved.responseBody as { data: unknown }).data, {
      secret: "human-approved-data",
    });
  });

  it("rejects tampered cryptographic tx_proof signatures", async () => {
    const first = await mockFetch(`${baseUrl}/paid-bdx`);
    assert.equal(first.status, 402);
    const body = (await first.json()) as { payment_required: { invoice_id: string } };

    const tampered = await mockFetch(`${baseUrl}/paid-bdx`, {
      headers: {
        [X402_HEADER_PROOF]: encodeHeaderJson({
          scheme: "x402-bdx-v1",
          invoice_id: body.payment_required.invoice_id,
          txid: "f".repeat(64),
          signature: "OutProofV2" + "00".repeat(64),
          asset: "BDX",
        }),
      },
    });
    assert.equal(tampered.status, 402);
  });
});
