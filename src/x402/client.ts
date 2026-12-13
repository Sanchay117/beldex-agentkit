import { AgentPolicyFirewall } from "../policy/firewall.ts";
import { BELDEX_TRANSFER_PRIORITY } from "../types.ts";
import type {
  BeldexBackend,
  PolicyDecision,
  X402PaymentChallenge,
  X402PaymentProofHeader,
} from "../types.ts";
import {
  X402_HEADER_PROOF,
  X402_HEADER_RECEIPT,
  X402_HEADER_REQUIRED,
  decodeHeaderJson,
  encodeHeaderJson,
} from "./protocol.ts";
import type { X402VerifiedReceipt } from "./middleware.ts";

export interface X402FetchOptions {
  method?: "GET" | "POST";
  body?: string;
  headers?: Record<string, string>;
  reason?: string;
  /** Verify recipient_bns against daemon before paying (default true). */
  verifyBnsBinding?: boolean;
  /** Pass true if a human explicitly approved a payment above autonomous threshold. */
  humanApproved?: boolean;
}

export interface X402FetchTrace {
  ok: boolean;
  httpStatus: number;
  paid: boolean;
  challenge?: X402PaymentChallenge;
  bnsVerified?: boolean;
  policyDecision?: PolicyDecision;
  txHash?: string;
  feeAtomic?: string;
  proofSignature?: string;
  receipt?: X402VerifiedReceipt;
  responseBody?: unknown;
  error?: string;
}

/**
 * Autonomous AI agent HTTP client for Confidential x402-bdx endpoints.
 * Enforces BNS binding + AgentPolicyFirewall before spending a single atomic unit.
 */
export class X402BeldexClient {
  private readonly backend: BeldexBackend;
  private readonly firewall: AgentPolicyFirewall;
  private readonly fetchImpl: typeof fetch;

  constructor(
    backend: BeldexBackend,
    firewall: AgentPolicyFirewall,
    fetchImpl: typeof fetch = fetch
  ) {
    this.backend = backend;
    this.firewall = firewall;
    this.fetchImpl = fetchImpl;
  }

  async fetchPaid(url: string, options: X402FetchOptions = {}): Promise<X402FetchTrace> {
    const method = options.method ?? "GET";
    const baseHeaders: Record<string, string> = {
      ...(options.body ? { "content-type": "application/json" } : {}),
      ...(options.headers ?? {}),
    };

    // Step 1: Initial request to discover 402 payment challenge.
    const initialRes = await this.fetchImpl(url, {
      method,
      headers: baseHeaders,
      ...(options.body ? { body: options.body } : {}),
    });

    if (initialRes.status !== 402) {
      const parsed = await safeReadJson(initialRes);
      return {
        ok: initialRes.ok,
        httpStatus: initialRes.status,
        paid: false,
        responseBody: parsed,
      };
    }

    const challengeHeader = initialRes.headers.get(X402_HEADER_REQUIRED);
    if (!challengeHeader) {
      return {
        ok: false,
        httpStatus: 402,
        paid: false,
        error: "Server returned 402 without X-Payment-Required header",
      };
    }

    const challenge = decodeHeaderJson<X402PaymentChallenge>(challengeHeader);

    // Step 2: Optional daemon-verified BNS check to block address-swap MITM attacks.
    let bnsVerified = false;
    if (challenge.recipient_bns && (options.verifyBnsBinding ?? true)) {
      const bns = await this.backend.resolveBns(challenge.recipient_bns);
      if (bns.wallet !== challenge.recipient_address) {
        return {
          ok: false,
          httpStatus: 402,
          paid: false,
          challenge,
          bnsVerified: false,
          error: `BNS mismatch: ${challenge.recipient_bns} resolves to ${bns.wallet}, but 402 challenge requested ${challenge.recipient_address}`,
        };
      }
      bnsVerified = true;
    }

    // Step 3: Evaluate Policy Firewall BEFORE signing or broadcasting any transfer.
    const amountAtomic = BigInt(challenge.amount_atomic);
    const policyDecision = this.firewall.evaluate({
      recipientAddress: challenge.recipient_address,
      recipientBns: challenge.recipient_bns,
      amountAtomic,
      asset: challenge.asset,
      flash: challenge.require_flash,
      reason: options.reason ?? `x402 ${method} ${challenge.resource}`,
      humanApproved: options.humanApproved,
    });

    if (policyDecision.status !== "ALLOW") {
      return {
        ok: false,
        httpStatus: 402,
        paid: false,
        challenge,
        bnsVerified,
        policyDecision,
        error: `Policy Firewall ${policyDecision.status}: ${policyDecision.reasons.join("; ")}`,
      };
    }

    // Step 4: Broadcast confidential Flash transfer (BDX or HF-PROTO Privacy Token).
    const tx = await this.backend.transfer({
      destinations: [{ address: challenge.recipient_address, amount: amountAtomic }],
      priority: challenge.require_flash
        ? BELDEX_TRANSFER_PRIORITY.flash
        : BELDEX_TRANSFER_PRIORITY.unimportant,
      get_tx_key: true,
      ...(challenge.asset !== "BDX" ? { token_id: challenge.asset } : {}),
    });

    this.firewall.recordSettlement(challenge.asset, amountAtomic, tx.tx_hash);

    // Step 5: Generate cryptographic `get_tx_proof` bound to challenge.proof_message.
    const proof = await this.backend.getTxProof(
      tx.tx_hash,
      challenge.recipient_address,
      challenge.proof_message
    );

    const proofHeaderPayload: X402PaymentProofHeader = {
      scheme: "x402-bdx-v1",
      invoice_id: challenge.invoice_id,
      txid: tx.tx_hash,
      signature: proof.signature,
      asset: challenge.asset,
    };

    // Step 6: Retry request with X-Payment-Proof header.
    const paidRes = await this.fetchImpl(url, {
      method,
      headers: {
        ...baseHeaders,
        [X402_HEADER_PROOF]: encodeHeaderJson(proofHeaderPayload),
      },
      ...(options.body ? { body: options.body } : {}),
    });

    const receiptRaw = paidRes.headers.get(X402_HEADER_RECEIPT);
    const receipt = receiptRaw
      ? decodeHeaderJson<X402VerifiedReceipt>(receiptRaw)
      : undefined;
    const responseBody = await safeReadJson(paidRes);

    return {
      ok: paidRes.ok,
      httpStatus: paidRes.status,
      paid: true,
      challenge,
      bnsVerified,
      policyDecision,
      txHash: tx.tx_hash,
      feeAtomic: tx.fee.toString(),
      proofSignature: proof.signature,
      receipt,
      responseBody,
      ...(paidRes.ok ? {} : { error: `Server rejected payment with HTTP ${paidRes.status}` }),
    };
  }
}

async function safeReadJson(res: Response): Promise<unknown> {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}
