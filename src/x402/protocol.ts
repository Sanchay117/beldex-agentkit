import { createHash, randomBytes } from "node:crypto";
import type { X402PaymentChallenge, X402PaymentProofHeader } from "../types.ts";

export const X402_HEADER_REQUIRED = "x-payment-required";
export const X402_HEADER_PROOF = "x-payment-proof";
export const X402_HEADER_RECEIPT = "x-payment-receipt";

export function sha256Hex(input: string | Buffer): string {
  return createHash("sha256").update(input).digest("hex");
}

export function encodeHeaderJson<T>(obj: T): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

export function decodeHeaderJson<T>(raw: string): T {
  const decoded = Buffer.from(raw.trim(), "base64url").toString("utf8");
  return JSON.parse(decoded) as T;
}

export function buildX402ProofMessage(params: {
  invoiceId: string;
  method: string;
  resource: string;
  bodyHashHex: string;
  expiresAt: string;
}): string {
  return [
    "x402-bdx:v1",
    params.invoiceId,
    params.method.toUpperCase(),
    params.resource,
    params.bodyHashHex,
    params.expiresAt,
  ].join("|");
}

export interface StoredInvoice {
  challenge: X402PaymentChallenge;
  method: string;
  bodyHashHex: string;
  consumed: boolean;
  consumedTxid?: string;
}

/**
 * Tracks issued x402 invoices and consumed Beldex txids to prevent
 * cross-invoice proof reuse and double-spend replay attacks.
 */
export class InMemoryX402Store {
  private invoices = new Map<string, StoredInvoice>();
  private consumedTxids = new Set<string>();

  createInvoice(params: {
    network: X402PaymentChallenge["network"];
    recipientAddress: string;
    recipientBns?: string;
    asset: string;
    assetDecimals: number;
    amountAtomic: bigint;
    requireFlash: boolean;
    minConfirmations: number;
    method: string;
    resource: string;
    body?: string | Buffer;
    ttlMs?: number;
    description?: string;
  }): X402PaymentChallenge {
    const invoiceId = `inv_${randomBytes(12).toString("hex")}`;
    const expiresAt = new Date(Date.now() + (params.ttlMs ?? 5 * 60_000)).toISOString();
    const bodyHashHex = sha256Hex(params.body ?? "");
    const proofMessage = buildX402ProofMessage({
      invoiceId,
      method: params.method,
      resource: params.resource,
      bodyHashHex,
      expiresAt,
    });

    const challenge: X402PaymentChallenge = {
      scheme: "x402-bdx-v1",
      network: params.network,
      invoice_id: invoiceId,
      recipient_address: params.recipientAddress,
      ...(params.recipientBns ? { recipient_bns: params.recipientBns } : {}),
      asset: params.asset,
      asset_decimals: params.assetDecimals,
      amount_atomic: params.amountAtomic.toString(),
      require_flash: params.requireFlash,
      min_confirmations: params.minConfirmations,
      proof_message: proofMessage,
      expires_at: expiresAt,
      resource: params.resource,
      ...(params.description ? { description: params.description } : {}),
    };

    this.invoices.set(invoiceId, {
      challenge,
      method: params.method.toUpperCase(),
      bodyHashHex,
      consumed: false,
    });

    return challenge;
  }

  getInvoice(invoiceId: string): StoredInvoice | undefined {
    return this.invoices.get(invoiceId);
  }

  isTxidConsumed(txid: string): boolean {
    return this.consumedTxids.has(txid);
  }

  markConsumed(invoiceId: string, txid: string): void {
    const inv = this.invoices.get(invoiceId);
    if (inv) {
      inv.consumed = true;
      inv.consumedTxid = txid;
    }
    this.consumedTxids.add(txid);
  }
}

export function parseProofHeader(raw: string): X402PaymentProofHeader {
  const parsed = decodeHeaderJson<X402PaymentProofHeader>(raw);
  if (
    parsed.scheme !== "x402-bdx-v1" ||
    typeof parsed.invoice_id !== "string" ||
    typeof parsed.txid !== "string" ||
    typeof parsed.signature !== "string"
  ) {
    throw new Error("Malformed x-payment-proof header");
  }
  return parsed;
}
