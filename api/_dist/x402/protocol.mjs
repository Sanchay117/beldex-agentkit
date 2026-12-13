import { createHash, randomBytes } from "node:crypto";
                                                                                

export const X402_HEADER_REQUIRED = "x-payment-required";
export const X402_HEADER_PROOF = "x-payment-proof";
export const X402_HEADER_RECEIPT = "x-payment-receipt";

export function sha256Hex(input                 )         {
  return createHash("sha256").update(input).digest("hex");
}

export function encodeHeaderJson   (obj   )         {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

export function decodeHeaderJson   (raw        )    {
  const decoded = Buffer.from(raw.trim(), "base64url").toString("utf8");
  return JSON.parse(decoded)     ;
}

export function buildX402ProofMessage(params   
                    
                 
                   
                      
                    
 )         {
  return [
    "x402-bdx:v1",
    params.invoiceId,
    params.method.toUpperCase(),
    params.resource,
    params.bodyHashHex,
    params.expiresAt,
  ].join("|");
}

                                
                                  
                 
                      
                    
                        
 

/**
 * Tracks issued x402 invoices and consumed Beldex txids to prevent
 * cross-invoice proof reuse and double-spend replay attacks.
 */
export class InMemoryX402Store {
          invoices = new Map                       ();
          consumedTxids = new Set        ();

  createInvoice(params   
                                             
                             
                          
                  
                          
                         
                          
                             
                   
                     
                           
                   
                         
   )                       {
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

    const challenge                       = {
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

  getInvoice(invoiceId        )                            {
    return this.invoices.get(invoiceId);
  }

  isTxidConsumed(txid        )          {
    return this.consumedTxids.has(txid);
  }

  markConsumed(invoiceId        , txid        )       {
    const inv = this.invoices.get(invoiceId);
    if (inv) {
      inv.consumed = true;
      inv.consumedTxid = txid;
    }
    this.consumedTxids.add(txid);
  }
}

export function parseProofHeader(raw        )                         {
  const parsed = decodeHeaderJson                        (raw);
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
