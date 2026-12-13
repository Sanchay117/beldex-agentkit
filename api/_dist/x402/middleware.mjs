                                                                 
                                                                       
import {
  InMemoryX402Store,
  X402_HEADER_PROOF,
  X402_HEADER_RECEIPT,
  X402_HEADER_REQUIRED,
  encodeHeaderJson,
  parseProofHeader,
  sha256Hex,
} from "./protocol.mjs";

                                   
                           
                        
                
                        
                       
                         
                            
                 
                       
 

                                      
                        
                     
               
                
                          
                   
                        
                      
 

                             
     
                    
                                   
     
     
                     
                  
                    
                                      
      

/**
 * Confidential HTTP 402 gate verifying Beldex `check_tx_proof` signatures
 * with invoice binding and single-use txid anti-replay protection.
 */
export class X402BeldexGate {
                   backend               ;
                   store                   ;

  constructor(backend               , store = new InMemoryX402Store()) {
    this.backend = backend;
    this.store = store;
  }

  async evaluateRequest(params   
                   
                     
                           
                            
                              
   )                           {
    const issueFreshChallenge = (error        )                  => {
      const challenge = this.store.createInvoice({
        network: this.backend.network,
        recipientAddress: params.pricing.recipientAddress,
        recipientBns: params.pricing.recipientBns,
        asset: params.pricing.asset,
        assetDecimals: params.pricing.assetDecimals,
        amountAtomic: params.pricing.amountAtomic,
        requireFlash: params.pricing.requireFlash ?? true,
        minConfirmations: params.pricing.minConfirmations ?? 0,
        method: params.method,
        resource: params.resource,
        body: params.body,
        ttlMs: params.pricing.ttlMs,
        description: params.pricing.description,
      });
      return { allowed: false, status: 402, error, challenge };
    };

    if (!params.proofHeaderRaw) {
      return issueFreshChallenge("Payment required: settle via Beldex and submit X-Payment-Proof");
    }

    let proof;
    try {
      proof = parseProofHeader(params.proofHeaderRaw);
    } catch (err) {
      return issueFreshChallenge(
        `Invalid X-Payment-Proof header: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    const stored = this.store.getInvoice(proof.invoice_id);
    if (!stored) {
      return issueFreshChallenge(`Unknown or expired invoice_id "${proof.invoice_id}"`);
    }

    if (stored.consumed) {
      return issueFreshChallenge(
        `Invoice "${proof.invoice_id}" was already redeemed (anti-replay)`
      );
    }

    if (this.store.isTxidConsumed(proof.txid)) {
      return issueFreshChallenge(
        `Transaction "${proof.txid}" was already used for a prior payment (anti-replay)`
      );
    }

    if (Date.parse(stored.challenge.expires_at) <= Date.now()) {
      return issueFreshChallenge(`Invoice "${proof.invoice_id}" expired`);
    }

    const bodyHash = sha256Hex(params.body ?? "");
    if (
      stored.method !== params.method.toUpperCase() ||
      stored.challenge.resource !== params.resource ||
      stored.bodyHashHex !== bodyHash
    ) {
      return issueFreshChallenge(
        "Request method, resource path, or body hash does not match bound invoice"
      );
    }

    if (proof.asset !== stored.challenge.asset) {
      return issueFreshChallenge(
        `Asset mismatch: expected "${stored.challenge.asset}", got "${proof.asset}"`
      );
    }

    const check = await this.backend.checkTxProof(
      proof.txid,
      stored.challenge.recipient_address,
      proof.signature,
      stored.challenge.proof_message
    );

    if (!check.good) {
      return issueFreshChallenge("Cryptographic check_tx_proof verification failed");
    }

    const requiredAtomic = BigInt(stored.challenge.amount_atomic);
    if (check.received < requiredAtomic) {
      return issueFreshChallenge(
        `Underpayment: verified ${check.received} atomic units, required ${requiredAtomic}`
      );
    }

    const confirmedEnough =
      check.confirmations >= stored.challenge.min_confirmations &&
      (check.confirmations > 0 || (stored.challenge.require_flash && check.in_pool));

    if (!confirmedEnough) {
      return issueFreshChallenge(
        `Insufficient finality: confirmations=${check.confirmations}, in_pool=${check.in_pool}`
      );
    }

    this.store.markConsumed(proof.invoice_id, proof.txid);

    return {
      allowed: true,
      receipt: {
        scheme: "x402-bdx-v1",
        invoice_id: proof.invoice_id,
        txid: proof.txid,
        asset: proof.asset,
        received_atomic: check.received.toString(),
        in_pool: check.in_pool,
        confirmations: check.confirmations,
        verified_at: new Date().toISOString(),
      },
    };
  }

  /** Helper for native `node:http` servers. */
  async handleNodeHttp(
    req                 ,
    res                ,
    pricing                  ,
    body        ,
    onPaid                                                              
  )                {
    const rawHeader = req.headers[X402_HEADER_PROOF];
    const proofHeaderRaw = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
    const urlPath = (req.url ?? "/").split("?")[0];

    const outcome = await this.evaluateRequest({
      method: req.method ?? "GET",
      resource: urlPath,
      body,
      proofHeaderRaw,
      pricing,
    });

    if (!outcome.allowed) {
      res.writeHead(402, {
        "content-type": "application/json",
        [X402_HEADER_REQUIRED]: encodeHeaderJson(outcome.challenge),
      });
      res.end(
        JSON.stringify({
          error: outcome.error,
          payment_required: outcome.challenge,
        })
      );
      return;
    }

    const payload = await onPaid(outcome.receipt);
    res.writeHead(200, {
      "content-type": "application/json",
      [X402_HEADER_RECEIPT]: encodeHeaderJson(outcome.receipt),
    });
    res.end(
      JSON.stringify({
        receipt: outcome.receipt,
        data: payload,
      })
    );
  }

  /**
   * Standard Fetch-API handler compatible with Next.js App Router, Hono,
   * Cloudflare Workers, Bun, Deno, and in-process integration testing.
   */
  async handleFetchRequest(
    request         ,
    pricing                  ,
    onPaid                                                              
  )                    {
    const url = new URL(request.url);
    const body = request.method === "GET" || request.method === "HEAD" ? "" : await request.text();
    const proofHeaderRaw = request.headers.get(X402_HEADER_PROOF) ?? undefined;

    const outcome = await this.evaluateRequest({
      method: request.method,
      resource: url.pathname,
      body,
      proofHeaderRaw,
      pricing,
    });

    if (!outcome.allowed) {
      return new Response(
        JSON.stringify({
          error: outcome.error,
          payment_required: outcome.challenge,
        }),
        {
          status: 402,
          headers: {
            "content-type": "application/json",
            [X402_HEADER_REQUIRED]: encodeHeaderJson(outcome.challenge),
          },
        }
      );
    }

    const payload = await onPaid(outcome.receipt);
    return new Response(
      JSON.stringify({
        receipt: outcome.receipt,
        data: payload,
      }),
      {
        status: 200,
        headers: {
          "content-type": "application/json",
          [X402_HEADER_RECEIPT]: encodeHeaderJson(outcome.receipt),
        },
      }
    );
  }
}
