import { AgentPolicyFirewall } from "../policy/firewall.mjs";
import { BELDEX_TRANSFER_PRIORITY } from "../types.mjs";
             
                
                 
                       
                         
                     
import {
  X402_HEADER_PROOF,
  X402_HEADER_RECEIPT,
  X402_HEADER_REQUIRED,
  decodeHeaderJson,
  encodeHeaderJson,
} from "./protocol.mjs";
                                                           

                                   
                          
                
                                   
                  
                                                                          
                             
                                                                                       
                          
 

                                 
              
                     
                
                                   
                        
                                  
                  
                     
                          
                                
                         
                 
 

/**
 * Autonomous AI agent HTTP client for Confidential x402-bdx endpoints.
 * Enforces BNS binding + AgentPolicyFirewall before spending a single atomic unit.
 */
export class X402BeldexClient {
                   backend               ;
                   firewall                     ;
                   fetchImpl              ;

  constructor(
    backend               ,
    firewall                     ,
    fetchImpl               = fetch
  ) {
    this.backend = backend;
    this.firewall = firewall;
    this.fetchImpl = fetchImpl;
  }

  async fetchPaid(url        , options                   = {})                          {
    const method = options.method ?? "GET";
    const baseHeaders                         = {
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

    const challenge = decodeHeaderJson                      (challengeHeader);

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

    const proofHeaderPayload                         = {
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
      ? decodeHeaderJson                     (receiptRaw)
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

async function safeReadJson(res          )                   {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}
