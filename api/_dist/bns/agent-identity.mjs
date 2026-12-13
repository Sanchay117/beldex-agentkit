import { createPrivateKey, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { normalizeBnsName } from "../crypto/blake2b.mjs";
                                                                                  

/**
 * Canonical payload for signing and verifying a BNS Agent Capability Card.
 */
function canonicalAgentCardPayload(card                                     )         {
  const ordered = {
    schema: card.schema,
    bns_name: normalizeBnsName(card.bns_name),
    wallet_address: card.wallet_address,
    bchat_id: card.bchat_id ?? null,
    belnet_address: card.belnet_address ?? null,
    endpoints: card.endpoints.map((ep) => ({
      path: ep.path,
      method: ep.method,
      price_atomic: ep.price_atomic,
      asset: ep.asset,
      description: ep.description,
    })),
    public_key_pem: card.public_key_pem.trim(),
    issued_at: card.issued_at,
    expires_at: card.expires_at,
  };
  return Buffer.from(JSON.stringify(ordered), "utf8");
}

export function signBnsAgentCard(
  unsignedCard                                     ,
  privateKeyPem        
)               {
  const privateKey = createPrivateKey(privateKeyPem);
  const sig = sign(null, canonicalAgentCardPayload(unsignedCard), privateKey);
  return {
    ...unsignedCard,
    bns_name: normalizeBnsName(unsignedCard.bns_name),
    signature_hex: sig.toString("hex"),
  };
}

                                              
                 
                    
                                
 

/**
 * Verifies BOTH:
 * 1) Cryptographic Ed25519 signature + expiry of the Agent Capability Card, AND
 * 2) On-chain BNS daemon resolution (`bns_resolve` + `bns_value_decrypt`) proving the
 *    wallet address (and optional BChat ID) in the card actually match the `.bdx` record.
 */
export async function verifyBnsAgentCard(
  card              ,
  backend               ,
  nowMs = Date.now()
)                                       {
  const reasons           = [];

  if (card.schema !== "beldex-agent-card/v1") {
    reasons.push(`Unsupported agent card schema: ${card.schema}`);
  }

  const expiresMs = Date.parse(card.expires_at);
  if (Number.isNaN(expiresMs) || expiresMs <= nowMs) {
    reasons.push(`Agent card expired at ${card.expires_at}`);
  }

  try {
    const pubKey = createPublicKey(card.public_key_pem);
    const { signature_hex, ...unsigned } = card;
    const ok = verify(
      null,
      canonicalAgentCardPayload(unsigned),
      pubKey,
      Buffer.from(signature_hex, "hex")
    );
    if (!ok) {
      reasons.push("Ed25519 signature verification failed");
    }
  } catch (err) {
    reasons.push(
      `Invalid agent card signature/key: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  let bnsRecord                               ;
  try {
    bnsRecord = await backend.resolveBns(card.bns_name);
    if (!bnsRecord.verified_via_daemon) {
      reasons.push("BNS resolution was not daemon-verified");
    }
    if (bnsRecord.wallet !== card.wallet_address) {
      reasons.push(
        `BNS wallet mismatch: daemon resolved "${bnsRecord.wallet ?? "none"}", card claims "${card.wallet_address}"`
      );
    }
    if (card.bchat_id && bnsRecord.bchat && bnsRecord.bchat !== card.bchat_id) {
      reasons.push("BNS BChat ID does not match card bchat_id");
    }
  } catch (err) {
    reasons.push(
      `BNS lookup failed: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  return {
    valid: reasons.length === 0,
    reasons: reasons.length === 0 ? ["Signature and daemon BNS binding verified"] : reasons,
    bnsRecord,
  };
}

/**
 * SIBDX (Sign-In with Beldex) structured challenge builder.
 * Addresses `@bdxi/web3js`'s documented caveat that raw `SigV1` messages lack
 * built-in cross-origin domain binding, preventing cross-site replay attacks.
 */
                                       
                 
              
                  
                   
                  
                    
                 
                    
                          
 

export function buildSibdxChallenge(params                      )   
                  
                
                   
                         
  {
  const nonce = params.nonce ?? randomBytes(16).toString("hex");
  const issuedAt = params.issuedAt ?? new Date().toISOString();
  const expirationTime =
    params.expirationTime ?? new Date(Date.now() + 5 * 60_000).toISOString();

  const lines = [
    `${params.domain} wants you to authenticate with your Beldex identity:`,
    params.address,
    "",
    params.statement,
    "",
    `URI: ${params.uri}`,
    `Version: 1`,
    `Network: ${params.network}`,
    ...(params.bnsName ? [`BNS: ${normalizeBnsName(params.bnsName)}`] : []),
    `Nonce: ${nonce}`,
    `Issued At: ${issuedAt}`,
    `Expiration Time: ${expirationTime}`,
  ];

  return {
    message: lines.join("\n"),
    nonce,
    issuedAt,
    expirationTime,
  };
}
