import { createHash, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";
import { bnsHashNameHex, normalizeBnsName } from "../crypto/blake2b.mjs";
import { estimateBeldexFeeAtomic, toAtomic } from "../crypto/units.mjs";
import { BELDEX_TRANSFER_PRIORITY } from "../types.mjs";
             
                
                    
                          
                     
             
                         
                   
                      
                     
                 
                 
                
                
                     

                       
                  
                 
                 
                    
                 
              
                 
                
                   
                        
                     
 

/**
 * Deterministic local Beldex HF-PROTO Proto Testnet sandbox adapter.
 *
 * Because docs.beldex.io currently publishes no public remote testnet JSON-RPC URL
 * and a full beldexd node requires syncing 44.8+ GB, this sandbox lets developers
 * and grant reviewers run the full MCP + x402-bdx + BNS + Policy Firewall stack
 * locally with real RFC 7693 BLAKE2b-256 BNS hashes, real Ed25519 tx/reserve proofs,
 * and exact testnet.beldex.dev Flash fee math.
 */
export class BeldexSandboxBackend                          {
           mode = "sandbox"         ;
           network = "sandbox"         ;

           agentAddress        ;
           oracleAddress        ;
           inferenceAddress        ;
           unapprovedAddress        ;
           pusdcTokenId        ;

          height = 4_251_880;
                   proofKeyPair = generateKeyPairSync("ed25519");
          bdxBalances = new Map                ();
          tokenBalances = new Map                             ();
          tokens = new Map                          ();
          bnsRecords = new Map                           ();
          txs = new Map                     ();

  constructor(initialAgentBdx = "250") {
    this.agentAddress =
      "9xAgentWalletBeldexProtoTestnet11111111111111111111111111111111111111111111111111111111111111";
    this.oracleAddress =
      "9xResearchOracleBeldexProtoTest22222222222222222222222222222222222222222222222222222222222222";
    this.inferenceAddress =
      "9xFheInferenceBeldexProtoTest333333333333333333333333333333333333333333333333333333333333333";
    this.unapprovedAddress =
      "9xUntrustedMerchantBeldexTest444444444444444444444444444444444444444444444444444444444444444";

    this.bdxBalances.set(this.agentAddress, toAtomic(initialAgentBdx, 9));
    this.bdxBalances.set(this.oracleAddress, toAtomic("500", 9));
    this.bdxBalances.set(this.inferenceAddress, toAtomic("500", 9));
    this.bdxBalances.set(this.unapprovedAddress, 0n);

    // Seed an HF-PROTO confidential stablecoin Privacy Token (`pUSDC`, 6 decimals).
    this.pusdcTokenId = createHash("sha256")
      .update("beldex-proto-testnet:pUSDC:v1")
      .digest("hex");

    this.tokens.set(this.pusdcTokenId, {
      token_id: this.pusdcTokenId,
      ticker: "pUSDC",
      full_name: "Private USD Coin (Proto Testnet)",
      owner: this.oracleAddress,
      current_supply: toAtomic("1000000", 6).toString(),
      total_max_supply: toAtomic("10000000", 6).toString(),
      decimal_point: 6,
      meta_info: "https://testnet.beldex.dev/tokens/pusdc.json",
      status: "OK",
    });

    this.setTokenBalance(this.agentAddress, this.pusdcTokenId, toAtomic("1000", 6));

    // Seed verified BNS records with authentic RFC 7693 BLAKE2b-256 name hashes.
    this.seedBns("research-oracle.bdx", {
      wallet: this.oracleAddress,
      bchat: "bd" + "a1".repeat(32),
      belnet: "research-oracle.bdx",
      owner: this.oracleAddress,
    });
    this.seedBns("fhe-inference.bdx", {
      wallet: this.inferenceAddress,
      bchat: "bd" + "b2".repeat(32),
      belnet: "fhe-inference.bdx",
      owner: this.inferenceAddress,
    });
    this.seedBns("agent-treasury.bdx", {
      wallet: this.agentAddress,
      bchat: "bd" + "c3".repeat(32),
      belnet: "agent-treasury.bdx",
      owner: this.agentAddress,
    });
  }

          seedBns(
    name        ,
    data                                                                  
  )       {
    const normalized = normalizeBnsName(name);
    const nameHash = bnsHashNameHex(normalized);
    this.bnsRecords.set(normalized, {
      name: normalized,
      name_hash: nameHash,
      wallet: data.wallet,
      bchat: data.bchat,
      belnet: data.belnet,
      owner: data.owner,
      update_height: this.height - 1200,
      expiration_height: this.height + 525_600,
      verified_via_daemon: true,
    });
  }

          setTokenBalance(address        , tokenId        , amount        )       {
    let map = this.tokenBalances.get(address);
    if (!map) {
      map = new Map                ();
      this.tokenBalances.set(address, map);
    }
    map.set(tokenId, amount);
  }

          readTokenBalance(address        , tokenId        )         {
    return this.tokenBalances.get(address)?.get(tokenId) ?? 0n;
  }

  /** Advance simulated block height and confirm pooled transactions. */
  mineBlocks(count = 1)         {
    this.height += count;
    for (const tx of this.txs.values()) {
      tx.in_pool = false;
      tx.confirmations += count;
    }
    return this.height;
  }

  async getDaemonInfo()                      {
    return {
      height: this.height,
      target_height: this.height,
      nettype: "testnet (hf-proto-sandbox)",
      hard_fork: 22,
      status: "OK",
    };
  }

  async getWalletAddress()                               {
    return { address: this.agentAddress };
  }

  async getBalance()                         {
    const bal = this.bdxBalances.get(this.agentAddress) ?? 0n;
    return { balance: bal, unlocked_balance: bal };
  }

  async resolveBns(name        )                             {
    const normalized = normalizeBnsName(name);
    const rec = this.bnsRecords.get(normalized);
    if (!rec) {
      throw new Error(
        `BNS name "${normalized}" (BLAKE2b-256 ${bnsHashNameHex(normalized)}) not found`
      );
    }
    return { ...rec };
  }

  async listTokens(offset = 0, count = 100)                                                        {
    const all = Array.from(this.tokens.keys());
    return {
      token_ids: all.slice(offset, offset + count),
      total_count: all.length,
    };
  }

  async getTokenInfo(tokenId        )                            {
    const info = this.tokens.get(tokenId);
    if (!info) {
      throw new Error(`Privacy token "${tokenId}" not found on HF-PROTO sandbox`);
    }
    return { ...info };
  }

  async getOwnedTokens(owner         )                              {
    const target = owner ?? this.agentAddress;
    return Array.from(this.tokens.values()).filter((t) => t.owner === target);
  }

  async getTokenBalance(tokenId        )                  {
    if (!this.tokens.has(tokenId)) {
      throw new Error(`Unknown Privacy Token "${tokenId}"`);
    }
    return this.readTokenBalance(this.agentAddress, tokenId);
  }

  async registerPrivacyToken(descriptor                        )                               {
    if (!/^[A-Za-z0-9]{1,14}$/.test(descriptor.ticker)) {
      throw new Error("ticker must be 1-14 ASCII letters or digits");
    }
    if (descriptor.decimal_point < 0 || descriptor.decimal_point > 18) {
      throw new Error("decimal_point must be between 0 and 18");
    }
    const maxSupply = BigInt(descriptor.total_max_supply);
    const initialSupply = BigInt(descriptor.current_supply ?? "0");
    if (maxSupply <= 0n || initialSupply < 0n || initialSupply > maxSupply) {
      throw new Error("Invalid supply bounds");
    }

    // Proto testnet registration cost: 200 BDX (100 collateral + 50 burned + 50 governance).
    const regCost = toAtomic("200", 9);
    const currentBdx = this.bdxBalances.get(this.agentAddress) ?? 0n;
    if (currentBdx < regCost) {
      throw new Error("Insufficient BDX for 200 BDX Privacy Token registration fee");
    }
    this.bdxBalances.set(this.agentAddress, currentBdx - regCost);

    const tokenId = createHash("sha256")
      .update(`${descriptor.ticker}:${descriptor.full_name}:${randomBytes(16).toString("hex")}`)
      .digest("hex");
    const txHash = randomBytes(32).toString("hex");
    const txKey = randomBytes(32).toString("hex");

    const info                   = {
      token_id: tokenId,
      ticker: descriptor.ticker,
      full_name: descriptor.full_name,
      owner: descriptor.owner ?? this.agentAddress,
      current_supply: initialSupply.toString(),
      total_max_supply: maxSupply.toString(),
      decimal_point: descriptor.decimal_point,
      meta_info: descriptor.meta_info ?? "",
      status: "OK",
    };

    this.tokens.set(tokenId, info);
    this.setTokenBalance(this.agentAddress, tokenId, initialSupply);

    return {
      token_id: tokenId,
      tx_hash: txHash,
      tx_key: txKey,
      ticker: info.ticker,
      full_name: info.full_name,
      tx_fee: regCost,
    };
  }

  async transfer(params                )                          {
    if (!params.destinations.length) {
      throw new Error("At least one transfer destination is required");
    }
    const dest = params.destinations[0];
    if (dest.amount <= 0n) {
      throw new Error("Transfer amount must be positive");
    }

    const flash = (params.priority ?? BELDEX_TRANSFER_PRIORITY.flash) === BELDEX_TRANSFER_PRIORITY.flash;
    const fee = estimateBeldexFeeAtomic(flash, params.destinations.length + 1, 2);
    const bdxBal = this.bdxBalances.get(this.agentAddress) ?? 0n;

    if (params.token_id) {
      if (!this.tokens.has(params.token_id)) {
        throw new Error(`Unknown Privacy Token "${params.token_id}"`);
      }
      const tokenBal = this.readTokenBalance(this.agentAddress, params.token_id);
      if (tokenBal < dest.amount) {
        throw new Error(
          `Insufficient token balance: have ${tokenBal}, need ${dest.amount}`
        );
      }
      if (bdxBal < fee) {
        throw new Error(`Insufficient BDX for network fee: have ${bdxBal}, need ${fee}`);
      }
      this.setTokenBalance(this.agentAddress, params.token_id, tokenBal - dest.amount);
      this.setTokenBalance(
        dest.address,
        params.token_id,
        this.readTokenBalance(dest.address, params.token_id) + dest.amount
      );
      this.bdxBalances.set(this.agentAddress, bdxBal - fee);
    } else {
      const totalDebit = dest.amount + fee;
      if (bdxBal < totalDebit) {
        throw new Error(
          `Insufficient BDX balance: have ${bdxBal}, need ${totalDebit} (amount + fee)`
        );
      }
      this.bdxBalances.set(this.agentAddress, bdxBal - totalDebit);
      this.bdxBalances.set(
        dest.address,
        (this.bdxBalances.get(dest.address) ?? 0n) + dest.amount
      );
    }

    const txHash = randomBytes(32).toString("hex");
    const txKey = randomBytes(32).toString("hex");

    const simTx              = {
      tx_hash: txHash,
      tx_key: txKey,
      sender: this.agentAddress,
      recipient: dest.address,
      amount: dest.amount,
      fee,
      flash,
      asset: params.token_id ?? "BDX",
      // Flash transactions lock in masternode quorum immediately (in_pool=true, instant finality)
      in_pool: true,
      confirmations: 0,
      created_at: Date.now(),
    };

    if (!params.do_not_relay) {
      this.txs.set(txHash, simTx);
    }

    return {
      tx_hash: txHash,
      tx_key: txKey,
      amount: dest.amount,
      fee,
      flash,
      token_id: params.token_id,
    };
  }

          txProofPayload(tx             , address        , message        )         {
    return Buffer.from(
      `OutProofV2|${tx.tx_hash}|${address}|${tx.asset}|${tx.amount.toString()}|${message}`,
      "utf8"
    );
  }

  async getTxProof(txid        , address        , message = "")                         {
    const tx = this.txs.get(txid);
    if (!tx) {
      throw new Error(`Transaction "${txid}" not found in sandbox wallet`);
    }
    if (tx.recipient !== address) {
      throw new Error(`Transaction "${txid}" was not sent to address "${address}"`);
    }
    const sig = sign(null, this.txProofPayload(tx, address, message), this.proofKeyPair.privateKey);
    return { signature: `OutProofV2${sig.toString("hex")}` };
  }

  async checkTxProof(
    txid        ,
    address        ,
    signature        ,
    message = ""
  )                              {
    const tx = this.txs.get(txid);
    if (!tx || !signature.startsWith("OutProofV2")) {
      return { confirmations: 0, good: false, in_pool: false, received: 0n };
    }
    const sigBytes = Buffer.from(signature.slice("OutProofV2".length), "hex");
    if (sigBytes.length !== 64) {
      return { confirmations: 0, good: false, in_pool: false, received: 0n };
    }
    const valid = verify(
      null,
      this.txProofPayload(tx, address, message),
      this.proofKeyPair.publicKey,
      sigBytes
    );
    if (!valid) {
      return { confirmations: 0, good: false, in_pool: false, received: 0n };
    }
    return {
      confirmations: tx.confirmations,
      good: true,
      in_pool: tx.in_pool,
      received: tx.amount,
    };
  }

          reserveProofPayload(address        , total        , message        )         {
    return Buffer.from(`ReserveProofV2|${address}|${total.toString()}|${message}`, "utf8");
  }

  async getReserveProof(
    all         ,
    amount         ,
    message = ""
  )                              {
    const bal = this.bdxBalances.get(this.agentAddress) ?? 0n;
    const proven = all ? bal : (amount ?? bal);
    if (proven > bal) {
      throw new Error(`Requested reserve proof (${proven}) exceeds wallet balance (${bal})`);
    }
    const sig = sign(
      null,
      this.reserveProofPayload(this.agentAddress, proven, message),
      this.proofKeyPair.privateKey
    );
    return {
      signature: `ReserveProofV2:${proven.toString()}:${sig.toString("hex")}`,
    };
  }

  async checkReserveProof(
    address        ,
    signature        ,
    message = ""
  )                                   {
    const parts = signature.split(":");
    if (parts.length !== 3 || parts[0] !== "ReserveProofV2") {
      return { good: false, spent: 0n, total: 0n };
    }
    let total        ;
    try {
      total = BigInt(parts[1]);
    } catch {
      return { good: false, spent: 0n, total: 0n };
    }
    const sigBytes = Buffer.from(parts[2], "hex");
    if (sigBytes.length !== 64) {
      return { good: false, spent: 0n, total: 0n };
    }
    const valid = verify(
      null,
      this.reserveProofPayload(address, total, message),
      this.proofKeyPair.publicKey,
      sigBytes
    );
    if (!valid) {
      return { good: false, spent: 0n, total: 0n };
    }
    const currentBal = this.bdxBalances.get(address) ?? 0n;
    const spent = total > currentBal ? total - currentBal : 0n;
    return { good: true, spent, total };
  }
}
