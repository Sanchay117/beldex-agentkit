import { bnsHashNameHex, normalizeBnsName } from "../crypto/blake2b.mjs";
import { BELDEX_TRANSFER_PRIORITY, BNS_RECORD_TYPE } from "../types.mjs";
             
                
                
                    
                          
                     
             
                  
                         
                   
                      
                     
                 
                 
                
                
                     

                                      
                                                                                              
                       
                                                                                         
                       
                          
                                                                              
                
                     
                     
    
                     
 

/**
 * Live JSON-RPC 2.0 adapter matching exact method names and schemas
 * documented on docs.beldex.io for `beldexd` and `beldex-wallet-rpc`.
 */
export class BeldexLiveBackend                          {
           mode = "live"         ;
           network               ;
                   daemonRpcUrl        ;
                   walletRpcUrl        ;
                   walletAuthHeader         ;
                   timeoutMs        ;
          reqCounter = 0;

  constructor(config                     ) {
    this.daemonRpcUrl = config.daemonRpcUrl;
    this.walletRpcUrl = config.walletRpcUrl;
    this.network = config.network ?? "testnet";
    this.timeoutMs = config.timeoutMs ?? 15_000;
    if (config.walletAuth) {
      const token = Buffer.from(
        `${config.walletAuth.username}:${config.walletAuth.password}`
      ).toString("base64");
      this.walletAuthHeader = `Basic ${token}`;
    }
  }

          async callRpc   (
    url        ,
    method        ,
    params                          ,
    authHeader         
  )             {
    const id = String(++this.reqCounter);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const headers                         = {
        "content-type": "application/json",
      };
      if (authHeader) {
        headers.authorization = authHeader;
      }

      const res = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method,
          ...(params ? { params } : {}),
        }),
        signal: controller.signal,
      });

      if (!res.ok) {
        throw new Error(`Beldex RPC HTTP ${res.status} calling ${method} on ${url}`);
      }

      const payload = (await res.json())                      ;
      if (payload.error) {
        throw new Error(
          `Beldex RPC error (${payload.error.code}) in ${method}: ${payload.error.message}`
        );
      }
      if (payload.result === undefined) {
        throw new Error(`Beldex RPC returned empty result for ${method}`);
      }
      return payload.result;
    } finally {
      clearTimeout(timer);
    }
  }

          callDaemon   (method        , params                          )             {
    return this.callRpc   (this.daemonRpcUrl, method, params);
  }

          callWallet   (method        , params                          )             {
    return this.callRpc   (this.walletRpcUrl, method, params, this.walletAuthHeader);
  }

  async getDaemonInfo()                      {
    return this.callDaemon            ("get_info");
  }

  async getWalletAddress(accountIndex = 0)                               {
    const res = await this.callWallet                     ("get_address", {
      account_index: accountIndex,
    });
    return { address: res.address };
  }

  async getBalance(accountIndex = 0)                         {
    const res = await this.callWallet  
                               
                                        
      ("get_balance", { account_index: accountIndex });
    return {
      balance: BigInt(res.balance),
      unlocked_balance: BigInt(res.unlocked_balance),
    };
  }

  /**
   * Daemon-verified BNS lookup (`bns_resolve` + `bns_value_decrypt` + `bns_names_to_owners`).
   * Unlike browser-only `bdx.resolveBns()` which returns `verified: false`,
   * this resolves directly against `beldexd` using RFC 7693 BLAKE2b-256 hashing.
   */
  async resolveBns(name        )                             {
    const normalized = normalizeBnsName(name);
    const nameHash = bnsHashNameHex(normalized);

    const [walletRes, bchatRes, belnetRes, ownerRes] = await Promise.allSettled([
      this.callDaemon                                              ("bns_resolve", {
        type: BNS_RECORD_TYPE.wallet,
        name_hash: nameHash,
      }),
      this.callDaemon                                              ("bns_resolve", {
        type: BNS_RECORD_TYPE.bchat,
        name_hash: nameHash,
      }),
      this.callDaemon                                              ("bns_resolve", {
        type: BNS_RECORD_TYPE.belnet,
        name_hash: nameHash,
      }),
      this.callDaemon  
                         
                         
                                 
                                     
           
        ("bns_names_to_owners", { name_hash: [nameHash] }),
    ]);

    const record                    = {
      name: normalized,
      name_hash: nameHash,
      verified_via_daemon: true,
    };

    const decryptIfPresent = async (
      settled                                                    ,
      type                               
    )                              => {
      if (settled.status !== "fulfilled" || !settled.value.encrypted_value) {
        return undefined;
      }
      const decrypted = await this.callDaemon                    ("bns_value_decrypt", {
        name: normalized,
        type,
        encrypted_value: settled.value.encrypted_value,
      });
      return decrypted.value;
    };

    record.wallet = await decryptIfPresent(walletRes, "wallet");
    record.bchat = await decryptIfPresent(bchatRes, "bchat");
    record.belnet = await decryptIfPresent(belnetRes, "belnet");

    if (ownerRes.status === "fulfilled" && ownerRes.value.entries?.[0]) {
      const entry = ownerRes.value.entries[0];
      record.owner = entry.owner;
      record.update_height = entry.update_height;
      record.expiration_height = entry.expiration_height;
    }

    if (!record.wallet && !record.bchat && !record.belnet && !record.owner) {
      throw new Error(`BNS name "${normalized}" (hash ${nameHash}) not found on daemon`);
    }

    return record;
  }

  async listTokens(offset = 0, count = 100)                                                        {
    const res = await this.callDaemon                                                (
      "get_token_list",
      { offset, count }
    );
    return {
      token_ids: res.token_ids ?? [],
      total_count: res.total_count ?? 0,
    };
  }

  async getTokenInfo(tokenId        )                            {
    const res = await this.callDaemon                         ("get_token_info", {
      token_id: tokenId,
    });
    return {
      token_id: String(res.token_id ?? tokenId),
      ticker: String(res.ticker ?? ""),
      full_name: String(res.full_name ?? ""),
      owner: String(res.owner ?? ""),
      current_supply: String(res.current_supply ?? "0"),
      total_max_supply: String(res.total_max_supply ?? "0"),
      decimal_point: Number(res.decimal_point ?? 0),
      meta_info: String(res.meta_info ?? ""),
      status: res.status ? String(res.status) : undefined,
    };
  }

  async getOwnedTokens(owner         )                              {
    const res = await this.callWallet                                             (
      "get_owned_tokens",
      owner ? { owner } : {}
    );
    return (res.tokens ?? []).map((t) => ({
      token_id: String(t.token_id ?? ""),
      ticker: String(t.ticker ?? ""),
      full_name: String(t.full_name ?? ""),
      owner: owner ?? "",
      current_supply: String(t.current_supply ?? "0"),
      total_max_supply: String(t.max_supply ?? t.total_max_supply ?? "0"),
      decimal_point: Number(t.decimal_point ?? 0),
      meta_info: String(t.meta_info ?? ""),
    }));
  }

  async getTokenBalance(tokenId        )                  {
    // Note: docs.beldex.io does not yet publish a dedicated wallet-rpc token balance method
    // beyond browser-extension `@bdxi/web3js` `getTokenBalance(tokenId)`. We attempt the
    // HF-PROTO RPC convention and surface a clear diagnostic if unsupported by the local node.
    try {
      const res = await this.callWallet                                                                   (
        "get_balance",
        { account_index: 0, token_id: tokenId }
      );
      return BigInt(res.unlocked_balance ?? res.balance ?? 0);
    } catch (err) {
      throw new Error(
        `Wallet RPC did not return token balance for ${tokenId}. Ensure beldex-wallet-rpc is running HF-PROTO v22+. Details: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  async registerPrivacyToken(descriptor                        )                               {
    const res = await this.callWallet  
                       
                      
                      
                     
                        
                              
      ("register_privacy_token", {
      json_string: JSON.stringify({
        version: descriptor.version ?? 1,
        ticker: descriptor.ticker,
        full_name: descriptor.full_name,
        total_max_supply: Number(descriptor.total_max_supply),
        current_supply: descriptor.current_supply ? Number(descriptor.current_supply) : 0,
        decimal_point: descriptor.decimal_point,
        meta_info: descriptor.meta_info ?? "",
        ...(descriptor.owner ? { owner: descriptor.owner } : {}),
      }),
      get_tx_key: true,
    });
    return {
      token_id: res.token_id,
      tx_hash: res.tx_hash,
      tx_key: res.tx_key,
      ticker: res.ticker,
      full_name: res.full_name,
      tx_fee: BigInt(res.tx_fee),
    };
  }

  async mintToken(tokenId        , amountAtomic        )                                            {
    const res = await this.callWallet                                           ("mint_token", {
      token_id: tokenId,
      amount: Number(amountAtomic),
      get_tx_key: true,
    });
    return { tx_hash: res.tx_hash, fee: BigInt(res.fee) };
  }

  async updateToken(tokenId        , updateJson                         )                                            {
    // Per docs.beldex.io: update_token requires account_index=0 and MUST NOT pass subaddr_indices.
    const res = await this.callWallet                                           ("update_token", {
      token_id: tokenId,
      json_string: JSON.stringify(updateJson),
      account_index: 0,
      get_tx_key: true,
    });
    return { tx_hash: res.tx_hash, fee: BigInt(res.fee) };
  }

  async burnToken(tokenId        , amountAtomic        )                                            {
    const res = await this.callWallet                                           ("burn_token", {
      token_id: tokenId,
      amount: Number(amountAtomic),
      get_tx_key: true,
    });
    return { tx_hash: res.tx_hash, fee: BigInt(res.fee) };
  }

  async transfer(params                )                          {
    const priority = params.priority ?? BELDEX_TRANSFER_PRIORITY.flash;
    const rpcParams                          = {
      destinations: params.destinations.map((d) => ({
        address: d.address,
        amount: Number(d.amount),
      })),
      account_index: params.account_index ?? 0,
      ...(params.subaddr_indices ? { subaddr_indices: params.subaddr_indices } : {}),
      priority,
      ...(params.ring_size ? { ring_size: params.ring_size } : {}),
      ...(params.payment_id ? { payment_id: params.payment_id } : {}),
      get_tx_key: params.get_tx_key ?? true,
      do_not_relay: params.do_not_relay ?? false,
      ...(params.token_id ? { token_id: params.token_id } : {}),
    };

    const res = await this.callWallet  
                      
                      
                              
                           
      ("transfer", rpcParams);

    return {
      tx_hash: res.tx_hash,
      tx_key: res.tx_key,
      amount: BigInt(res.amount),
      fee: BigInt(res.fee),
      flash: priority === BELDEX_TRANSFER_PRIORITY.flash,
      token_id: params.token_id,
    };
  }

  async getTxProof(txid        , address        , message         )                         {
    return this.callWallet               ("get_tx_proof", {
      txid,
      address,
      ...(message !== undefined ? { message } : {}),
    });
  }

  async checkTxProof(
    txid        ,
    address        ,
    signature        ,
    message         
  )                              {
    const res = await this.callWallet  
                            
                    
                       
                                
      ("check_tx_proof", {
      txid,
      address,
      signature,
      ...(message !== undefined ? { message } : {}),
    });
    return {
      confirmations: res.confirmations,
      good: res.good,
      in_pool: res.in_pool,
      received: BigInt(res.received),
    };
  }

  async getReserveProof(
    all         ,
    amount         ,
    message         
  )                              {
    return this.callWallet                    ("get_reserve_proof", {
      all,
      account_index: 0,
      ...(all || amount === undefined ? {} : { amount: Number(amount) }),
      ...(message !== undefined ? { message } : {}),
    });
  }

  async checkReserveProof(
    address        ,
    signature        ,
    message         
  )                                   {
    const res = await this.callWallet  
                    
                             
                             
      ("check_reserve_proof", {
      address,
      signature,
      ...(message !== undefined ? { message } : {}),
    });
    return {
      good: res.good,
      spent: BigInt(res.spent),
      total: BigInt(res.total),
    };
  }
}
