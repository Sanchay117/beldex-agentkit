import { bnsHashNameHex, normalizeBnsName } from "../crypto/blake2b.ts";
import { BELDEX_TRANSFER_PRIORITY, BNS_RECORD_TYPE } from "../types.ts";
import type {
  BeldexBackend,
  BeldexNetwork,
  BnsResolvedRecord,
  CheckReserveProofResult,
  CheckTxProofResult,
  DaemonInfo,
  JsonRpcResponse,
  PrivacyTokenDescriptor,
  PrivacyTokenInfo,
  RegisterTokenResult,
  ReserveProofResult,
  TransferParams,
  TransferResult,
  TxProofResult,
  WalletBalance,
} from "../types.ts";

export interface BeldexLiveRpcConfig {
  /** Local/remote beldexd JSON-RPC URL (default testnet: http://127.0.0.1:38157/json_rpc). */
  daemonRpcUrl: string;
  /** Local beldex-wallet-rpc JSON-RPC URL (default: http://127.0.0.1:19092/json_rpc). */
  walletRpcUrl: string;
  network?: BeldexNetwork;
  /** Optional Basic auth header value or username/password for wallet RPC. */
  walletAuth?: {
    username: string;
    password: string;
  };
  timeoutMs?: number;
}

/**
 * Live JSON-RPC 2.0 adapter matching exact method names and schemas
 * documented on docs.beldex.io for `beldexd` and `beldex-wallet-rpc`.
 */
export class BeldexLiveBackend implements BeldexBackend {
  readonly mode = "live" as const;
  readonly network: BeldexNetwork;
  private readonly daemonRpcUrl: string;
  private readonly walletRpcUrl: string;
  private readonly walletAuthHeader?: string;
  private readonly timeoutMs: number;
  private reqCounter = 0;

  constructor(config: BeldexLiveRpcConfig) {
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

  private async callRpc<T>(
    url: string,
    method: string,
    params?: Record<string, unknown>,
    authHeader?: string
  ): Promise<T> {
    const id = String(++this.reqCounter);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const headers: Record<string, string> = {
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

      const payload = (await res.json()) as JsonRpcResponse<T>;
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

  private callDaemon<T>(method: string, params?: Record<string, unknown>): Promise<T> {
    return this.callRpc<T>(this.daemonRpcUrl, method, params);
  }

  private callWallet<T>(method: string, params?: Record<string, unknown>): Promise<T> {
    return this.callRpc<T>(this.walletRpcUrl, method, params, this.walletAuthHeader);
  }

  async getDaemonInfo(): Promise<DaemonInfo> {
    return this.callDaemon<DaemonInfo>("get_info");
  }

  async getWalletAddress(accountIndex = 0): Promise<{ address: string }> {
    const res = await this.callWallet<{ address: string }>("get_address", {
      account_index: accountIndex,
    });
    return { address: res.address };
  }

  async getBalance(accountIndex = 0): Promise<WalletBalance> {
    const res = await this.callWallet<{
      balance: number | string;
      unlocked_balance: number | string;
    }>("get_balance", { account_index: accountIndex });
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
  async resolveBns(name: string): Promise<BnsResolvedRecord> {
    const normalized = normalizeBnsName(name);
    const nameHash = bnsHashNameHex(normalized);

    const [walletRes, bchatRes, belnetRes, ownerRes] = await Promise.allSettled([
      this.callDaemon<{ encrypted_value?: string; nonce?: string }>("bns_resolve", {
        type: BNS_RECORD_TYPE.wallet,
        name_hash: nameHash,
      }),
      this.callDaemon<{ encrypted_value?: string; nonce?: string }>("bns_resolve", {
        type: BNS_RECORD_TYPE.bchat,
        name_hash: nameHash,
      }),
      this.callDaemon<{ encrypted_value?: string; nonce?: string }>("bns_resolve", {
        type: BNS_RECORD_TYPE.belnet,
        name_hash: nameHash,
      }),
      this.callDaemon<{
        entries?: Array<{
          owner?: string;
          update_height?: number;
          expiration_height?: number;
        }>;
      }>("bns_names_to_owners", { name_hash: [nameHash] }),
    ]);

    const record: BnsResolvedRecord = {
      name: normalized,
      name_hash: nameHash,
      verified_via_daemon: true,
    };

    const decryptIfPresent = async (
      settled: PromiseSettledResult<{ encrypted_value?: string }>,
      type: "wallet" | "bchat" | "belnet"
    ): Promise<string | undefined> => {
      if (settled.status !== "fulfilled" || !settled.value.encrypted_value) {
        return undefined;
      }
      const decrypted = await this.callDaemon<{ value?: string }>("bns_value_decrypt", {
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

  async listTokens(offset = 0, count = 100): Promise<{ token_ids: string[]; total_count: number }> {
    const res = await this.callDaemon<{ token_ids?: string[]; total_count?: number }>(
      "get_token_list",
      { offset, count }
    );
    return {
      token_ids: res.token_ids ?? [],
      total_count: res.total_count ?? 0,
    };
  }

  async getTokenInfo(tokenId: string): Promise<PrivacyTokenInfo> {
    const res = await this.callDaemon<Record<string, unknown>>("get_token_info", {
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

  async getOwnedTokens(owner?: string): Promise<PrivacyTokenInfo[]> {
    const res = await this.callWallet<{ tokens?: Array<Record<string, unknown>> }>(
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

  async getTokenBalance(tokenId: string): Promise<bigint> {
    // Note: docs.beldex.io does not yet publish a dedicated wallet-rpc token balance method
    // beyond browser-extension `@bdxi/web3js` `getTokenBalance(tokenId)`. We attempt the
    // HF-PROTO RPC convention and surface a clear diagnostic if unsupported by the local node.
    try {
      const res = await this.callWallet<{ balance?: number | string; unlocked_balance?: number | string }>(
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

  async registerPrivacyToken(descriptor: PrivacyTokenDescriptor): Promise<RegisterTokenResult> {
    const res = await this.callWallet<{
      token_id: string;
      tx_hash: string;
      tx_key?: string;
      ticker: string;
      full_name: string;
      tx_fee: number | string;
    }>("register_privacy_token", {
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

  async mintToken(tokenId: string, amountAtomic: bigint): Promise<{ tx_hash: string; fee: bigint }> {
    const res = await this.callWallet<{ tx_hash: string; fee: number | string }>("mint_token", {
      token_id: tokenId,
      amount: Number(amountAtomic),
      get_tx_key: true,
    });
    return { tx_hash: res.tx_hash, fee: BigInt(res.fee) };
  }

  async updateToken(tokenId: string, updateJson: Record<string, unknown>): Promise<{ tx_hash: string; fee: bigint }> {
    // Per docs.beldex.io: update_token requires account_index=0 and MUST NOT pass subaddr_indices.
    const res = await this.callWallet<{ tx_hash: string; fee: number | string }>("update_token", {
      token_id: tokenId,
      json_string: JSON.stringify(updateJson),
      account_index: 0,
      get_tx_key: true,
    });
    return { tx_hash: res.tx_hash, fee: BigInt(res.fee) };
  }

  async burnToken(tokenId: string, amountAtomic: bigint): Promise<{ tx_hash: string; fee: bigint }> {
    const res = await this.callWallet<{ tx_hash: string; fee: number | string }>("burn_token", {
      token_id: tokenId,
      amount: Number(amountAtomic),
      get_tx_key: true,
    });
    return { tx_hash: res.tx_hash, fee: BigInt(res.fee) };
  }

  async transfer(params: TransferParams): Promise<TransferResult> {
    const priority = params.priority ?? BELDEX_TRANSFER_PRIORITY.flash;
    const rpcParams: Record<string, unknown> = {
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

    const res = await this.callWallet<{
      tx_hash: string;
      tx_key?: string;
      amount: number | string;
      fee: number | string;
    }>("transfer", rpcParams);

    return {
      tx_hash: res.tx_hash,
      tx_key: res.tx_key,
      amount: BigInt(res.amount),
      fee: BigInt(res.fee),
      flash: priority === BELDEX_TRANSFER_PRIORITY.flash,
      token_id: params.token_id,
    };
  }

  async getTxProof(txid: string, address: string, message?: string): Promise<TxProofResult> {
    return this.callWallet<TxProofResult>("get_tx_proof", {
      txid,
      address,
      ...(message !== undefined ? { message } : {}),
    });
  }

  async checkTxProof(
    txid: string,
    address: string,
    signature: string,
    message?: string
  ): Promise<CheckTxProofResult> {
    const res = await this.callWallet<{
      confirmations: number;
      good: boolean;
      in_pool: boolean;
      received: number | string;
    }>("check_tx_proof", {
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
    all: boolean,
    amount?: bigint,
    message?: string
  ): Promise<ReserveProofResult> {
    return this.callWallet<ReserveProofResult>("get_reserve_proof", {
      all,
      account_index: 0,
      ...(all || amount === undefined ? {} : { amount: Number(amount) }),
      ...(message !== undefined ? { message } : {}),
    });
  }

  async checkReserveProof(
    address: string,
    signature: string,
    message?: string
  ): Promise<CheckReserveProofResult> {
    const res = await this.callWallet<{
      good: boolean;
      spent: number | string;
      total: number | string;
    }>("check_reserve_proof", {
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
