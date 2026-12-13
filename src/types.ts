/**
 * Core type definitions aligned with docs.beldex.io JSON-RPC 2.0 specs,
 * Proto Testnet (HF-PROTO) Privacy Tokens, BNS resolution, Policy Firewall,
 * and the Confidential HTTP 402 (x402-bdx) protocol.
 */

export type BeldexNetwork = "mainnet" | "testnet" | "sandbox";

export type BnsRecordTypeName = "bchat" | "wallet" | "belnet";

/** Daemon RPC `bns_resolve` numeric type enum per docs.beldex.io. */
export const BNS_RECORD_TYPE = {
  bchat: 0,
  wallet: 1,
  belnet: 2,
} as const;

export type BnsRecordTypeCode = (typeof BNS_RECORD_TYPE)[BnsRecordTypeName];

/**
 * Wallet RPC `transfer` priority values per docs.beldex.io:
 * 0 = flash (instant quorum-locked settlement), 1 = unimportant (base fee).
 */
export const BELDEX_TRANSFER_PRIORITY = {
  flash: 0,
  unimportant: 1,
} as const;

export type BeldexTransferPriority =
  (typeof BELDEX_TRANSFER_PRIORITY)[keyof typeof BELDEX_TRANSFER_PRIORITY];

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: string;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse<T> {
  jsonrpc: "2.0";
  id: string;
  result?: T;
  error?: {
    code: number;
    message: string;
  };
}

export interface DaemonInfo {
  height: number;
  target_height: number;
  nettype: string;
  hard_fork?: number;
  status: string;
}

export interface WalletBalance {
  balance: bigint;
  unlocked_balance: bigint;
}

export interface PrivacyTokenDescriptor {
  version?: number;
  ticker: string;
  full_name: string;
  total_max_supply: string;
  current_supply?: string;
  decimal_point: number;
  meta_info?: string;
  owner?: string;
}

export interface PrivacyTokenInfo {
  token_id: string;
  ticker: string;
  full_name: string;
  owner: string;
  current_supply: string;
  total_max_supply: string;
  decimal_point: number;
  meta_info: string;
  status?: string;
}

export interface RegisterTokenResult {
  token_id: string;
  tx_hash: string;
  tx_key?: string;
  ticker: string;
  full_name: string;
  tx_fee: bigint;
}

export interface TransferParams {
  destinations: Array<{
    address: string;
    amount: bigint;
  }>;
  account_index?: number;
  subaddr_indices?: number[];
  priority?: BeldexTransferPriority;
  ring_size?: number;
  payment_id?: string;
  get_tx_key?: boolean;
  do_not_relay?: boolean;
  /** Optional 32-byte hex Privacy Token ID for HF-PROTO confidential asset transfers. */
  token_id?: string;
}

export interface TransferResult {
  tx_hash: string;
  tx_key?: string;
  amount: bigint;
  fee: bigint;
  flash: boolean;
  token_id?: string;
}

export interface TxProofResult {
  signature: string;
}

export interface CheckTxProofResult {
  confirmations: number;
  good: boolean;
  in_pool: boolean;
  received: bigint;
}

export interface ReserveProofResult {
  signature: string;
}

export interface CheckReserveProofResult {
  good: boolean;
  spent: bigint;
  total: bigint;
}

export interface BnsResolvedRecord {
  name: string;
  name_hash: string;
  wallet?: string;
  bchat?: string;
  belnet?: string;
  owner?: string;
  update_height?: number;
  expiration_height?: number;
  verified_via_daemon: boolean;
}

/** Signed capability manifest linked to a `.bdx` BNS agent identity. */
export interface BnsAgentCard {
  schema: "beldex-agent-card/v1";
  bns_name: string;
  wallet_address: string;
  bchat_id?: string;
  belnet_address?: string;
  endpoints: Array<{
    path: string;
    method: "GET" | "POST";
    price_atomic: string;
    asset: "BDX" | string;
    description: string;
  }>;
  public_key_pem: string;
  issued_at: string;
  expires_at: string;
  signature_hex: string;
}

export interface AssetSpendLimit {
  maxPerTxAtomic: bigint;
  maxWindowSpendAtomic: bigint;
  humanApprovalThresholdAtomic?: bigint;
}

export interface SpendPolicyConfig {
  /** Default maximum atomic amount per individual transfer (used if no per-asset override). */
  maxPerTxAtomic: bigint;
  /** Default rolling window spend limit in atomic units (used if no per-asset override). */
  maxWindowSpendAtomic: bigint;
  /** Rolling window duration in milliseconds (default 24h). */
  windowMs: number;
  /** Default amount above which explicit human approval is required. */
  humanApprovalThresholdAtomic?: bigint;
  /** Optional per-asset atomic limits (essential when mixing 9-decimal BDX with 6-decimal Privacy Tokens). */
  assetLimits?: Record<string, AssetSpendLimit>;
  /** If non-empty, only these Beldex addresses or `.bdx` BNS names may receive funds. */
  allowedRecipients?: string[];
  /** Explicit recipient denylist (always evaluated before allowlist). */
  deniedRecipients?: string[];
  /** Allowed assets: "BDX" and/or 64-hex Privacy Token IDs. Empty = BDX only. */
  allowedAssets?: string[];
  /** Require Flash transactions (priority 0) for instant settlement. */
  requireFlash?: boolean;
  /** Hard kill switch: blocks all outbound transfers while keeping read tools active. */
  paused?: boolean;
}

export interface PolicyEvaluationRequest {
  recipientAddress: string;
  recipientBns?: string;
  amountAtomic: bigint;
  asset: string;
  flash: boolean;
  reason?: string;
  humanApproved?: boolean;
}

export type PolicyDecisionStatus = "ALLOW" | "DENY" | "NEEDS_HUMAN_APPROVAL";

export interface PolicyDecision {
  status: PolicyDecisionStatus;
  reasons: string[];
  remainingWindowBudgetAtomic: bigint;
  evaluatedAt: string;
}

export interface PolicyAuditEntry {
  id: string;
  timestamp: string;
  decision: PolicyDecisionStatus;
  recipientAddress: string;
  recipientBns?: string;
  asset: string;
  amountAtomic: string;
  flash: boolean;
  reason?: string;
  reasons: string[];
  txHash?: string;
}

/** Confidential HTTP 402 (x402-bdx) challenge sent by a paid API or MCP resource. */
export interface X402PaymentChallenge {
  scheme: "x402-bdx-v1";
  network: BeldexNetwork;
  invoice_id: string;
  recipient_address: string;
  recipient_bns?: string;
  asset: string;
  asset_decimals: number;
  amount_atomic: string;
  require_flash: boolean;
  min_confirmations: number;
  /** Exact message string the payer must bind inside `get_tx_proof`. */
  proof_message: string;
  expires_at: string;
  resource: string;
  description?: string;
}

/** Payment proof header submitted by the agent on retry. */
export interface X402PaymentProofHeader {
  scheme: "x402-bdx-v1";
  invoice_id: string;
  txid: string;
  signature: string;
  asset: string;
}

/** Common interface satisfied by both live Beldex RPC clients and the local sandbox adapter. */
export interface BeldexBackend {
  readonly mode: "live" | "sandbox";
  readonly network: BeldexNetwork;

  getDaemonInfo(): Promise<DaemonInfo>;
  getWalletAddress(accountIndex?: number): Promise<{ address: string }>;
  getBalance(accountIndex?: number): Promise<WalletBalance>;

  resolveBns(name: string): Promise<BnsResolvedRecord>;

  listTokens(offset?: number, count?: number): Promise<{ token_ids: string[]; total_count: number }>;
  getTokenInfo(tokenId: string): Promise<PrivacyTokenInfo>;
  getOwnedTokens(owner?: string): Promise<PrivacyTokenInfo[]>;
  getTokenBalance(tokenId: string): Promise<bigint>;
  registerPrivacyToken(descriptor: PrivacyTokenDescriptor): Promise<RegisterTokenResult>;

  transfer(params: TransferParams): Promise<TransferResult>;

  getTxProof(txid: string, address: string, message?: string): Promise<TxProofResult>;
  checkTxProof(
    txid: string,
    address: string,
    signature: string,
    message?: string
  ): Promise<CheckTxProofResult>;
  getReserveProof(all: boolean, amount?: bigint, message?: string): Promise<ReserveProofResult>;
  checkReserveProof(
    address: string,
    signature: string,
    message?: string
  ): Promise<CheckReserveProofResult>;
}
