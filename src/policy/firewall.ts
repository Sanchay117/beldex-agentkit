import { randomUUID } from "node:crypto";
import { normalizeBnsName } from "../crypto/blake2b.ts";
import type {
  PolicyAuditEntry,
  PolicyDecision,
  PolicyEvaluationRequest,
  SpendPolicyConfig,
} from "../types.ts";

interface SpendLedgerItem {
  timestampMs: number;
  amountAtomic: bigint;
  asset: string;
  txHash: string;
}

/**
 * Deterministic Policy Firewall separating an AI agent from raw Beldex spend keys.
 * Enforces hard per-tx caps, rolling window budgets, recipient allow/denylists,
 * asset restrictions, Flash-only settlement, human-approval escalation, and kill switch.
 */
export class AgentPolicyFirewall {
  private config: SpendPolicyConfig;
  private ledger: SpendLedgerItem[] = [];
  private auditLog: PolicyAuditEntry[] = [];

  constructor(config: SpendPolicyConfig) {
    this.config = { ...config };
  }

  getConfig(): SpendPolicyConfig {
    return { ...this.config };
  }

  updateConfig(patch: Partial<SpendPolicyConfig>): SpendPolicyConfig {
    this.config = { ...this.config, ...patch };
    return this.getConfig();
  }

  getAuditLog(): PolicyAuditEntry[] {
    return [...this.auditLog];
  }

  private pruneLedger(nowMs: number): void {
    const cutoff = nowMs - this.config.windowMs;
    this.ledger = this.ledger.filter((entry) => entry.timestampMs >= cutoff);
  }

  getWindowSpentAtomic(asset: string, nowMs = Date.now()): bigint {
    this.pruneLedger(nowMs);
    return this.ledger
      .filter((item) => item.asset === asset)
      .reduce((acc, item) => acc + item.amountAtomic, 0n);
  }

  private getLimitsForAsset(asset: string): {
    maxPerTxAtomic: bigint;
    maxWindowSpendAtomic: bigint;
    humanApprovalThresholdAtomic?: bigint;
  } {
    const override = this.config.assetLimits?.[asset];
    if (override) {
      return override;
    }
    return {
      maxPerTxAtomic: this.config.maxPerTxAtomic,
      maxWindowSpendAtomic: this.config.maxWindowSpendAtomic,
      humanApprovalThresholdAtomic: this.config.humanApprovalThresholdAtomic,
    };
  }

  getRemainingBudgetAtomic(asset = "BDX", nowMs = Date.now()): bigint {
    const spent = this.getWindowSpentAtomic(asset, nowMs);
    const { maxWindowSpendAtomic } = this.getLimitsForAsset(asset);
    const rem = maxWindowSpendAtomic - spent;
    return rem > 0n ? rem : 0n;
  }

  private matchesRecipientSet(
    list: string[] | undefined,
    address: string,
    bns?: string
  ): boolean {
    if (!list || list.length === 0) return false;
    const normalizedBns = bns ? normalizeBnsName(bns) : undefined;
    return list.some((entry) => {
      const trimmed = entry.trim();
      if (trimmed === address) return true;
      if (normalizedBns && trimmed.toLowerCase().endsWith(".bdx")) {
        return normalizeBnsName(trimmed) === normalizedBns;
      }
      return false;
    });
  }

  evaluate(req: PolicyEvaluationRequest, nowMs = Date.now()): PolicyDecision {
    const reasons: string[] = [];
    const remaining = this.getRemainingBudgetAtomic(req.asset, nowMs);
    const evaluatedAt = new Date(nowMs).toISOString();

    if (this.config.paused) {
      reasons.push("Kill switch active: outbound agent transfers are paused");
    }

    if (req.amountAtomic <= 0n) {
      reasons.push("Transfer amount must be greater than zero");
    }

    const allowedAssets = this.config.allowedAssets?.length
      ? this.config.allowedAssets
      : ["BDX"];
    if (!allowedAssets.includes(req.asset)) {
      reasons.push(`Asset "${req.asset}" is not in allowedAssets policy`);
    }

    if (this.config.requireFlash && !req.flash) {
      reasons.push("Policy requires Flash settlement (priority=0)");
    }

    if (
      this.matchesRecipientSet(
        this.config.deniedRecipients,
        req.recipientAddress,
        req.recipientBns
      )
    ) {
      reasons.push(
        `Recipient ${req.recipientBns ?? req.recipientAddress} is explicitly denylisted`
      );
    }

    if (
      this.config.allowedRecipients &&
      this.config.allowedRecipients.length > 0 &&
      !this.matchesRecipientSet(
        this.config.allowedRecipients,
        req.recipientAddress,
        req.recipientBns
      )
    ) {
      reasons.push(
        `Recipient ${req.recipientBns ?? req.recipientAddress} is not in allowedRecipients policy`
      );
    }

    const limits = this.getLimitsForAsset(req.asset);

    if (req.amountAtomic > limits.maxPerTxAtomic) {
      reasons.push(
        `Amount (${req.amountAtomic}) exceeds per-transaction cap (${limits.maxPerTxAtomic}) for asset ${req.asset}`
      );
    }

    if (req.amountAtomic > remaining) {
      reasons.push(
        `Amount (${req.amountAtomic}) exceeds remaining rolling window budget (${remaining}) for asset ${req.asset}`
      );
    }

    if (reasons.length > 0) {
      const decision: PolicyDecision = {
        status: "DENY",
        reasons,
        remainingWindowBudgetAtomic: remaining,
        evaluatedAt,
      };
      this.recordAudit(req, decision);
      return decision;
    }

    if (
      limits.humanApprovalThresholdAtomic !== undefined &&
      req.amountAtomic > limits.humanApprovalThresholdAtomic &&
      !req.humanApproved
    ) {
      const decision: PolicyDecision = {
        status: "NEEDS_HUMAN_APPROVAL",
        reasons: [
          `Amount (${req.amountAtomic}) exceeds autonomous threshold (${limits.humanApprovalThresholdAtomic}) for asset ${req.asset}; explicit human approval required`,
        ],
        remainingWindowBudgetAtomic: remaining,
        evaluatedAt,
      };
      this.recordAudit(req, decision);
      return decision;
    }

    const decision: PolicyDecision = {
      status: "ALLOW",
      reasons: ["All policy constraints satisfied"],
      remainingWindowBudgetAtomic: remaining - req.amountAtomic,
      evaluatedAt,
    };
    this.recordAudit(req, decision);
    return decision;
  }

  recordSettlement(
    asset: string,
    amountAtomic: bigint,
    txHash: string,
    nowMs = Date.now()
  ): void {
    this.pruneLedger(nowMs);
    this.ledger.push({
      timestampMs: nowMs,
      amountAtomic,
      asset,
      txHash,
    });
    const last = this.auditLog[this.auditLog.length - 1];
    if (last && last.decision === "ALLOW" && !last.txHash) {
      last.txHash = txHash;
    }
  }

  private recordAudit(req: PolicyEvaluationRequest, decision: PolicyDecision): void {
    this.auditLog.push({
      id: randomUUID(),
      timestamp: decision.evaluatedAt,
      decision: decision.status,
      recipientAddress: req.recipientAddress,
      recipientBns: req.recipientBns,
      asset: req.asset,
      amountAtomic: req.amountAtomic.toString(),
      flash: req.flash,
      reason: req.reason,
      reasons: decision.reasons,
    });
  }
}
