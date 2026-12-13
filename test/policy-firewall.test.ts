import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { toAtomic } from "../src/crypto/units.ts";
import { AgentPolicyFirewall } from "../src/policy/firewall.ts";

describe("AgentPolicyFirewall", () => {
  const pusdcId = "a".repeat(64);

  function createFirewall(): AgentPolicyFirewall {
    return new AgentPolicyFirewall({
      maxPerTxAtomic: toAtomic("10", 9),
      maxWindowSpendAtomic: toAtomic("20", 9),
      windowMs: 60_000,
      humanApprovalThresholdAtomic: toAtomic("5", 9),
      assetLimits: {
        [pusdcId]: {
          maxPerTxAtomic: toAtomic("25", 6),
          maxWindowSpendAtomic: toAtomic("40", 6),
          humanApprovalThresholdAtomic: toAtomic("15", 6),
        },
      },
      allowedAssets: ["BDX", pusdcId],
      allowedRecipients: ["research-oracle.bdx", "9xTrustedAddr"],
      deniedRecipients: ["9xBlockedAddr"],
      requireFlash: true,
      paused: false,
    });
  }

  it("allows valid Flash transfer within autonomous threshold", () => {
    const fw = createFirewall();
    const res = fw.evaluate({
      recipientAddress: "9xOracle",
      recipientBns: "research-oracle.bdx",
      amountAtomic: toAtomic("2", 9),
      asset: "BDX",
      flash: true,
    });
    assert.equal(res.status, "ALLOW");
  });

  it("enforces separate per-asset caps for 6-decimal Privacy Tokens vs 9-decimal BDX", () => {
    const fw = createFirewall();
    // 30 pUSDC exceeds 25 pUSDC cap even though 30_000_000n < 10_000_000_000n BDX cap
    const denied = fw.evaluate({
      recipientAddress: "9xTrustedAddr",
      amountAtomic: toAtomic("30", 6),
      asset: pusdcId,
      flash: true,
    });
    assert.equal(denied.status, "DENY");
    assert.match(denied.reasons[0], /per-transaction cap/);

    // 20 pUSDC triggers human approval (> 15 pUSDC threshold, <= 25 pUSDC cap)
    const human = fw.evaluate({
      recipientAddress: "9xTrustedAddr",
      amountAtomic: toAtomic("20", 6),
      asset: pusdcId,
      flash: true,
    });
    assert.equal(human.status, "NEEDS_HUMAN_APPROVAL");
  });

  it("enforces rolling window spend limit and recovers after window expires", () => {
    const fw = createFirewall();
    const t0 = 1_000_000;
    const d1 = fw.evaluate(
      {
        recipientAddress: "9xTrustedAddr",
        amountAtomic: toAtomic("10", 9),
        asset: "BDX",
        flash: true,
        humanApproved: true,
      },
      t0
    );
    assert.equal(d1.status, "ALLOW");
    fw.recordSettlement("BDX", toAtomic("10", 9), "tx1", t0);

    const d2 = fw.evaluate(
      {
        recipientAddress: "9xTrustedAddr",
        amountAtomic: toAtomic("10", 9),
        asset: "BDX",
        flash: true,
        humanApproved: true,
      },
      t0 + 1000
    );
    assert.equal(d2.status, "ALLOW");
    fw.recordSettlement("BDX", toAtomic("10", 9), "tx2", t0 + 1000);

    // Budget exhausted (20 / 20 BDX)
    const d3 = fw.evaluate(
      {
        recipientAddress: "9xTrustedAddr",
        amountAtomic: toAtomic("1", 9),
        asset: "BDX",
        flash: true,
      },
      t0 + 2000
    );
    assert.equal(d3.status, "DENY");
    assert.match(d3.reasons[0], /rolling window budget/);

    // After 60s window expires, budget resets
    const d4 = fw.evaluate(
      {
        recipientAddress: "9xTrustedAddr",
        amountAtomic: toAtomic("2", 9),
        asset: "BDX",
        flash: true,
      },
      t0 + 65_000
    );
    assert.equal(d4.status, "ALLOW");
  });

  it("blocks denylisted recipients, unlisted recipients, non-Flash TXs, and kill-switch", () => {
    const fw = createFirewall();
    assert.equal(
      fw.evaluate({
        recipientAddress: "9xBlockedAddr",
        amountAtomic: toAtomic("1", 9),
        asset: "BDX",
        flash: true,
      }).status,
      "DENY"
    );
    assert.equal(
      fw.evaluate({
        recipientAddress: "9xUnknown",
        amountAtomic: toAtomic("1", 9),
        asset: "BDX",
        flash: true,
      }).status,
      "DENY"
    );
    assert.equal(
      fw.evaluate({
        recipientAddress: "9xTrustedAddr",
        amountAtomic: toAtomic("1", 9),
        asset: "BDX",
        flash: false,
      }).status,
      "DENY"
    );

    fw.updateConfig({ paused: true });
    const paused = fw.evaluate({
      recipientAddress: "9xTrustedAddr",
      amountAtomic: toAtomic("1", 9),
      asset: "BDX",
      flash: true,
    });
    assert.equal(paused.status, "DENY");
    assert.match(paused.reasons[0], /Kill switch/);
  });
});
