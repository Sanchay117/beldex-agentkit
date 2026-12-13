/**
 * Precision-safe BigInt conversion utilities for Beldex BDX (9 decimals)
 * and HF-PROTO Privacy Tokens (0 to 18 decimals).
 */

export const BDX_DECIMALS = 9;
export const BDX_ATOMIC_PER_UNIT = 1_000_000_000n;

export function toAtomic(displayAmount: string | number, decimals = BDX_DECIMALS): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    throw new RangeError(`Decimals must be an integer 0..18, received ${decimals}`);
  }
  const raw = typeof displayAmount === "number" ? displayAmount.toString() : displayAmount.trim();
  if (!/^\d+(\.\d+)?$/.test(raw)) {
    throw new Error(`Invalid non-negative decimal amount: "${raw}"`);
  }
  const [whole, frac = ""] = raw.split(".");
  if (frac.length > decimals) {
    throw new Error(
      `Amount "${raw}" has ${frac.length} fractional digits, exceeding max ${decimals}`
    );
  }
  const paddedFrac = frac.padEnd(decimals, "0");
  const combined = `${whole}${paddedFrac}`.replace(/^0+/, "") || "0";
  return BigInt(combined);
}

export function fromAtomic(atomicAmount: bigint | string, decimals = BDX_DECIMALS): string {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    throw new RangeError(`Decimals must be an integer 0..18, received ${decimals}`);
  }
  const value = typeof atomicAmount === "string" ? BigInt(atomicAmount) : atomicAmount;
  const negative = value < 0n;
  const abs = negative ? -value : value;

  if (decimals === 0) {
    return `${negative ? "-" : ""}${abs.toString()}`;
  }

  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const frac = (abs % base).toString().padStart(decimals, "0").replace(/0+$/, "");
  const formatted = frac ? `${whole.toString()}.${frac}` : whole.toString();
  return negative ? `-${formatted}` : formatted;
}

/**
 * Matches live `testnet.beldex.dev` fee schedule:
 * - Flash (priority 0): 0.03 BDX / output + 0.019998 BDX / kB
 * - Base  (priority 1): 0.01 BDX / output + 0.006666 BDX / kB
 */
export function estimateBeldexFeeAtomic(
  flash: boolean,
  outputs = 2,
  sizeKb = 2
): bigint {
  const perOutput = flash ? 30_000_000n : 10_000_000n;
  const perKb = flash ? 19_998_000n : 6_666_000n;
  return perOutput * BigInt(outputs) + perKb * BigInt(sizeKb);
}
