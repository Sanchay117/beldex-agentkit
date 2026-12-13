import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  blake2b,
  bnsHashNameHex,
  bytesToHex,
  normalizeBnsName,
} from "../src/crypto/blake2b.ts";
import {
  BDX_DECIMALS,
  estimateBeldexFeeAtomic,
  fromAtomic,
  toAtomic,
} from "../src/crypto/units.ts";

describe("RFC 7693 BLAKE2b-256 & BNS hashing", () => {
  it("matches official RFC 7693 BLAKE2b-256 test vectors", () => {
    // Empty string BLAKE2b-256 vector
    assert.equal(
      bytesToHex(blake2b("", 32)),
      "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
    );
    // "abc" BLAKE2b-256 vector
    assert.equal(
      bytesToHex(blake2b("abc", 32)),
      "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
    );
  });

  it("normalizes .bdx names case-insensitively and hashes to 64 hex chars", () => {
    assert.equal(normalizeBnsName("Research-Oracle"), "research-oracle.bdx");
    assert.equal(normalizeBnsName("  TORETTO.BDX "), "toretto.bdx");
    const h1 = bnsHashNameHex("Research-Oracle");
    const h2 = bnsHashNameHex("research-oracle.bdx");
    assert.equal(h1, h2);
    assert.equal(h1.length, 64);
  });
});

describe("Atomic unit precision & testnet.beldex.dev fee math", () => {
  it("converts BDX (9 decimals) and Privacy Tokens (6 & 18 decimals) without float drift", () => {
    assert.equal(toAtomic("1.25", BDX_DECIMALS), 1_250_000_000n);
    assert.equal(fromAtomic(1_250_000_000n, BDX_DECIMALS), "1.25");
    assert.equal(toAtomic("2.5", 6), 2_500_000n);
    assert.equal(fromAtomic(2_500_000n, 6), "2.5");
    assert.equal(toAtomic("0.000000000000000001", 18), 1n);
    assert.equal(fromAtomic(1n, 18), "0.000000000000000001");
  });

  it("rejects excessive fractional digits", () => {
    assert.throws(() => toAtomic("1.1234567", 6));
  });

  it("matches testnet.beldex.dev Flash vs Base fee rates", () => {
    // 2 outputs + 2 kB: Flash = 0.06 + 0.039996 = 0.099996 BDX
    assert.equal(estimateBeldexFeeAtomic(true, 2, 2), 99_996_000n);
    // Base = 0.02 + 0.013332 = 0.033332 BDX
    assert.equal(estimateBeldexFeeAtomic(false, 2, 2), 33_332_000n);
  });
});
