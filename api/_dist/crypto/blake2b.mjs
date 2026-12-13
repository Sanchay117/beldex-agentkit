/**
 * Exact RFC 7693 BLAKE2b-256 implementation (zero dependencies).
 *
 * Beldex BNS (`bns_resolve` / `bns_hash_name`) hashes lowercased `.bdx` names
 * with 32-byte BLAKE2b (`crypto_generichash(32, ...)`). Truncating BLAKE2b-512
 * is NOT equivalent because RFC 7693 parameter block mixes `outlen` into h[0].
 */

const MASK64 = 0xffffffffffffffffn;

const IV                    = [
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
];

const SIGMA                                 = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

function rotr64(x        , n        )         {
  return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
}

function readLittleEndian64(bytes            , offset        )         {
  let value = 0n;
  for (let i = 0; i < 8; i++) {
    value |= BigInt(bytes[offset + i] ?? 0) << BigInt(i * 8);
  }
  return value;
}

function mix(
  v          ,
  a        ,
  b        ,
  c        ,
  d        ,
  x        ,
  y        
)       {
  v[a] = (v[a] + v[b] + x) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 32n);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 24n);
  v[a] = (v[a] + v[b] + y) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 16n);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 63n);
}

function compress(
  h          ,
  block            ,
  tLow        ,
  tHigh        ,
  isLast         
)       {
  const m           = new Array(16);
  for (let i = 0; i < 16; i++) {
    m[i] = readLittleEndian64(block, i * 8);
  }

  const v           = new Array(16);
  for (let i = 0; i < 8; i++) {
    v[i] = h[i];
    v[i + 8] = IV[i];
  }
  v[12] ^= tLow;
  v[13] ^= tHigh;
  if (isLast) {
    v[14] = ~v[14] & MASK64;
  }

  for (let r = 0; r < 12; r++) {
    const s = SIGMA[r];
    mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }

  for (let i = 0; i < 8; i++) {
    h[i] = (h[i] ^ v[i] ^ v[i + 8]) & MASK64;
  }
}

/** Compute RFC 7693 BLAKE2b digest with output length in [1, 64] bytes (default 32). */
export function blake2b(input                     , outLen = 32)             {
  if (outLen < 1 || outLen > 64) {
    throw new RangeError(`BLAKE2b outLen must be 1..64, received ${outLen}`);
  }
  const data = typeof input === "string" ? new TextEncoder().encode(input) : input;

  const h = Array.from(IV);
  // Parameter block word 0: fanout=1, depth=1, keylen=0, digestlen=outLen
  h[0] ^= 0x01010000n ^ BigInt(outLen);

  let offset = 0;
  let bytesCompressed = 0n;

  if (data.length === 0) {
    const zeroBlock = new Uint8Array(128);
    compress(h, zeroBlock, 0n, 0n, true);
  } else {
    while (data.length - offset > 128) {
      const block = data.subarray(offset, offset + 128);
      offset += 128;
      bytesCompressed += 128n;
      compress(
        h,
        block,
        bytesCompressed & MASK64,
        (bytesCompressed >> 64n) & MASK64,
        false
      );
    }
    const lastBlock = new Uint8Array(128);
    const remaining = data.subarray(offset);
    lastBlock.set(remaining, 0);
    bytesCompressed += BigInt(remaining.length);
    compress(
      h,
      lastBlock,
      bytesCompressed & MASK64,
      (bytesCompressed >> 64n) & MASK64,
      true
    );
  }

  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    const word = h[i >> 3];
    out[i] = Number((word >> BigInt((i & 7) * 8)) & 0xffn);
  }
  return out;
}

export function bytesToHex(bytes            )         {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Normalize and hash a Beldex Name System (`.bdx`) name to the 32-byte
 * BLAKE2b-256 hash expected by `beldexd`'s `bns_resolve` RPC method.
 */
export function normalizeBnsName(name        )         {
  const trimmed = name.trim().toLowerCase();
  if (!trimmed) {
    throw new Error("BNS name cannot be empty");
  }
  return trimmed.endsWith(".bdx") ? trimmed : `${trimmed}.bdx`;
}

export function bnsHashNameHex(name        )         {
  const normalized = normalizeBnsName(name);
  return bytesToHex(blake2b(normalized, 32));
}

export function bnsHashNameBase64(name        )         {
  const normalized = normalizeBnsName(name);
  return Buffer.from(blake2b(normalized, 32)).toString("base64");
}
