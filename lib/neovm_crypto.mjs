// Pure Web-Standard JS ESM Neo N3 Cryptography & Binary Protocol Primitives.
// Strict Cloudflare Pages Workers edge purity, zero third-party dependencies.
// Implements FIPS 180-4 SHA-256, ISO/IEC 10118-3 RIPEMD-160, Neo N3 Hash160/Hash256,
// Neo N3 Interop Service Hash, Base58Check (version 0x35), NEF3 (0x3346454E) checksum
// verification, single-sig CheckSig verification script hashing, and Merkle root receipts.

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const SHA256_INIT = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]);

const RMD_ZL = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
  1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13
];

const RMD_ZR = [
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
  6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
  8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11
];

const RMD_SL = [
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
  7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
  11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6
];

const RMD_SR = [
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
  9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
  15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11
];

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map();
for (let i = 0; i < BASE58_ALPHABET.length; i += 1) {
  BASE58_MAP.set(BASE58_ALPHABET[i], i);
}

export const NEO_N3_ADDRESS_VERSION = 0x35;
export const NEO_N3_NEF_MAGIC = 0x3346454e; // Little-endian ASCII "NEF3"
export const NEO_N3_ORACLE_CONTRACT_HASH = "0xfe924b7cfe89ddd271abaf7210a80a7e11178758";
export const NEO_N3_GAS_CONTRACT_HASH = "0xd2a4cff31913016155e38e474a2c06d08be276cf";
export const NEO_N3_NEO_CONTRACT_HASH = "0xef4073a0f2b305a38ec4050e4d3d28bc40ea63f5";

export function utf8ToBytes(str) {
  return UTF8_ENCODER.encode(String(str));
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string") {
    throw new Error("Expected hex string");
  }
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function reverseBytes(bytes) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[i] = bytes[bytes.length - 1 - i];
  }
  return out;
}

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function rotl32(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

export function sha256Bytes(input) {
  const msg = input instanceof Uint8Array ? input : utf8ToBytes(input);
  const bitLen = BigInt(msg.length) * 8n;
  const padLen = (64 - ((msg.length + 9) % 64)) % 64;
  const padded = new Uint8Array(msg.length + 1 + padLen + 8);
  padded.set(msg, 0);
  padded[msg.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  view.setUint32(padded.length - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = SHA256_INIT[0];
  let h1 = SHA256_INIT[1];
  let h2 = SHA256_INIT[2];
  let h3 = SHA256_INIT[3];
  let h4 = SHA256_INIT[4];
  let h5 = SHA256_INIT[5];
  let h6 = SHA256_INIT[6];
  let h7 = SHA256_INIT[7];

  const w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = (rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false);
  ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false);
  ov.setUint32(20, h5, false);
  ov.setUint32(24, h6, false);
  ov.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

function rmdF(j, x, y, z) {
  if (j < 16) return (x ^ y ^ z) >>> 0;
  if (j < 32) return ((x & y) | (~x & z)) >>> 0;
  if (j < 48) return ((x | ~y) ^ z) >>> 0;
  if (j < 64) return ((x & z) | (y & ~z)) >>> 0;
  return (x ^ (y | ~z)) >>> 0;
}

function rmdKL(j) {
  if (j < 16) return 0x00000000;
  if (j < 32) return 0x5a827999;
  if (j < 48) return 0x6ed9eba1;
  if (j < 64) return 0x8f1bbcdc;
  return 0xa953fd4e;
}

function rmdKR(j) {
  if (j < 16) return 0x50a28be6;
  if (j < 32) return 0x5c4dd124;
  if (j < 48) return 0x6d703ef3;
  if (j < 64) return 0x7a6d76e9;
  return 0x00000000;
}

export function ripemd160Bytes(input) {
  const msg = input instanceof Uint8Array ? input : utf8ToBytes(input);
  const bitLen = BigInt(msg.length) * 8n;
  const padLen = (64 - ((msg.length + 9) % 64)) % 64;
  const padded = new Uint8Array(msg.length + 1 + padLen + 8);
  padded.set(msg, 0);
  padded[msg.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Number(bitLen & 0xffffffffn), true);
  view.setUint32(padded.length - 4, Number((bitLen >> 32n) & 0xffffffffn), true);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const x = new Uint32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      x[i] = view.getUint32(off + i * 4, true);
    }

    let al = h0;
    let bl = h1;
    let cl = h2;
    let dl = h3;
    let el = h4;

    let ar = h0;
    let br = h1;
    let cr = h2;
    let dr = h3;
    let er = h4;

    for (let j = 0; j < 80; j += 1) {
      const tl = (rotl32((al + rmdF(j, bl, cl, dl) + x[RMD_ZL[j]] + rmdKL(j)) >>> 0, RMD_SL[j]) + el) >>> 0;
      al = el;
      el = dl;
      dl = rotl32(cl, 10);
      cl = bl;
      bl = tl;

      const tr = (rotl32((ar + rmdF(79 - j, br, cr, dr) + x[RMD_ZR[j]] + rmdKR(j)) >>> 0, RMD_SR[j]) + er) >>> 0;
      ar = er;
      er = dr;
      dr = rotl32(cr, 10);
      cr = br;
      br = tr;
    }

    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0;
    h2 = (h3 + el + ar) >>> 0;
    h3 = (h4 + al + br) >>> 0;
    h4 = (h0 + bl + cr) >>> 0;
    h0 = t;
  }

  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, true);
  ov.setUint32(4, h1, true);
  ov.setUint32(8, h2, true);
  ov.setUint32(12, h3, true);
  ov.setUint32(16, h4, true);
  return out;
}

export function ripemd160Hex(input) {
  return bytesToHex(ripemd160Bytes(input));
}

export function hash256Bytes(input) {
  return sha256Bytes(sha256Bytes(input));
}

export function hash256Hex(input) {
  return bytesToHex(hash256Bytes(input));
}

export function hash160Bytes(input) {
  return ripemd160Bytes(sha256Bytes(input));
}

export function hash160Hex(input) {
  return bytesToHex(hash160Bytes(input));
}

export function computeInteropHashHex(serviceName) {
  const digest = sha256Bytes(utf8ToBytes(serviceName));
  return bytesToHex(digest.slice(0, 4));
}

export function buildSingleSigVerificationScript(compressedPubkeyHex) {
  const pk = hexToBytes(compressedPubkeyHex);
  if (pk.length !== 33 || (pk[0] !== 0x02 && pk[0] !== 0x03)) {
    throw new Error("Expected 33-byte compressed EC public key (0x02 or 0x03 prefix)");
  }
  const syscall = sha256Bytes(utf8ToBytes("System.Crypto.CheckSig")).slice(0, 4);
  return concatBytes(new Uint8Array([0x0c, 0x21]), pk, new Uint8Array([0x41]), syscall);
}

export function formatUInt160FromScriptHashLE(leBytes) {
  if (!(leBytes instanceof Uint8Array) || leBytes.length !== 20) {
    throw new Error("Expected 20-byte script hash");
  }
  return "0x" + bytesToHex(reverseBytes(leBytes));
}

export function parseUInt160ToScriptHashLE(uint160Hex) {
  if (typeof uint160Hex !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(uint160Hex)) {
    throw new Error("Expected 0x-prefixed 40-hex-char UInt160");
  }
  return reverseBytes(hexToBytes(uint160Hex));
}

export function base58Encode(bytes) {
  if (bytes.length === 0) return "";
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;
  let num = 0n;
  for (let i = 0; i < bytes.length; i += 1) {
    num = (num << 8n) | BigInt(bytes[i]);
  }
  const chars = [];
  while (num > 0n) {
    const rem = Number(num % 58n);
    chars.push(BASE58_ALPHABET[rem]);
    num /= 58n;
  }
  for (let i = 0; i < zeros; i += 1) chars.push("1");
  return chars.reverse().join("");
}

export function base58Decode(str) {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("Empty Base58 input");
  }
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros += 1;
  let num = 0n;
  for (let i = 0; i < str.length; i += 1) {
    const val = BASE58_MAP.get(str[i]);
    if (val === undefined) {
      throw new Error(`Invalid Base58 character at index ${i}`);
    }
    num = num * 58n + BigInt(val);
  }
  const tail = [];
  while (num > 0n) {
    tail.push(Number(num & 0xffn));
    num >>= 8n;
  }
  tail.reverse();
  const out = new Uint8Array(zeros + tail.length);
  for (let i = 0; i < tail.length; i += 1) {
    out[zeros + i] = tail[i];
  }
  return out;
}

export function scriptHashLEToNeoAddress(scriptHashLE, version = NEO_N3_ADDRESS_VERSION) {
  if (!(scriptHashLE instanceof Uint8Array) || scriptHashLE.length !== 20) {
    throw new Error("Expected 20-byte little-endian script hash");
  }
  const payload = concatBytes(new Uint8Array([version & 0xff]), scriptHashLE);
  const checksum = hash256Bytes(payload).slice(0, 4);
  return base58Encode(concatBytes(payload, checksum));
}

export function decodeNeoAddress(address) {
  const result = {
    valid: false,
    address: String(address || ""),
    version: null,
    script_hash_le: null,
    script_hash_uint160: null,
    checksum_valid: false,
    error: null
  };
  if (typeof address !== "string" || address.length < 26 || address.length > 36) {
    result.error = "INVALID_LENGTH";
    return result;
  }
  let raw;
  try {
    raw = base58Decode(address);
  } catch (err) {
    result.error = `BASE58_ERROR:${err.message}`;
    return result;
  }
  if (raw.length !== 25) {
    result.error = `INVALID_DECODED_BYTES:${raw.length}`;
    return result;
  }
  const payload = raw.slice(0, 21);
  const gotCsum = raw.slice(21, 25);
  const expCsum = hash256Bytes(payload).slice(0, 4);
  let csumOk = true;
  for (let i = 0; i < 4; i += 1) {
    if (gotCsum[i] !== expCsum[i]) csumOk = false;
  }
  const version = payload[0];
  const shLE = payload.slice(1, 21);
  result.version = version;
  result.checksum_valid = csumOk;
  result.script_hash_le = bytesToHex(shLE);
  result.script_hash_uint160 = formatUInt160FromScriptHashLE(shLE);
  if (!csumOk) {
    result.error = "CHECKSUM_MISMATCH";
    return result;
  }
  if (version !== NEO_N3_ADDRESS_VERSION) {
    result.error = `UNEXPECTED_VERSION:0x${version.toString(16).padStart(2, "0")}`;
    return result;
  }
  result.valid = true;
  return result;
}

function readVarInt(bytes, offset) {
  if (offset >= bytes.length) {
    throw new Error("VARINT_EOF");
  }
  const fb = bytes[offset];
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (fb < 0xfd) return { value: fb, next: offset + 1 };
  if (fb === 0xfd) {
    if (offset + 3 > bytes.length) throw new Error("VARINT_16_EOF");
    return { value: dv.getUint16(offset + 1, true), next: offset + 3 };
  }
  if (fb === 0xfe) {
    if (offset + 5 > bytes.length) throw new Error("VARINT_32_EOF");
    return { value: dv.getUint32(offset + 1, true), next: offset + 5 };
  }
  throw new Error("VARINT_64_UNSUPPORTED_IN_NEF");
}

function writeVarInt(n) {
  if (n < 0xfd) return new Uint8Array([n]);
  if (n <= 0xffff) {
    const b = new Uint8Array(3);
    b[0] = 0xfd;
    new DataView(b.buffer).setUint16(1, n, true);
    return b;
  }
  const b = new Uint8Array(5);
  b[0] = 0xfe;
  new DataView(b.buffer).setUint32(1, n, true);
  return b;
}

export function buildNef3ContainerHex({ compiler = "neovmguard-fixture-1.0.0", source = "", methodTokens = [], scriptHex }) {
  const magicBytes = new Uint8Array(4);
  new DataView(magicBytes.buffer).setUint32(0, NEO_N3_NEF_MAGIC, true);

  const compBytes = new Uint8Array(64);
  const compRaw = utf8ToBytes(compiler);
  compBytes.set(compRaw.slice(0, 64), 0);

  const srcRaw = utf8ToBytes(source);
  const srcLen = writeVarInt(srcRaw.length);
  const reserve1 = new Uint8Array([0x00]);
  const tokLen = writeVarInt(methodTokens.length);

  const tokParts = [];
  for (const tok of methodTokens) {
    const h = parseUInt160ToScriptHashLE(tok.hash);
    const mRaw = utf8ToBytes(tok.method);
    const mLen = writeVarInt(mRaw.length);
    const pc = new Uint8Array(2);
    new DataView(pc.buffer).setUint16(0, tok.parameters_count || 0, true);
    const hr = new Uint8Array([tok.has_return_value ? 1 : 0]);
    const cf = new Uint8Array([tok.call_flags & 0xff]);
    tokParts.push(concatBytes(h, mLen, mRaw, pc, hr, cf));
  }

  const reserve2 = new Uint8Array([0x00, 0x00]);
  const scriptBytes = hexToBytes(scriptHex);
  const scriptLen = writeVarInt(scriptBytes.length);

  const body = concatBytes(
    magicBytes,
    compBytes,
    srcLen,
    srcRaw,
    reserve1,
    tokLen,
    ...tokParts,
    reserve2,
    scriptLen,
    scriptBytes
  );
  const checksum = hash256Bytes(body).slice(0, 4);
  return bytesToHex(concatBytes(body, checksum));
}

export function verifyNef3ContainerHex(nefHex) {
  const out = {
    valid: false,
    magic_hex: null,
    compiler: null,
    source: null,
    method_token_count: 0,
    script_bytes: 0,
    script_hash_uint160: null,
    checksum_valid: false,
    error: null
  };
  let raw;
  try {
    raw = hexToBytes(nefHex);
  } catch (err) {
    out.error = `INVALID_HEX:${err.message}`;
    return out;
  }
  // Minimum NEF3: 4 (magic) + 64 (compiler) + 1 (srcLen) + 1 (res1) + 1 (tokLen) + 2 (res2) + 1 (scriptLen) + 1 (script>=1) + 4 (checksum) = 79 bytes
  if (raw.length < 79) {
    out.error = `NEF_TOO_SHORT:${raw.length}`;
    return out;
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const magic = dv.getUint32(0, true);
  out.magic_hex = "0x" + magic.toString(16).padStart(8, "0");
  if (magic !== NEO_N3_NEF_MAGIC) {
    out.error = `INVALID_NEF_MAGIC:${out.magic_hex}`;
    return out;
  }

  const body = raw.slice(0, raw.length - 4);
  const gotCsum = raw.slice(raw.length - 4);
  const expCsum = hash256Bytes(body).slice(0, 4);
  let csumOk = true;
  for (let i = 0; i < 4; i += 1) {
    if (gotCsum[i] !== expCsum[i]) csumOk = false;
  }
  out.checksum_valid = csumOk;

  let compEnd = 68;
  while (compEnd > 4 && raw[compEnd - 1] === 0) compEnd -= 1;
  out.compiler = UTF8_DECODER.decode(raw.slice(4, compEnd));

  try {
    let off = 68;
    const srcInfo = readVarInt(body, off);
    off = srcInfo.next;
    if (srcInfo.value > 256 || off + srcInfo.value > body.length) {
      out.error = "INVALID_SOURCE_LENGTH";
      return out;
    }
    out.source = UTF8_DECODER.decode(body.slice(off, off + srcInfo.value));
    off += srcInfo.value;

    if (off >= body.length || body[off] !== 0x00) {
      out.error = "NONZERO_RESERVE_BYTE_1";
      return out;
    }
    off += 1;

    const tokInfo = readVarInt(body, off);
    off = tokInfo.next;
    if (tokInfo.value > 128) {
      out.error = "EXCESSIVE_METHOD_TOKENS";
      return out;
    }
    out.method_token_count = tokInfo.value;
    for (let i = 0; i < tokInfo.value; i += 1) {
      if (off + 20 > body.length) {
        out.error = "TRUNCATED_METHOD_TOKEN_HASH";
        return out;
      }
      off += 20;
      const mInfo = readVarInt(body, off);
      off = mInfo.next;
      if (mInfo.value > 32 || off + mInfo.value + 4 > body.length) {
        out.error = "TRUNCATED_METHOD_TOKEN_BODY";
        return out;
      }
      off += mInfo.value + 4;
    }

    if (off + 2 > body.length || body[off] !== 0x00 || body[off + 1] !== 0x00) {
      out.error = "NONZERO_RESERVE_USHORT_2";
      return out;
    }
    off += 2;

    const scInfo = readVarInt(body, off);
    off = scInfo.next;
    if (scInfo.value <= 0 || off + scInfo.value !== body.length) {
      out.error = "INVALID_OR_EMPTY_SCRIPT_LENGTH";
      return out;
    }
    const scriptBytes = body.slice(off, off + scInfo.value);
    out.script_bytes = scriptBytes.length;
    out.script_hash_uint160 = formatUInt160FromScriptHashLE(hash160Bytes(scriptBytes));
  } catch (err) {
    out.error = `PARSE_ERROR:${err.message}`;
    return out;
  }

  if (!csumOk) {
    out.error = "NEF_CHECKSUM_MISMATCH";
    return out;
  }
  out.valid = true;
  return out;
}

export function canonicalJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) throw new Error("Non-finite number in canonicalJson");
    return JSON.stringify(value);
  }
  if (t === "bigint") return JSON.stringify(value.toString());
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      parts.push(JSON.stringify(k) + ":" + canonicalJson(value[k]));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`Unsupported type in canonicalJson: ${t}`);
}

export function merkleRootFromCanonicalItems(items) {
  if (!Array.isArray(items) || items.length === 0) {
    return sha256Hex(new Uint8Array([0x00]));
  }
  let level = items.map((item) => {
    const payload = utf8ToBytes(typeof item === "string" ? item : canonicalJson(item));
    return sha256Bytes(concatBytes(new Uint8Array([0x00]), payload));
  });
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(sha256Bytes(concatBytes(new Uint8Array([0x01]), left, right)));
    }
    level = next;
  }
  return bytesToHex(level[0]);
}
