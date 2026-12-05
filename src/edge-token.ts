/**
 * The Sec-MS-GEC token that Microsoft Edge's online "read aloud" service
 * wants with every request, ported from the edge-tts Python project
 * (src/edge_tts/drm.py, version 7.4, token format "2"). It is derived from
 * the time, rounded down to 5 minutes, so it is worked out once per 5 minutes.
 *
 * The token is "<CS64 digest, 16 hex>-<SHA-256 digest, 64 hex>". The SHA-256
 * is of a secret prefix (whose state the constants below hold) followed by
 * the time and the client token; the CS64 is a keyed checksum on top of it.
 * The arithmetic is 32-bit, done with Numbers: `>>> 0` keeps the low 32 bits
 * and `Math.imul` multiplies modulo 2^32, as Python's `& 0xFFFFFFFF` does.
 */

export const TRUSTED_CLIENT_TOKEN = '6A5AA1D4EAFF4E9FB37E23D68491D6F4';

/** Seconds between 1601-01-01 (Windows file time) and 1970-01-01. */
const WIN_EPOCH = 11644473600;

const SHA256_INITIAL = [
  0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const SHA256_STATE = [
  0xFD9FBEA2, 0x91243CE7, 0xBE499094, 0xCD2E1E0A, 0x6C006F49, 0x04BD35AB, 0xFEB0A7E4, 0x03EFFBD2,
];
const SHA256_SCHEDULE = [
  0xEB24BF9E, 0x1558691F, 0xA0C09EE2, 0x0CFA32BA, 0xA622EE8C, 0xD1DD9491, 0xC0DD25A0,
  0xF9E70AB6, 0xF0C31573, 0x7058CE4E, 0x7188E606, 0x00E5AB33, 0xD258B060, 0x72766564,
];
const K = [
  0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
  0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
  0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
  0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
  0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
  0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
  0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
  0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
];
const SHA256_ADJUSTMENT = 0xC9DC06A7;
/** The round constants of the first block, which has its own 15th. */
const K_FIRST_BLOCK = [...K.slice(0, 14), SHA256_ADJUSTMENT, ...K.slice(15)];
const SIGMA0_ADJUSTMENT = 0x059C0B80;
const SIGMA1_ADJUSTMENT = 0x000B92C0;

const CS64_COEFFICIENTS: [number, number][] = [
  [0xE82E91B1, 0xB32700D0], [0x44DE24C6, 0x88DFF51D], [0x3BEB65BC, 0x29514038],
  [0xC89C5933, 0xB328CBDF], [0x8D1EC211, 0xD405B4D5], [0x314EF5D5, 0x26E55F3C],
  [0xE92491B1, 0x607801C6], [0xF0A5B9D5, 0x82B2C1FB], [0x06064CF3, 0xFA51A3DA],
  [0xDA79FA60, 0x207CC464], [0xBED20560, 0x3C3C74F3], [0x89F9C9F8, 0xD2D14B61],
  [0x35FA38C6, 0xBB04A2C1], [0xCB49E3C6, 0xC5626167],
];
const CS64_FACTOR = 0x82893933;
const CS64_ADJUSTMENT0 = 0xF2F90B1A;
const CS64_ADJUSTMENT1 = 0x0B1A0000;

const u32 = (x: number): number => x >>> 0;
const mul = (a: number, b: number): number => Math.imul(a, b) >>> 0;
const rotr = (x: number, n: number): number => ((x >>> n) | (x << (32 - n))) >>> 0;
const rol16 = (x: number): number => ((x << 16) | (x >>> 16)) >>> 0;
const sigma0 = (x: number): number => u32(rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3));
const sigma1 = (x: number): number => u32(rotr(x, 17) ^ rotr(x, 19) ^ (x >>> 10));

/** SHA-256 rounds from `firstRound` (14 resumes inside the first block). */
function rounds(state: number[], w: number[], firstRound = 0): number[] {
  const k = firstRound === 14 ? K_FIRST_BLOCK : K;
  let [a, b, c, d, e, f, g, h] = state;
  for (let i = firstRound; i < 64; i++) {
    const t1 = h + u32(rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + u32(g ^ (e & (f ^ g))) + k[i] + w[i];
    const t2 = u32(rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + u32((a & b) | (c & (a | b)));
    h = g; g = f; f = e; e = u32(d + t1);
    d = c; c = b; b = a; a = u32(t1 + t2);
  }
  return [a, b, c, d, e, f, g, h];
}

function expand(w: number[], firstWord = 16): void {
  for (let i = firstWord; i < 64; i++) w.push(u32(sigma1(w[i - 2]) + w[i - 7] + sigma0(w[i - 15]) + w[i - 16]));
}

/** The hash state after the secret prefix and the first 7 bytes of `data`. */
function initialState(data: Uint8Array): number[] {
  const w: number[] = new Array<number>(14).fill(0);
  w.push((data[0] << 16) | (data[1] << 8) | data[2]);
  w.push(u32((data[3] << 24) | (data[4] << 16) | (data[5] << 8) | data[6]));
  for (let i = 16; i < 30; i++) {
    let value = SHA256_SCHEDULE[i - 16];
    if (i - 2 >= 14) value += i === 16 ? u32(sigma1(w[i - 2]) ^ SIGMA1_ADJUSTMENT) : sigma1(w[i - 2]);
    if (i - 7 >= 14) value += w[i - 7];
    if (i - 15 >= 14) value += i === 29 ? u32(sigma0(w[i - 15]) ^ SIGMA0_ADJUSTMENT) : sigma0(w[i - 15]);
    w.push(u32(value));
  }
  w.push(u32(sigma1(w[28]) + w[23] + sigma0(w[15]) + w[14] + SHA256_ADJUSTMENT - K[14]));
  expand(w, 31);
  const working = rounds(SHA256_STATE, w, 14);
  return SHA256_INITIAL.map((x, i) => u32(x + working[i]));
}

function sha256Digest(data: Uint8Array): Uint8Array {
  if (data.length < 7) throw new Error('The token salt must have at least seven bytes.');
  const length = 57 + data.length;
  const zeros = (((55 - length) % 64) + 64) % 64;
  const padded = new Uint8Array(data.length - 7 + 1 + zeros + 8);
  padded.set(data.subarray(7));
  padded[data.length - 7] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(padded.length - 8, BigInt(length * 8));
  let state = initialState(data);
  for (let offset = 0; offset < padded.length; offset += 64) {
    const w: number[] = [];
    for (let i = 0; i < 16; i++) w.push(view.getUint32(offset + i * 4));
    expand(w);
    const working = rounds(state, w);
    state = state.map((x, i) => u32(x + working[i]));
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  state.forEach((x, i) => outView.setUint32(i * 4, x));
  return out;
}

/** Little-endian 32-bit words, zero padded to an even number of words. */
function wordsLe4Even(data: Uint8Array): number[] {
  const padded = new Uint8Array(Math.ceil(data.length / 4) * 4);
  padded.set(data);
  const view = new DataView(padded.buffer);
  const words: number[] = [];
  for (let i = 0; i < padded.length; i += 4) words.push(view.getUint32(i, true));
  if (words.length % 2) words.push(0);
  return words;
}

function cs64Digest(data: Uint8Array, digest: Uint8Array): [number, number] {
  const dv = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  const keyA = u32(dv.getUint32(0, true) | 1);
  const keyB = u32(dv.getUint32(4, true) | 1);
  const factors = [mul(keyA, CS64_FACTOR), mul(keyB, CS64_FACTOR)];
  const terms = CS64_COEFFICIENTS.map(([coefficient], i) => mul(coefficient, factors[i % 2]));
  const offsets = CS64_COEFFICIENTS.map(([, offset]) => offset);
  const prefixed = new Uint8Array(data.length + 1);
  prefixed.set(data, 1);
  wordsLe4Even(prefixed).forEach((word, i) => {
    let term = mul(word, i % 2 === 0 ? keyA : keyB);
    let offset = mul(rol16(word), i % 2 === 0 ? 0xEF0569FB : 0xC31713DB);
    if (i === 0) {
      term += mul(CS64_ADJUSTMENT0, factors[0]);
      offset += CS64_ADJUSTMENT1;
    }
    terms.push(u32(term));
    offsets.push(u32(offset));
  });
  let swapAcc = 0;
  let swapLast = 0;
  let state = 0;
  let acc = 0;
  for (let i = 0; i < terms.length; i += 2) {
    const x = terms[i];
    const y = terms[i + 1];
    let t = rol16(u32(offsets[i] + x));
    let q = mul(t, 0x76F50F34);
    swapAcc += u32(mul(rol16(q), 0xC3EFEA97) + q);
    t = rol16(u32(offsets[i + 1] + y));
    q = mul(t, 0x1881CE3C);
    swapLast = u32(mul(rol16(q), 0x35BD1EC9) + q);
    swapAcc = u32(swapAcc + swapLast);

    state = u32(mul(state, keyA) + x);
    state = mul(rol16(state), 0xCF98B111);
    state = mul(rol16(state), 0x87085B9F);
    state = mul(rol16(state), 0x12CEB96D);
    state = mul(rol16(state), 0x257E1D83);
    acc += state;
    t = u32(mul(state, keyB) + y);
    t = mul(rol16(t), 0xA27416F5);
    t = mul(rol16(t), 0xD38396FF);
    state = mul(rol16(mul(rol16(t), 0x7C932B89)), 0xBFA49F69);
    acc = u32(acc + state);
  }
  return [u32(swapLast ^ state), u32(swapAcc ^ acc)];
}

const hex = (bytes: Uint8Array): string => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();

let cached: { ticks: string; token: string } | null = null;

/** The Sec-MS-GEC token for a time given in seconds since 1970 (UTC). */
export function secMsGec(unixSeconds: number): string {
  let seconds = Math.floor(unixSeconds) + WIN_EPOCH;
  seconds -= seconds % 300;
  const ticks = (BigInt(seconds) * 10000000n).toString();   // 100-nanosecond units
  if (cached && cached.ticks === ticks) return cached.token;
  const data = new TextEncoder().encode(ticks + TRUSTED_CLIENT_TOKEN);
  const digest = sha256Digest(data);
  const [first, second] = cs64Digest(data, digest);
  const cs64 = new Uint8Array(8);
  const view = new DataView(cs64.buffer);
  view.setUint32(0, first, true);
  view.setUint32(4, second, true);
  const token = `${hex(cs64)}-${hex(digest)}`;
  cached = { ticks, token };
  return token;
}
