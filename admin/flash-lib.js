// Pieces the admin page needs to prepare a new adapter in the browser, without any tools on the computer.
//   nvsImage(password)       the board's "factory" storage area holding its own Wi-Fi password
//                            (the same bytes esp_idf_nvs_partition_gen makes for prepare.py)
//   unseal(sealed, key)      opens a published update file (.tdu, core/licence.c fw_seal_*)
//   fwMessage(bin)           what the firmware signature signs (core/licence.c fw_sig_message)
// No network, no DOM: tested with node (admin-web/test-flash-lib.mjs).

// ---------- CRC-32 as NVS uses it: zlib.crc32(data, 0xFFFFFFFF), i.e. register starts at 0 ----------
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
export function crc32(bytes) {
  let c = 0;
  for (const b of bytes) c = CRC_TABLE[(c ^ b) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

// ---------- NVS partition (format version 2), one namespace with one string ----------
export const NVS_OFFSET = 0x9000, NVS_SIZE = 0x6000;  // adapter/firmware/partitions.csv: "nvs"
export function nvsImage(password, namespace = "factory", key = "wifi_pw") {
  const img = new Uint8Array(NVS_SIZE).fill(0xFF), enc = new TextEncoder();
  const value = enc.encode(password + "\0");
  if (value.length > 32 * 124) throw new Error("value too long");
  const u32 = (a, off, v) => { a[off] = v & 255; a[off + 1] = v >>> 8 & 255; a[off + 2] = v >>> 16 & 255; a[off + 3] = v >>> 24 & 255; };
  // page header: state "active", sequence 0, version 2 (0xFE), CRC of bytes 4..27
  u32(img, 0, 0xFFFFFFFE); u32(img, 4, 0); img[8] = 0xFE;
  u32(img, 28, crc32(img.subarray(4, 28)));
  const entries = [];
  const entry = (ns, type, span, keyName, data8) => {
    const e = new Uint8Array(32).fill(0xFF);
    e[0] = ns; e[1] = type; e[2] = span; e[3] = 0xFF;
    e.fill(0, 8, 24); e.set(enc.encode(keyName).subarray(0, 15), 8);
    e.set(data8, 24);
    u32(e, 4, crc32(new Uint8Array([...e.subarray(0, 4), ...e.subarray(8, 32)])));
    return e;
  };
  // namespace "factory" gets index 1
  entries.push(entry(0, 0x01, 1, namespace, [1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]));
  // the string: its header entry (size, CRC of the bytes) and then the bytes over whole entries
  const span = 1 + Math.ceil(value.length / 32), d = new Uint8Array(8).fill(0xFF);
  d[0] = value.length & 255; d[1] = value.length >>> 8; u32(d, 4, crc32(value));
  entries.push(entry(1, 0x21, span, key, d));
  for (let i = 0; i < span - 1; i++) {
    const e = new Uint8Array(32).fill(0xFF);
    e.set(value.subarray(i * 32, i * 32 + 32));
    entries.push(e);
  }
  // entry state bitmap: 2 bits per entry, "written" = 0b10
  entries.forEach((e, i) => {
    img.set(e, 64 + 32 * i);
    const byte = 32 + (i >> 2), shift = (i & 3) * 2;
    img[byte] &= ~(1 << shift);  // 0b11 -> 0b10
  });
  return img;
}

// ---------- XChaCha20 (Monocypher crypto_chacha20_x: HChaCha20 subkey, 64-bit counter) ----------
const rotl = (v, n) => (v << n) | (v >>> (32 - n));
function rounds(x) {
  const q = (a, b, c, d) => {
    x[a] = x[a] + x[b] | 0; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] = x[c] + x[d] | 0; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] = x[a] + x[b] | 0; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] = x[c] + x[d] | 0; x[b] = rotl(x[b] ^ x[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    q(0, 4, 8, 12); q(1, 5, 9, 13); q(2, 6, 10, 14); q(3, 7, 11, 15);
    q(0, 5, 10, 15); q(1, 6, 11, 12); q(2, 7, 8, 13); q(3, 4, 9, 14);
  }
}
const le32 = (b, o) => (b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24) >>> 0;
const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
function hchacha20(key, nonce16) {
  const x = new Uint32Array(16);
  x.set(SIGMA); for (let i = 0; i < 8; i++) x[4 + i] = le32(key, 4 * i); for (let i = 0; i < 4; i++) x[12 + i] = le32(nonce16, 4 * i);
  rounds(x);
  const out = new Uint8Array(32), w = [...x.subarray(0, 4), ...x.subarray(12, 16)];
  w.forEach((v, i) => { out[4 * i] = v & 255; out[4 * i + 1] = v >>> 8 & 255; out[4 * i + 2] = v >>> 16 & 255; out[4 * i + 3] = v >>> 24 & 255; });
  return out;
}
export function xchacha20(key, nonce24, data) {
  const sub = hchacha20(key, nonce24.subarray(0, 16)), n8 = nonce24.subarray(16, 24);
  const out = new Uint8Array(data.length), st = new Uint32Array(16), x = new Uint32Array(16), ks = new Uint8Array(64);
  st.set(SIGMA); for (let i = 0; i < 8; i++) st[4 + i] = le32(sub, 4 * i);
  st[14] = le32(n8, 0); st[15] = le32(n8, 4);
  let ctr = 0;
  for (let off = 0; off < data.length; off += 64, ctr++) {
    st[12] = ctr >>> 0; st[13] = Math.floor(ctr / 0x100000000);
    x.set(st); rounds(x);
    for (let i = 0; i < 16; i++) { const v = x[i] + st[i] >>> 0; ks[4 * i] = v & 255; ks[4 * i + 1] = v >>> 8 & 255; ks[4 * i + 2] = v >>> 16 & 255; ks[4 * i + 3] = v >>> 24 & 255; }
    const n = Math.min(64, data.length - off);
    for (let i = 0; i < n; i++) out[off + i] = data[off + i] ^ ks[i];
  }
  return out;
}

// ---------- update files ----------
// Locked adapters have a sealing key of their own, worked out from the signing key (adapter/release.sh does
// the same): the first 32 bytes of SHA-512("TDLOCKU1" + signing key).
export async function lockedUpdateKey(seed) {
  const m = new Uint8Array(40); m.set(new TextEncoder().encode("TDLOCKU1")); m.set(seed.subarray(0, 32), 8);
  const h = new Uint8Array(await crypto.subtle.digest("SHA-512", m)); m.fill(0);
  return h.slice(0, 32);
}
export const SEAL_MAGIC = "TDFWENC1", SEAL_HEAD = 32;
export function unseal(sealed, key) {
  if (new TextDecoder().decode(sealed.subarray(0, 8)) !== SEAL_MAGIC) throw new Error("not a TrailDoc update file");
  const bin = xchacha20(key, sealed.subarray(8, 32), sealed.subarray(SEAL_HEAD));
  if (bin[0] !== 0xE9) throw new Error("the update key does not open this file");
  return bin;
}
// "DIAGFW1" + SHA-512 of the plain firmware: what the Ed25519 signature in manifest.json signs
export async function fwMessage(bin) {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-512", bin));
  const m = new Uint8Array(71); m.set(new TextEncoder().encode("DIAGFW1")); m.set(h, 7);
  return m;
}
export const b64urlDecode = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));

// ---------- Wi-Fi password, as prepare.py makes it ----------
export const PW_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789";  // no 0/o, 1/l/i: easy to read off a label
export function newPassword(n = 12) {
  const out = [], r = new Uint8Array(64);
  while (out.length < n) {
    crypto.getRandomValues(r);
    for (const b of r) if (b < 248 && out.length < n) out.push(PW_ALPHABET[b % 31]);  // 248 = 8 x 31: no bias
  }
  return out.join("");
}
