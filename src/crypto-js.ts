/**
 * Чистый JS-фолбэк криптографии WPA2.
 * Используется, когда нативный модуль недоступен (запуск через Expo Go).
 * Работает заметно медленнее CommonCrypto, но логика та же.
 */

// ---------- SHA-1 ----------

function sha1Bytes(msg: Uint8Array): Uint8Array {
  const h = new Uint32Array([0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]);
  const ml = msg.length * 8;
  const withPad = new Uint8Array((((msg.length + 8) >> 6) + 1) * 64);
  withPad.set(msg);
  withPad[msg.length] = 0x80;
  const dv = new DataView(withPad.buffer);
  dv.setUint32(withPad.length - 4, ml >>> 0, false);
  dv.setUint32(withPad.length - 8, Math.floor(ml / 4294967296), false);

  const w = new Uint32Array(80);
  for (let off = 0; off < withPad.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 80; i++) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = (x << 1) | (x >>> 31);
    }
    let [a, b, c, d, e] = h;
    for (let i = 0; i < 80; i++) {
      let f: number, k: number;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
      else { f = b ^ c ^ d; k = 0xCA62C1D6; }
      const tmp = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = ((b << 30) | (b >>> 2)) >>> 0; b = a; a = tmp;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0; h[4] = (h[4] + e) >>> 0;
  }

  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 5; i++) odv.setUint32(i * 4, h[i], false);
  return out;
}

function hmacSha1(key: Uint8Array, data: Uint8Array): Uint8Array {
  let k = key;
  if (k.length > 64) k = sha1Bytes(k);
  const pad = new Uint8Array(64);
  pad.set(k);
  const inner = new Uint8Array(64 + data.length);
  const outer = new Uint8Array(64 + 20);
  for (let i = 0; i < 64; i++) {
    inner[i] = pad[i] ^ 0x36;
    outer[i] = pad[i] ^ 0x5c;
  }
  inner.set(data, 64);
  outer.set(sha1Bytes(inner), 64);
  return sha1Bytes(outer);
}

function pbkdf2Sha1(password: Uint8Array, salt: Uint8Array, iterations: number, keyLength: number): Uint8Array {
  const out = new Uint8Array(keyLength);
  const blockCount = Math.ceil(keyLength / 20);
  for (let block = 1; block <= blockCount; block++) {
    const saltBlock = new Uint8Array(salt.length + 4);
    saltBlock.set(salt);
    new DataView(saltBlock.buffer).setUint32(salt.length, block, false);
    let u = hmacSha1(password, saltBlock);
    const acc = u.slice();
    for (let i = 1; i < iterations; i++) {
      u = hmacSha1(password, u);
      for (let j = 0; j < 20; j++) acc[j] ^= u[j];
    }
    const offset = (block - 1) * 20;
    out.set(acc.subarray(0, Math.min(20, keyLength - offset)), offset);
  }
  return out;
}

export function utf8(s: string): Uint8Array {
  const out: number[] = [];
  for (const ch of s) {
    const code = ch.codePointAt(0)!;
    if (code < 0x80) out.push(code);
    else if (code < 0x800) out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    else if (code < 0x10000) out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    else out.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 0x3f), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
  }
  return new Uint8Array(out);
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  return Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
}

/** Проверка кандидата против PMKID (тот же алгоритм, что в нативном модуле). */
export function checkPmkidJs(password: string, ssid: string, pmkidHex: string, bssidHex: string): boolean {
  const pmk = pbkdf2Sha1(utf8(password), utf8(ssid), 4096, 32);
  const bssid = hexToBytes(bssidHex || '000000000000');
  const spa = new Uint8Array([0x02, 0, 0, 0, 0, 1]);
  const input = new Uint8Array(8 + 6 + 6 + 6);
  input.set(utf8('PMK Name'), 0);
  input.set(bssid.subarray(0, 6), 8);
  input.set(spa, 14);
  input.set(bssid.subarray(0, 6), 20);
  const computed = hmacSha1(pmk, input).subarray(0, 16);
  const target = hexToBytes(pmkidHex);
  if (target.length !== 16) return false;
  for (let i = 0; i < 16; i++) if (computed[i] !== target[i]) return false;
  return true;
}
