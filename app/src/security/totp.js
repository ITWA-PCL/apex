/**
 * APEX (apex.windowasia.com) - Zero-Dependency RFC 6238 TOTP & ISO/IEC 18004 QR SVG Module
 * Uses only Node.js built-in `crypto`.
 * Provides Base32 (RFC 4648), AES-256-GCM secret encryption at rest,
 * RFC 6238 HMAC-SHA1 TOTP with replay protection, and pure-JS QR Code SVG generation.
 */
const crypto = require('crypto');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function getTotpEncryptionKey() {
  const master = process.env.APP_MASTER_KEY || 'apex_windowasia_iso27001_master_key_2026';
  return crypto.createHash('sha256').update(`totp:${master}`).digest();
}

function base32Encode(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf || []);
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(str) {
  const clean = String(str || '')
    .toUpperCase()
    .replace(/[\s\-=]+/g, '');
  if (!clean) return Buffer.alloc(0);
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) {
      throw new Error('Invalid Base32 character in TOTP secret');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function generateTotpSecret(byteLength = 20) {
  return base32Encode(crypto.randomBytes(byteLength));
}

function formatManualSecret(secret) {
  const clean = String(secret || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  return clean.replace(/(.{4})/g, '$1 ').trim();
}

function encryptTotpSecret(plainSecret) {
  const clean = String(plainSecret || '').trim().toUpperCase();
  if (!clean) return '';
  const key = getTotpEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(clean, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `aes256gcm$${iv.toString('hex')}$${tag.toString('hex')}$${encrypted.toString('hex')}`;
}

function decryptTotpSecret(encValue) {
  if (!encValue || typeof encValue !== 'string') return '';
  const parts = encValue.split('$');
  if (parts.length !== 4 || parts[0] !== 'aes256gcm') return '';
  const [, ivHex, tagHex, ctHex] = parts;
  const key = getTotpEncryptionKey();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(ctHex, 'hex')),
    decipher.final()
  ]);
  return plain.toString('utf8');
}

function computeTotpAtCounter(secretBuf, counter, digits = 6) {
  const counterBuf = Buffer.alloc(8);
  const high = Math.floor(counter / 0x100000000);
  const low = counter >>> 0;
  counterBuf.writeUInt32BE(high, 0);
  counterBuf.writeUInt32BE(low, 4);

  const hmac = crypto.createHmac('sha1', secretBuf).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const mod = 10 ** digits;
  return String(binCode % mod).padStart(digits, '0');
}

function generateTotpCode(secretBase32, { timeMs = Date.now(), step = 30, digits = 6 } = {}) {
  const secretBuf = base32Decode(secretBase32);
  if (!secretBuf.length) throw new Error('Empty TOTP secret');
  const counter = Math.floor(Number(timeMs) / 1000 / step);
  return computeTotpAtCounter(secretBuf, counter, digits);
}

function verifyTotpCode(
  secretBase32,
  inputCode,
  { timeMs = Date.now(), step = 30, digits = 6, window = 1, lastUsedStep = null } = {}
) {
  const cleanCode = String(inputCode || '').replace(/[\s\-]+/g, '');
  if (!new RegExp(`^\\d{${digits}}$`).test(cleanCode)) {
    return { ok: false, reason: 'invalid_format', matchedStep: null };
  }
  let secretBuf;
  try {
    secretBuf = base32Decode(secretBase32);
  } catch (_) {
    return { ok: false, reason: 'invalid_secret', matchedStep: null };
  }
  if (!secretBuf.length) {
    return { ok: false, reason: 'invalid_secret', matchedStep: null };
  }

  const currentCounter = Math.floor(Number(timeMs) / 1000 / step);
  const inputBuf = Buffer.from(cleanCode, 'utf8');
  let matchedCounter = null;

  for (let delta = -window; delta <= window; delta++) {
    const c = currentCounter + delta;
    if (c < 0) continue;
    const candidate = computeTotpAtCounter(secretBuf, c, digits);
    const candBuf = Buffer.from(candidate, 'utf8');
    if (candBuf.length === inputBuf.length && crypto.timingSafeEqual(candBuf, inputBuf)) {
      matchedCounter = c;
      break;
    }
  }

  if (matchedCounter === null) {
    return { ok: false, reason: 'invalid_otp', matchedStep: null };
  }

  if (
    lastUsedStep !== null &&
    lastUsedStep !== undefined &&
    Number.isFinite(Number(lastUsedStep)) &&
    matchedCounter <= Number(lastUsedStep)
  ) {
    return { ok: false, reason: 'totp_code_replayed', matchedStep: matchedCounter };
  }

  return { ok: true, reason: 'ok', matchedStep: matchedCounter };
}

function buildOtpAuthUri({ issuer = 'APEX Window Asia', accountName, secretBase32 }) {
  const cleanIssuer = String(issuer || 'APEX Window Asia').trim();
  const cleanAcc = String(accountName || 'user').trim();
  const cleanSecret = String(secretBase32 || '').trim().toUpperCase().replace(/[^A-Z2-7]/g, '');
  const label = `${encodeURIComponent(cleanIssuer)}:${encodeURIComponent(cleanAcc)}`;
  const query = [
    `secret=${encodeURIComponent(cleanSecret)}`,
    `issuer=${encodeURIComponent(cleanIssuer)}`,
    'algorithm=SHA1',
    'digits=6',
    'period=30'
  ].join('&');
  return `otpauth://totp/${label}?${query}`;
}

// ============================================================================
// Pure-JS ISO/IEC 18004 QR Code Generator (Byte Mode, EC Level L, Versions 1-10)
// ============================================================================

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(function initGaloisField() {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function getRsGeneratorPoly(ecCount) {
  let poly = [1];
  for (let i = 0; i < ecCount; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function computeRsEcBytes(dataBytes, ecCount) {
  const gen = getRsGeneratorPoly(ecCount);
  const work = new Array(dataBytes.length + ecCount).fill(0);
  for (let i = 0; i < dataBytes.length; i++) work[i] = dataBytes[i];
  for (let i = 0; i < dataBytes.length; i++) {
    const coef = work[i];
    if (coef !== 0) {
      for (let j = 0; j < gen.length; j++) {
        work[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return work.slice(dataBytes.length);
}

// Version 1..10 Error Correction Level L specs:
// [version, totalDataCodewords, ecPerBlock, [[blocks, dataPerBlock], ...], alignmentCenters, remainderBits]
const QR_LEVEL_L_SPECS = [
  null,
  [1, 19, 7, [[1, 19]], [], 0],
  [2, 34, 10, [[1, 34]], [6, 18], 7],
  [3, 55, 15, [[1, 55]], [6, 22], 7],
  [4, 80, 20, [[1, 80]], [6, 26], 7],
  [5, 108, 26, [[1, 108]], [6, 30], 7],
  [6, 136, 18, [[2, 68]], [6, 34], 7],
  [7, 156, 20, [[2, 78]], [6, 22, 38], 0],
  [8, 194, 24, [[2, 97]], [6, 24, 42], 0],
  [9, 232, 30, [[2, 116]], [6, 26, 46], 0],
  [10, 274, 18, [[2, 68], [2, 69]], [6, 28, 50], 0]
];

function selectQrVersion(byteLen) {
  for (let v = 1; v <= 10; v++) {
    const totalData = QR_LEVEL_L_SPECS[v][1];
    const lenBits = v <= 9 ? 8 : 16;
    const maxBytes = Math.floor((totalData * 8 - 4 - lenBits) / 8);
    if (byteLen <= maxBytes) return v;
  }
  throw new Error('QR payload exceeds supported Version 10 capacity');
}

function encodeQrCodewords(utf8Bytes, version) {
  const [, totalData, ecPerBlock, groups] = QR_LEVEL_L_SPECS[version];
  const lenBits = version <= 9 ? 8 : 16;
  const bits = [];
  const pushBits = (val, count) => {
    for (let i = count - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  };

  // Byte mode indicator (0100) + length + payload bytes
  pushBits(0b0100, 4);
  pushBits(utf8Bytes.length, lenBits);
  for (let i = 0; i < utf8Bytes.length; i++) {
    pushBits(utf8Bytes[i], 8);
  }

  const maxBits = totalData * 8;
  const termBits = Math.min(4, maxBits - bits.length);
  pushBits(0, termBits);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataBytes = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    dataBytes.push(b);
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (dataBytes.length < totalData) {
    dataBytes.push(padBytes[padIdx % 2]);
    padIdx++;
  }

  // Split into blocks and compute RS EC
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (const [blockCount, dataLen] of groups) {
    for (let b = 0; b < blockCount; b++) {
      const slice = dataBytes.slice(offset, offset + dataLen);
      offset += dataLen;
      dataBlocks.push(slice);
      ecBlocks.push(computeRsEcBytes(slice, ecPerBlock));
    }
  }

  // Interleave data codewords, then EC codewords
  const out = [];
  const maxDataBlockLen = Math.max(...dataBlocks.map(b => b.length));
  for (let i = 0; i < maxDataBlockLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out.push(blk[i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const blk of ecBlocks) {
      if (i < blk.length) out.push(blk[i]);
    }
  }
  return out;
}

function computeFormatInfoBits(maskPattern) {
  // Error Correction Level L = 01
  const data = (0b01 << 3) | (maskPattern & 0x7);
  let rem = data << 10;
  const gen = 0x537;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) {
      rem ^= gen << (i - 10);
    }
  }
  const raw = ((data << 10) | rem) ^ 0x5412;
  return raw;
}

function computeVersionInfoBits(version) {
  let rem = version << 12;
  const gen = 0x1f25;
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) {
      rem ^= gen << (i - 12);
    }
  }
  return (version << 12) | rem;
}

function applyMaskRule(maskPattern, r, c) {
  switch (maskPattern) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function evaluateQrPenalty(matrix) {
  const n = matrix.length;
  let penalty = 0;

  // Rule 1: 5+ consecutive same-colored modules in row or column
  for (let r = 0; r < n; r++) {
    let runColor = matrix[r][0];
    let runLen = 1;
    for (let c = 1; c < n; c++) {
      if (matrix[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = matrix[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < n; c++) {
    let runColor = matrix[0][c];
    let runLen = 1;
    for (let r = 1; r < n; r++) {
      if (matrix[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = matrix[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 blocks of same color
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = matrix[r][c];
      if (v === matrix[r][c + 1] && v === matrix[r + 1][c] && v === matrix[r + 1][c + 1]) {
        penalty += 3;
      }
    }
  }

  // Rule 3: 1:1:3:1:1 finder-like patterns with 4 light modules on either side
  const p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
  const p2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
  for (let r = 0; r < n; r++) {
    for (let c = 0; c <= n - 11; c++) {
      let m1 = true;
      let m2 = true;
      for (let k = 0; k < 11; k++) {
        if (matrix[r][c + k] !== p1[k]) m1 = false;
        if (matrix[r][c + k] !== p2[k]) m2 = false;
      }
      if (m1) penalty += 40;
      if (m2) penalty += 40;
    }
  }
  for (let c = 0; c < n; c++) {
    for (let r = 0; r <= n - 11; r++) {
      let m1 = true;
      let m2 = true;
      for (let k = 0; k < 11; k++) {
        if (matrix[r + k][c] !== p1[k]) m1 = false;
        if (matrix[r + k][c] !== p2[k]) m2 = false;
      }
      if (m1) penalty += 40;
      if (m2) penalty += 40;
    }
  }

  // Rule 4: Dark module ratio deviation from 50%
  let dark = 0;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (matrix[r][c]) dark++;
    }
  }
  const pct = (dark * 100) / (n * n);
  const prev5 = Math.floor(pct / 5) * 5;
  const next5 = Math.ceil(pct / 5) * 5;
  penalty += Math.min(Math.abs(prev5 - 50) / 5, Math.abs(next5 - 50) / 5) * 10;

  return penalty;
}

function generateQrMatrix(text) {
  const utf8Bytes = Buffer.from(String(text || ''), 'utf8');
  const version = selectQrVersion(utf8Bytes.length);
  const size = version * 4 + 17;
  const [, , , , alignCenters, remainderBits] = QR_LEVEL_L_SPECS[version];
  const codewords = encodeQrCodewords(utf8Bytes, version);

  const bitStream = [];
  for (const cw of codewords) {
    for (let b = 7; b >= 0; b--) bitStream.push((cw >>> b) & 1);
  }
  for (let i = 0; i < remainderBits; i++) bitStream.push(0);

  const modules = Array.from({ length: size }, () => new Array(size).fill(0));
  const isFunc = Array.from({ length: size }, () => new Array(size).fill(false));

  function setFunc(r, c, dark) {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      modules[r][c] = dark ? 1 : 0;
      isFunc[r][c] = true;
    }
  }

  function placeFinder(topR, leftC) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = topR + dr;
        const c = leftC + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r, c, inOuter && (onBorder || inCenter));
      }
    }
  }

  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  // Alignment patterns
  for (const rCenter of alignCenters) {
    for (const cCenter of alignCenters) {
      const overlapsTopLeft = rCenter <= 8 && cCenter <= 8;
      const overlapsTopRight = rCenter <= 8 && cCenter >= size - 9;
      const overlapsBottomLeft = rCenter >= size - 9 && cCenter <= 8;
      if (overlapsTopLeft || overlapsTopRight || overlapsBottomLeft) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const isDark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          setFunc(rCenter + dr, cCenter + dc, isDark);
        }
      }
    }
  }

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    const dark = i % 2 === 0;
    if (!isFunc[6][i]) setFunc(6, i, dark);
    if (!isFunc[i][6]) setFunc(i, 6, dark);
  }

  // Dark module
  setFunc(size - 8, 8, true);

  // Reserve format info cells
  for (let i = 0; i <= 8; i++) {
    if (!isFunc[8][i]) setFunc(8, i, false);
    if (!isFunc[i][8]) setFunc(i, 8, false);
  }
  for (let i = size - 8; i < size; i++) {
    if (!isFunc[8][i]) setFunc(8, i, false);
    if (i >= size - 7 && !isFunc[i][8]) setFunc(i, 8, false);
  }

  // Version info for versions >= 7
  if (version >= 7) {
    const verBits = computeVersionInfoBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = Boolean((verBits >>> i) & 1);
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFunc(r, c, bit);
      setFunc(c, r, bit);
    }
  }

  // Place data bits in zigzag column pairs
  let bitIdx = 0;
  let upward = true;
  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (const c of [rightCol, rightCol - 1]) {
        if (!isFunc[r][c]) {
          modules[r][c] = bitIdx < bitStream.length ? bitStream[bitIdx] : 0;
          bitIdx++;
        }
      }
    }
    upward = !upward;
  }

  function buildMaskedMatrix(maskPattern) {
    const candidate = modules.map(row => row.slice());
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r][c] && applyMaskRule(maskPattern, r, c)) {
          candidate[r][c] ^= 1;
        }
      }
    }
    const fmt = computeFormatInfoBits(maskPattern);
    const fmtCoords1 = [
      [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
      [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]
    ];
    const fmtCoords2 = [
      [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8],
      [size - 5, 8], [size - 6, 8], [size - 7, 8], [8, size - 8],
      [8, size - 7], [8, size - 6], [8, size - 5], [8, size - 4],
      [8, size - 3], [8, size - 2], [8, size - 1]
    ];
    for (let i = 0; i < 15; i++) {
      const bit = (fmt >>> (14 - i)) & 1;
      candidate[fmtCoords1[i][0]][fmtCoords1[i][1]] = bit;
      candidate[fmtCoords2[i][0]][fmtCoords2[i][1]] = bit;
    }
    return candidate;
  }

  let bestMatrix = null;
  let bestScore = Infinity;
  for (let m = 0; m < 8; m++) {
    const mat = buildMaskedMatrix(m);
    const score = evaluateQrPenalty(mat);
    if (score < bestScore) {
      bestScore = score;
      bestMatrix = mat;
    }
  }
  return bestMatrix;
}

function generateQrSvg(text, { size = 220, margin = 4 } = {}) {
  const matrix = generateQrMatrix(text);
  const n = matrix.length;
  const total = n + margin * 2;
  const parts = [];
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (matrix[r][c]) {
        parts.push(`M${c + margin},${r + margin}h1v1h-1z`);
      }
    }
  }
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" ` +
    `width="${size}" height="${size}" shape-rendering="crispEdges" role="img" aria-label="TOTP Authenticator QR Code">` +
    `<rect width="${total}" height="${total}" fill="#ffffff"/>` +
    `<path d="${parts.join('')}" fill="#000000"/>` +
    `</svg>`
  );
}

module.exports = {
  base32Encode,
  base32Decode,
  generateTotpSecret,
  formatManualSecret,
  encryptTotpSecret,
  decryptTotpSecret,
  generateTotpCode,
  verifyTotpCode,
  buildOtpAuthUri,
  generateQrMatrix,
  generateQrSvg
};
