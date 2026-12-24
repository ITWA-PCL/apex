/**
 * APEX (apex.windowasia.com) - Track A: ISO/IEC 27001:2022 Security Headers & Rate Limiter
 */
/**
 * APEX (apex.windowasia.com) - Track A: ISO/IEC 27001:2022 Security Headers & Rate Limiter
 * Compliance: ISO 27001 A.9.4.2 & Central IAM Spoke Specification v2.12.0 (Category F)
 */
const rateBuckets = new Map();
const authRateRecords = new Map();
const endpointRateMaps = new Map();

const CORPORATE_WHITELIST = new Set([
  '127.0.0.1',
  'localhost',
  '::1',
  '172.18.0.1',
  '157.173.219.153',
  '49.231.185.245',
  '58.8.190.63'
]);

const NO_STORE_PREFIXES = [
  '/api/auth',
  '/api/v1/auth',
  '/api/settings',
  '/api/v1/directory',
  '/api/directory'
];

function extractClientIp(req) {
  const xff = (req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  if (xff) return xff;
  if (req.headers['x-real-ip']) return String(req.headers['x-real-ip']).trim();
  const remote = req.socket?.remoteAddress || '';
  return remote.replace(/^::ffff:/, '') || '127.0.0.1';
}

function isCloudMetadataOrUnsafeHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (
    h === 'metadata.google.internal' ||
    h === 'metadata.goog' ||
    h === 'metadata' ||
    h === 'fd00:ec2::254' ||
    h === '0.0.0.0' ||
    h === '::' ||
    h.startsWith('169.254.') ||
    h.startsWith('fe80:')
  ) {
    return true;
  }
  return false;
}

function isLocalOrPrivateHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h === '127.0.0.1' || h === '::1') return true;
  if (/^10\./.test(h)) return true;
  if (/^192\.168\./.test(h)) return true;
  const m172 = h.match(/^172\.(\d+)\./);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

function validateOutboundUrl(rawUrl, { allowHttpLocal = false } = {}) {
  const str = String(rawUrl || '').trim();
  if (!str) {
    return { ok: false, reason: 'empty_url', message: 'กรุณาระบุ URL ให้ถูกต้อง' };
  }
  let parsed;
  try {
    parsed = new URL(str);
  } catch (_) {
    return { ok: false, reason: 'malformed_url', message: 'รูปแบบ URL ไม่ถูกต้อง' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'embedded_credentials', message: 'ไม่อนุญาตให้ใส่ username/password ใน URL' };
  }
  if (isCloudMetadataOrUnsafeHost(parsed.hostname)) {
    return {
      ok: false,
      reason: 'ssrf_blocked_host',
      message: 'ไม่อนุญาตให้เชื่อมต่อไปยัง Cloud Metadata หรือ Link-Local Address (OWASP API7)'
    };
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto === 'https:') {
    return { ok: true, url: parsed.toString(), origin: parsed.origin };
  }
  if (proto === 'http:' && allowHttpLocal && isLocalOrPrivateHost(parsed.hostname)) {
    return { ok: true, url: parsed.toString(), origin: parsed.origin };
  }
  return {
    ok: false,
    reason: 'insecure_protocol',
    message: allowHttpLocal
      ? 'อนุญาตเฉพาะ HTTPS หรือ HTTP ภายในเครือข่ายองค์กรเท่านั้น'
      : 'อนุญาตเฉพาะ HTTPS URL เท่านั้น (OWASP API7)'
  };
}

function securityHeadersMiddleware(req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-XSS-Protection', '0');
  res.setHeader(
    'Permissions-Policy',
    'camera=(self), microphone=(), geolocation=(self)'
  );
  const reqPath = String(req.path || req.originalUrl || '').split('?')[0].toLowerCase();
  if (NO_STORE_PREFIXES.some(prefix => reqPath === prefix || reqPath.startsWith(`${prefix}/`))) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
  }
  next();
}

function createRateLimiter({ windowMs = 60000, maxRequests = 300 } = {}) {
  return function rateLimiter(req, res, next) {
    const ip = extractClientIp(req);
    const now = Date.now();
    let bucket = rateBuckets.get(ip);
    if (!bucket || now - bucket.start > windowMs) {
      bucket = { start: now, count: 0 };
      rateBuckets.set(ip, bucket);
    }
    bucket.count += 1;
    if (bucket.count > maxRequests) {
      return res.status(429).json({
        error: 'too_many_requests',
        message: 'คำขอเกินอัตราที่กำหนด กรุณารอสักครู่แล้วลองใหม่อีกครั้ง (ISO 27001 A.8.6)'
      });
    }
    next();
  };
}

/**
 * Enterprise Layer 1 Sliding-Window IP Rate Limiter (Spec v2.12.0 หมวด F.2)
 * Threshold: 10 requests / 60 seconds per Client IP on Auth endpoints
 */
function createAuthRateLimiter({ limit = 10, windowMs = 60000, onRateLimited } = {}) {
  return function authRateLimiter(req, res, next) {
    const ip = extractClientIp(req);
    const now = Date.now();

    if (CORPORATE_WHITELIST.has(ip)) {
      return next();
    }

    const timestamps = (authRateRecords.get(ip) || []).filter(t => t > now - windowMs);
    if (timestamps.length >= limit) {
      const retryAfter = Math.max(1, Math.ceil((timestamps[0] + windowMs - now) / 1000));
      authRateRecords.set(ip, timestamps);
      res.setHeader('Retry-After', String(retryAfter));

      if (typeof onRateLimited === 'function') {
        try {
          onRateLimited(req, ip, retryAfter);
        } catch (_) {}
      }

      return res.status(429).json({
        error: 'too_many_requests',
        code: 'IP_RATE_LIMITED',
        detail: `คำขอเข้าสู่ระบบถี่เกินกำหนด กรุณารอ ${retryAfter} วินาที แล้วลองใหม่อีกครั้ง`,
        retry_after: retryAfter
      });
    }

    timestamps.push(now);
    authRateRecords.set(ip, timestamps);
    next();
  };
}

function createEndpointRateLimiter({
  name = 'endpoint',
  limit = 30,
  windowMs = 60000,
  skipWhitelist = false,
  onRateLimited
} = {}) {
  if (!endpointRateMaps.has(name)) {
    endpointRateMaps.set(name, new Map());
  }
  const records = endpointRateMaps.get(name);
  return function endpointRateLimiter(req, res, next) {
    const ip = extractClientIp(req);
    const now = Date.now();
    if (skipWhitelist && CORPORATE_WHITELIST.has(ip)) {
      return next();
    }
    const timestamps = (records.get(ip) || []).filter(t => t > now - windowMs);
    if (timestamps.length >= limit) {
      const retryAfter = Math.max(1, Math.ceil((timestamps[0] + windowMs - now) / 1000));
      records.set(ip, timestamps);
      res.setHeader('Retry-After', String(retryAfter));
      if (typeof onRateLimited === 'function') {
        try {
          onRateLimited(req, ip, retryAfter);
        } catch (_) {}
      }
      return res.status(429).json({
        error: 'too_many_requests',
        code: 'IP_RATE_LIMITED',
        detail: `คำขอถี่เกินกำหนดสำหรับ ${name} กรุณารอ ${retryAfter} วินาที แล้วลองใหม่อีกครั้ง`,
        retry_after: retryAfter
      });
    }
    timestamps.push(now);
    records.set(ip, timestamps);
    next();
  };
}

function enforceJsonPayloadCap(maxBytes = 2 * 1024 * 1024) {
  return function jsonPayloadCap(req, res, next) {
    const clHeader = Number(req.headers?.['content-length'] || 0);
    if (Number.isFinite(clHeader) && clHeader > maxBytes) {
      return res.status(413).json({
        error: 'payload_too_large',
        max_bytes: maxBytes,
        message: `ขนาดข้อมูลเกินขีดจำกัด (${Math.round(maxBytes / (1024 * 1024))} MB)`
      });
    }
    if (req.body && typeof req.body === 'object') {
      const bodyBytes = Buffer.byteLength(JSON.stringify(req.body), 'utf8');
      if (bodyBytes > maxBytes) {
        return res.status(413).json({
          error: 'payload_too_large',
          max_bytes: maxBytes,
          message: `ขนาดข้อมูลเกินขีดจำกัด (${Math.round(maxBytes / (1024 * 1024))} MB)`
        });
      }
    }
    next();
  };
}

module.exports = {
  CORPORATE_WHITELIST,
  extractClientIp,
  validateOutboundUrl,
  securityHeadersMiddleware,
  createRateLimiter,
  createAuthRateLimiter,
  createEndpointRateLimiter,
  enforceJsonPayloadCap
};
