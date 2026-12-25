/**
 * APEX (apex.windowasia.com) - Track A: Window Asia Central IAM (CIAM) v2.12.0 Spoke Integration
 * Implements Groups A-D, Audit Logging, In-App Bot Defense (หมวด F),
 * and Enterprise Local Password Policy & 90-Day Rotation (หมวด G).
 * Compliance: ISO 27001 / OIDC / PKCE S256 / RFC 9700
 */
const express = require('express');
const crypto = require('crypto');
const db = require('../db/postgres');
const notifier = require('./notifier');
const totp = require('./totp');
const {
  ssoSessions,
  parseCookies,
  revokeUserSessions,
  ROLE_DEF,
  isPrimaryAdminUser,
  isAccountExpired
} = require('./rbac');
const {
  createAuthRateLimiter,
  createEndpointRateLimiter,
  enforceJsonPayloadCap,
  validateOutboundUrl
} = require('./headers');
const {
  formatAuditLogsCsv,
  formatAuditLogsEcsJson,
  formatAuditLogsCef
} = require('./audit-taxonomy');

const router = express.Router();

const CIAM_FRAMEWORK_VERSION = '2.20.0';
const CHALLENGE_MAX_AGE_MS = 24 * 3600 * 1000;

const payloadCap2Mb = enforceJsonPayloadCap(2 * 1024 * 1024);
const testEndpointLimiter = createEndpointRateLimiter({ name: 'settings-test', limit: 15, windowMs: 60000, skipWhitelist: true });
const auditExportLimiter = createEndpointRateLimiter({ name: 'audit-export', limit: 20, windowMs: 60000, skipWhitelist: true });
const ssoInitLimiter = createEndpointRateLimiter({ name: 'sso-init', limit: 30, windowMs: 60000, skipWhitelist: true });

router.use(['/api/auth', '/api/v1/auth', '/api/settings'], payloadCap2Mb);

function isStrictSettingsAdmin(user) {
  if (!user) return false;
  const role = String(user.role || '').toLowerCase();
  return (role === 'admin' || role === 'super_admin') && Array.isArray(user.permissions) && user.permissions.includes('users');
}

function isAuditViewer(user) {
  if (!user) return false;
  return isStrictSettingsAdmin(user) || String(user.role || '').toLowerCase() === 'auditor';
}

function getChallengeSecret() {
  return process.env.APP_MASTER_KEY || 'apex_windowasia_iso27001_master_key_2026';
}

function createLoginChallenge(minElapsedMs = 350) {
  const tsMs = Date.now();
  const nonce = crypto.randomBytes(8).toString('hex');
  const sig = crypto
    .createHmac('sha256', getChallengeSecret())
    .update(`${tsMs}.${nonce}`)
    .digest('hex');
  return {
    challenge_token: `${tsMs}.${nonce}.${sig}`,
    server_ts_ms: tsMs,
    min_elapsed_ms: minElapsedMs,
    framework_version: CIAM_FRAMEWORK_VERSION
  };
}

function verifyLoginChallenge(token, minElapsedMs = 350) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) {
    return { ok: false, deltaMs: null, reason: 'INVALID_SIGNATURE' };
  }
  const [tsStr, nonce, sig] = parts;
  const tsMs = Number(tsStr);
  if (!Number.isFinite(tsMs) || !nonce || !sig) {
    return { ok: false, deltaMs: null, reason: 'INVALID_SIGNATURE' };
  }
  const expected = crypto
    .createHmac('sha256', getChallengeSecret())
    .update(`${tsStr}.${nonce}`)
    .digest('hex');
  if (!safeCompare(sig, expected)) {
    return { ok: false, deltaMs: null, reason: 'INVALID_SIGNATURE' };
  }
  const deltaMs = Date.now() - tsMs;
  if (deltaMs < minElapsedMs) {
    return { ok: false, deltaMs, reason: 'TOO_FAST' };
  }
  if (deltaMs > CHALLENGE_MAX_AGE_MS) {
    return { ok: false, deltaMs, reason: 'EXPIRED_CHALLENGE' };
  }
  return { ok: true, deltaMs, reason: 'OK' };
}

// Store temporary PKCE challenges in memory (state -> { codeVerifier, createdAt, returnTo })
const pkceStore = new Map();

const LOCAL_PASSWORD_EXPIRY_DAYS = 90;

/**
 * Enterprise Password Complexity Standard (Spec v2.12.0 หมวด G.1 & G.4.B):
 * - 8 to 16 characters (strictly enforced)
 * - Uppercase (A-Z) >= 1
 * - Lowercase (a-z) >= 1
 * - Digit (0-9) >= 1
 * - Special Character (!@#$%^&*()_+-=[]{}|;:,.<>?/~`) >= 1
 * - No Username in password (case-insensitive check for username length >= 3)
 */
function validatePasswordComplexity(password, username) {
  if (!password || typeof password !== 'string') {
    return 'กรุณาระบุรหัสผ่าน';
  }
  const pwd = password.trim();
  if (pwd.length < 8 || pwd.length > 16) {
    return `รหัสผ่านต้องมีความยาวระหว่าง 8 ถึง 16 ตัวอักษร (ปัจจุบัน ${pwd.length} ตัวอักษร)`;
  }
  if (!/[A-Z]/.test(pwd)) {
    return 'รหัสผ่านต้องมีตัวอักษรพิมพ์ใหญ่ (A-Z) อย่างน้อย 1 ตัว';
  }
  if (!/[a-z]/.test(pwd)) {
    return 'รหัสผ่านต้องมีตัวอักษรพิมพ์เล็ก (a-z) อย่างน้อย 1 ตัว';
  }
  if (!/[0-9]/.test(pwd)) {
    return 'รหัสผ่านต้องมีตัวเลข (0-9) อย่างน้อย 1 ตัว';
  }
  if (!/[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`]/.test(pwd)) {
    return 'รหัสผ่านต้องมีอักขระพิเศษ (!@#$%^&*...) อย่างน้อย 1 ตัว';
  }
  if (username && typeof username === 'string' && username.trim().length >= 3) {
    const uLower = username.trim().toLowerCase();
    if (pwd.toLowerCase().includes(uLower)) {
      return 'รหัสผ่านต้องไม่มีชื่อผู้ใช้ (Username) ปะปนอยู่';
    }
  }
  return null;
}

/**
 * Return (is_expired: bool, days_elapsed: int, days_left: int) based on 90-day rotation policy.
 */
function checkPasswordExpiry90Days(passwordChangedAt, createdAt) {
  const now = Date.now();
  const base = passwordChangedAt
    ? new Date(passwordChangedAt).getTime()
    : (createdAt ? new Date(createdAt).getTime() : now);
  const elapsedDays = Math.floor((now - base) / (1000 * 60 * 60 * 24));
  const daysLeft = Math.max(0, LOCAL_PASSWORD_EXPIRY_DAYS - elapsedDays);
  return {
    expired: elapsedDays >= LOCAL_PASSWORD_EXPIRY_DAYS,
    daysElapsed: elapsedDays,
    daysLeft
  };
}

// Enterprise Layer 1 Sliding-Window IP Rate Limiter (10 req/60s on Auth)
const authRateLimiter = createAuthRateLimiter({
  limit: 10,
  windowMs: 60000,
  onRateLimited: async (req, ip, retryAfter) => {
    await db.insertAuditLog({
      eventCode: 'IP_RATE_LIMITED',
      ipAddress: ip,
      targetResource: '/api/auth/login',
      details: {
        reason: 'rate_limit_exceeded',
        threshold: '10_per_60s',
        retry_after: retryAfter
      }
    });
  }
});

const CIAM_ORIGIN_IP = '157.173.219.153';

function getClientIp(req) {
  return (
    (req.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
    req.headers['x-real-ip'] ||
    (req.socket?.remoteAddress || '').replace(/^::ffff:/, '') ||
    'unknown'
  );
}

function getCiamOriginIp(req, { verifiedCiamFlow = false, tokenPayload = null } = {}) {
  const headerOrigin =
    (req.headers['x-ciam-origin-ip'] || '').split(',')[0].trim() ||
    (req.headers['x-origin-ip'] || '').split(',')[0].trim();
  if (headerOrigin) return headerOrigin;
  if (tokenPayload?.ciam_origin_ip) return String(tokenPayload.ciam_origin_ip).trim();
  if (verifiedCiamFlow) return CIAM_ORIGIN_IP;
  return getClientIp(req);
}

function safeCompare(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function maskSecret(val) {
  if (!val) return '';
  if (val.length <= 6) return '******';
  return val.slice(0, 3) + '••••••••' + val.slice(-3);
}

function isHttpsRequest(req) {
  const proto = String(req?.headers?.['x-forwarded-proto'] || '').toLowerCase();
  return Boolean(req?.secure || proto.split(',')[0].trim() === 'https');
}

function buildSessionCookie(req, sessionId, maxAgeSeconds = 28800) {
  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
  return `apex_session=${sessionId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secureFlag}`;
}

function buildOtpChallengeCookie(req, challengeToken, maxAgeSeconds = 600) {
  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
  return `apex_otp_challenge=${challengeToken}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secureFlag}`;
}

function clearOtpChallengeCookie(req) {
  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
  return `apex_otp_challenge=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`;
}

function getPreAuthChallengeToken(req) {
  const bodyToken = req.body?.pre_auth_token || req.body?.challenge_token;
  const headerToken = req.headers?.['x-otp-challenge-token'];
  const cookieToken = parseCookies(req.headers?.cookie).apex_otp_challenge;
  return String(bodyToken || headerToken || cookieToken || '').trim();
}

function resolveRoleKeyFromCiam(roleInput, groupNameInput, fallbackRole = 'viewer') {
  const candidates = [roleInput, groupNameInput].filter(Boolean).map(v => String(v).trim());
  for (const raw of candidates) {
    const lower = raw.toLowerCase();
    if (ROLE_DEF[lower]) return lower;
    if (['super_admin', 'superadmin', 'system admin', 'administrator'].includes(lower)) return 'admin';
    for (const [k, def] of Object.entries(ROLE_DEF)) {
      if (String(def.l || '').toLowerCase() === lower) return k;
    }
  }
  return ROLE_DEF[fallbackRole] ? fallbackRole : 'viewer';
}

function findUserFlexible(users = [], identifier = '') {
  const key = String(identifier || '').trim().toLowerCase();
  if (!key) return null;
  return (
    users.find(u =>
      [u.id, u.uid, u.username, u.external_id, u.email]
        .filter(Boolean)
        .some(v => String(v).trim().toLowerCase() === key)
    ) || null
  );
}

function isExternalAccount(userRecord) {
  if (!userRecord) return false;
  return (
    userRecord.kind === 'external' ||
    ['contractor', 'customer'].includes(String(userRecord.role || '').toLowerCase())
  );
}

function isAdManagedAccount(userRecord) {
  if (!userRecord || isPrimaryAdminUser(userRecord)) return false;
  if (isExternalAccount(userRecord)) return false;
  return userRecord.use_ad_auth === true || userRecord.use_ad_auth === undefined;
}

function hasVerifiedPasswordSource(userRecord, settings) {
  return Boolean(
    userRecord &&
      (userRecord.password_hash || (isPrimaryAdminUser(userRecord) && settings?.admin_password_hash))
  );
}

function buildAuthUserProfile(userRecord, isAdUser) {
  const hasTotp = Boolean(userRecord.totp_enabled && userRecord.totp_secret_enc);
  return {
    id: userRecord.id,
    uid: userRecord.uid || userRecord.id,
    username: userRecord.username || userRecord.uid || userRecord.id,
    name: userRecord.name,
    email: userRecord.email || '',
    department: userRecord.department || userRecord.title || 'Operations',
    role: userRecord.role,
    kind: userRecord.kind || (isExternalAccount(userRecord) ? 'external' : 'internal'),
    use_ad_auth: Boolean(isAdUser),
    otp_enabled: Boolean(userRecord.otp_enabled),
    totp_enabled: hasTotp,
    preferred_2fa_method: userRecord.preferred_2fa_method || (hasTotp ? 'totp' : 'email'),
    account_expires_at: userRecord.account_expires_at || null
  };
}

function clampTrustDays(val, fallback = 14) {
  const n = parseInt(val, 10);
  if (!Number.isFinite(n)) return Math.min(14, Math.max(7, Number(fallback) || 14));
  return Math.min(14, Math.max(7, n));
}

function hashTrustedToken(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken || '')).digest('hex');
}

function parseDeviceLabel(ua = '') {
  const raw = String(ua || '');
  let browser = 'Browser';
  if (/Edg\//i.test(raw)) browser = 'Edge';
  else if (/Chrome\//i.test(raw) && !/Chromium/i.test(raw)) browser = 'Chrome';
  else if (/Firefox\//i.test(raw)) browser = 'Firefox';
  else if (/Safari\//i.test(raw) && !/Chrome\//i.test(raw)) browser = 'Safari';

  let os = 'Device';
  if (/iPhone/i.test(raw)) os = 'iPhone';
  else if (/iPad/i.test(raw)) os = 'iPad';
  else if (/Android/i.test(raw)) os = 'Android';
  else if (/Windows/i.test(raw)) os = 'Windows';
  else if (/Macintosh|Mac OS/i.test(raw)) os = 'macOS';
  else if (/Linux/i.test(raw)) os = 'Linux';
  return `${browser} · ${os}`.slice(0, 120);
}

function clampExpiresAtToAccount(defaultExpiresAtMs, userRecord) {
  if (!userRecord || isPrimaryAdminUser(userRecord) || !userRecord.account_expires_at) {
    return defaultExpiresAtMs;
  }
  const accExpMs = Date.parse(String(userRecord.account_expires_at));
  if (!Number.isFinite(accExpMs)) return defaultExpiresAtMs;
  return Math.min(defaultExpiresAtMs, accExpMs);
}

function buildTrustedDeviceCookie(req, deviceId, rawToken, trustDays = 14, maxAgeSecondsOverride = null) {
  const days = clampTrustDays(trustDays, 14);
  const maxAge =
    Number.isFinite(maxAgeSecondsOverride) && maxAgeSecondsOverride > 0
      ? Math.floor(maxAgeSecondsOverride)
      : days * 86400;
  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
  return `apex_trusted_device=${deviceId}.${rawToken}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secureFlag}`;
}

function clearTrustedDeviceCookie(req) {
  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
  return `apex_trusted_device=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`;
}

function getTrustedDeviceCookieParts(req) {
  const raw = parseCookies(req?.headers?.cookie || '').apex_trusted_device;
  if (!raw || typeof raw !== 'string') return null;
  const idx = raw.indexOf('.');
  if (idx <= 0) return null;
  const deviceId = raw.slice(0, idx).trim();
  const token = raw.slice(idx + 1).trim();
  if (!deviceId || !token) return null;
  return { deviceId, token };
}

async function verifyTrustedDeviceCookie(req, userRecord) {
  if (!userRecord) return null;
  const parts = getTrustedDeviceCookieParts(req);
  if (!parts) return null;
  const rec = await db.getTrustedDevice(parts.deviceId);
  if (!rec) return null;

  const userKeys = new Set(
    [userRecord.id, userRecord.uid, userRecord.username]
      .filter(Boolean)
      .map(v => String(v).trim().toLowerCase())
  );
  const recKeys = [rec.userId, rec.uid, rec.username]
    .filter(Boolean)
    .map(v => String(v).trim().toLowerCase());
  if (!recKeys.some(k => userKeys.has(k))) return null;

  const suppliedHash = hashTrustedToken(parts.token);
  if (!safeCompare(suppliedHash, rec.tokenHash)) return null;
  return rec;
}

async function createTrustedDeviceForUser(req, userRecord, trustDays, clientIp) {
  const days = clampTrustDays(trustDays, 14);
  const deviceId = crypto.randomBytes(16).toString('hex');
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashTrustedToken(rawToken);
  const ua = req.headers?.['user-agent'] || '';
  const deviceLabel = parseDeviceLabel(ua);
  const nowMs = Date.now();
  const expiresAt = clampExpiresAtToAccount(nowMs + days * 86400 * 1000, userRecord);
  const cookieMaxAgeSec = Math.max(1, Math.floor((expiresAt - nowMs) / 1000));

  await db.saveTrustedDevice({
    deviceId,
    userId: userRecord.id,
    uid: userRecord.uid || userRecord.id,
    username: userRecord.username || userRecord.uid || userRecord.id,
    email: userRecord.email || '',
    tokenHash,
    deviceLabel,
    userAgent: ua,
    ipAddress: clientIp || getClientIp(req),
    trustDays: days,
    expiresAt
  });

  await db.insertAuditLog({
    eventCode: 'TRUSTED-DEVICE-ADD',
    actorId: userRecord.id,
    actorEmail: userRecord.email || '',
    actorRole: userRecord.role || '',
    ipAddress: clientIp || getClientIp(req),
    targetResource: `users/${userRecord.id}/trusted_devices/${deviceId}`,
    details: {
      device_id: deviceId,
      device_label: deviceLabel,
      trust_days: days,
      expires_at: new Date(expiresAt).toISOString()
    }
  });

  return {
    deviceId,
    deviceLabel,
    trustDays: days,
    expiresAt: new Date(expiresAt).toISOString(),
    cookieHeader: buildTrustedDeviceCookie(req, deviceId, rawToken, days, cookieMaxAgeSec)
  };
}

async function rejectIfAccountExpired(userRecord, req, res, targetResource) {
  if (!isAccountExpired(userRecord)) return false;
  const clientIp = getClientIp(req);
  await revokeUserSessions(userRecord, { includeTrustedDevices: true }).catch(() => {});
  await db.insertAuditLog({
    eventCode: 'ACCOUNT-EXPIRED',
    actorId: userRecord.id,
    actorEmail: userRecord.email || '',
    actorRole: userRecord.role || '',
    ipAddress: clientIp,
    targetResource,
    details: {
      reason: 'account_expired',
      expires_at: userRecord.account_expires_at,
      username: userRecord.username || userRecord.id,
      kind: userRecord.kind || 'external'
    }
  });
  res.status(403).json({
    error: 'account_expired',
    code: 'ACCOUNT-EXPIRED',
    expires_at: userRecord.account_expires_at,
    message: 'บัญชีผู้ใช้งานของคุณหมดอายุการใช้งานแล้ว กรุณาติดต่อผู้ดูแลโครงการหรือผู้ดูแลระบบ'
  });
  return true;
}

async function issueUserSession(
  req,
  res,
  userRecord,
  { authMethod = 'local_credentials', mustChangePassword = false, settings = null, extraCookies = [] } = {}
) {
  const s = settings || (await db.getSystemSettings());
  const nowMs = Date.now();
  const invMs = userRecord.sessions_invalidated_at ? Date.parse(String(userRecord.sessions_invalidated_at)) : NaN;
  const authMs = Number.isFinite(invMs) && invMs >= nowMs ? invMs + 1 : nowMs;
  const nowIso = new Date(authMs).toISOString();
  const ttlMinutes = Math.max(5, Number(s.ciam_session_ttl_minutes) || 480);
  const expiresAt = clampExpiresAtToAccount(nowMs + ttlMinutes * 60 * 1000, userRecord);
  const maxAgeSeconds = Math.max(1, Math.floor((expiresAt - nowMs) / 1000));
  const sessionId = crypto.randomBytes(32).toString('hex');
  const sessionPayload = {
    userId: userRecord.id,
    uid: userRecord.uid || userRecord.id,
    username: userRecord.username || userRecord.uid || userRecord.id,
    email: userRecord.email || `${String(userRecord.id).toLowerCase()}@windowasia.co.th`,
    authMethod,
    launchOrigin: 'direct',
    authenticatedAt: nowIso,
    lastActivityAt: nowMs,
    expiresAt,
    mustChangePassword: Boolean(mustChangePassword)
  };
  ssoSessions.set(sessionId, sessionPayload);
  await db.saveSession(sessionId, sessionPayload);

  await db.updateDoc(
    'users',
    userRecord.id,
    { lastSeen: nowIso, last_login_at: nowIso },
    userRecord.id
  );

  const sessionCookie = buildSessionCookie(req, sessionId, maxAgeSeconds);
  res.setHeader(
    'Set-Cookie',
    extraCookies.length > 0 ? [sessionCookie, ...extraCookies] : sessionCookie
  );
  return { sessionId, sessionPayload, nowIso };
}

async function checkBotDefenseGuards(req, res, { targetResource = '/api/auth/login', checkTiming = true } = {}) {
  const {
    username,
    identifier,
    corporate_fax,
    security_honey,
    login_challenge,
    client_elapsed_ms,
    form_render_ts
  } = req.body || {};
  const cleanId = String(username || identifier || '').trim().toLowerCase();
  const clientIp = getClientIp(req);

  if (corporate_fax || security_honey) {
    await db.insertAuditLog({
      eventCode: 'BOT_HONEYPOT_DETECTED',
      actorEmail: cleanId || 'unknown',
      ipAddress: clientIp,
      targetResource,
      details: {
        reason: 'honeypot_field_filled',
        corporate_fax: Boolean(corporate_fax),
        security_honey: Boolean(security_honey)
      }
    });
    res.status(401).json({
      error: 'invalid_credentials',
      message: 'รหัสผู้ใช้งานหรือรหัสผ่านไม่ถูกต้อง'
    });
    return false;
  }

  if (checkTiming) {
    if (login_challenge) {
      const check = verifyLoginChallenge(login_challenge, 350);
      if (!check.ok) {
        await db.insertAuditLog({
          eventCode: 'BOT_TIMING_VIOLATION',
          actorEmail: cleanId || 'unknown',
          ipAddress: clientIp,
          targetResource,
          details: {
            reason: check.reason,
            delta_ms: check.deltaMs,
            mode: 'hmac_login_challenge'
          }
        });
        if (check.reason === 'EXPIRED_CHALLENGE' || check.reason === 'INVALID_SIGNATURE') {
          if (typeof res.setHeader === 'function') {
            res.setHeader('X-Challenge-Expired', '1');
          }
          res.status(400).json({
            error: 'velocity_timing_violation',
            code: 'BOT_TIMING_VIOLATION',
            reason: check.reason,
            message: 'หน้าเข้าสู่ระบบหมดอายุ กรุณารอสักครู่แล้วกดเข้าสู่ระบบใหม่อีกครั้ง'
          });
          return false;
        }
        res.status(400).json({
          error: 'velocity_timing_violation',
          code: 'BOT_TIMING_VIOLATION',
          reason: check.reason,
          message: 'ตรวจพบความเร็วการส่งข้อมูลผิดปกติของมนุษย์ (< 350ms)'
        });
        return false;
      }
    } else if (client_elapsed_ms !== undefined && client_elapsed_ms !== null && client_elapsed_ms !== '') {
      const elapsed = Number(client_elapsed_ms);
      if (!Number.isFinite(elapsed) || elapsed < 350) {
        await db.insertAuditLog({
          eventCode: 'BOT_TIMING_VIOLATION',
          actorEmail: cleanId || 'unknown',
          ipAddress: clientIp,
          targetResource,
          details: {
            delta_ms: elapsed,
            reason: 'monotonic_submission_too_fast',
            mode: 'client_elapsed_ms'
          }
        });
        res.status(400).json({
          error: 'velocity_timing_violation',
          code: 'BOT_TIMING_VIOLATION',
          message: 'ตรวจพบความเร็วการส่งข้อมูลผิดปกติของมนุษย์ (< 350ms)'
        });
        return false;
      }
    } else if (form_render_ts !== undefined && form_render_ts !== null && form_render_ts !== '') {
      const ts = Number(form_render_ts);
      if (!isNaN(ts)) {
        const deltaMs = Date.now() - ts;
        if (deltaMs < 400 || deltaMs < -10000) {
          await db.insertAuditLog({
            eventCode: 'BOT_TIMING_VIOLATION',
            actorEmail: cleanId || 'unknown',
            ipAddress: clientIp,
            targetResource,
            details: {
              delta_ms: deltaMs,
              reason: deltaMs < 400 ? 'submission_too_fast' : 'timestamp_in_future',
              mode: 'legacy_form_render_ts'
            }
          });
          res.status(400).json({
            error: 'velocity_timing_violation',
            code: 'BOT_TIMING_VIOLATION',
            message: 'ตรวจพบความเร็วการส่งข้อมูลผิดปกติของมนุษย์ (< 400ms)'
          });
          return false;
        }
      }
    }
  }

  return true;
}

router.get('/api/v1/auth/login-challenge', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-CIAM-Framework-Version', CIAM_FRAMEWORK_VERSION);
  res.json(createLoginChallenge(350));
});

// ============================================================================
// GROUP A: Admin Settings API (Zero .env Dependency -> PostgreSQL system_settings)
// ============================================================================

router.get('/api/settings/ciam-sso', async (req, res) => {
  try {
    if (!isStrictSettingsAdmin(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบ (Admin / Super Admin) เท่านั้น' });
    }
    const s = await db.getSystemSettings();
    res.json({
      app_code: s.app_code || 'apex',
      app_domain: s.app_domain || 'https://apex.windowasia.com',
      ciam_enabled: s.ciam_enabled === 'true',
      ciam_issuer_url: s.ciam_issuer_url,
      ciam_client_id: s.ciam_client_id,
      ciam_client_secret_masked: maskSecret(s.ciam_client_secret),
      has_client_secret: Boolean(s.ciam_client_secret),
      ciam_redirect_uri: s.ciam_redirect_uri,
      ciam_post_logout_redirect_uri: s.ciam_post_logout_redirect_uri,
      ciam_management_api_key_masked: maskSecret(s.ciam_management_api_key),
      has_management_api_key: Boolean(s.ciam_management_api_key),
      ciam_log_ingest_enabled: s.ciam_log_ingest_enabled !== 'false',
      ciam_allowed_ips: s.ciam_allowed_ips,
      ciam_portal_url: s.ciam_portal_url || 'https://ciam.windowasia.com/portal',
      ciam_auto_provision_group: s.ciam_auto_provision_group || 'viewer',
      ciam_session_ttl_minutes: Number(s.ciam_session_ttl_minutes) || 480,
      ciam_idle_timeout_minutes: Math.max(1, Number(s.ciam_idle_timeout_minutes) || 30),
      ciam_idle_warning_seconds: Math.max(10, Number(s.ciam_idle_warning_seconds) || 60),
      framework_version: CIAM_FRAMEWORK_VERSION,
      break_glass_enabled: s.break_glass_enabled === 'true',
      break_glass_url: s.break_glass_url || 'http://172.18.0.1:3100',
      ai_copilot_enabled: s.ai_copilot_enabled === 'true',
      ai_provider: s.ai_provider || 'openai',
      ai_provider_url: s.ai_provider_url,
      ai_model_name: s.ai_model_name,
      ai_system_prompt: s.ai_system_prompt || '',
      ai_allow_mcp_tools: s.ai_allow_mcp_tools !== 'false',
      ai_api_key_masked: maskSecret(s.ai_api_key),
      has_ai_api_key: Boolean(s.ai_api_key),
      require_login: s.require_login !== 'false',
      has_admin_password: Boolean(s.admin_password_hash),
      last_directory_sync_at: s.last_directory_sync_at || null,
      telegram_enabled: s.telegram_enabled === 'true',
      telegram_bot_token_masked: maskSecret(s.telegram_bot_token),
      has_telegram_bot_token: Boolean(s.telegram_bot_token),
      telegram_chat_id: s.telegram_chat_id || '',
      telegram_notify_login: s.telegram_notify_login !== 'false',
      telegram_notify_user_provision: s.telegram_notify_user_provision !== 'false',
      telegram_notify_security_alert: s.telegram_notify_security_alert !== 'false',
      email_enabled: s.email_enabled === 'true',
      smtp_host: s.smtp_host || '',
      smtp_port: Number(s.smtp_port) || 587,
      smtp_user: s.smtp_user || '',
      smtp_password_masked: maskSecret(s.smtp_password),
      has_smtp_password: Boolean(s.smtp_password),
      smtp_from: s.smtp_from || 'APEX Security <noreply@windowasia.com>',
      email_webhook_url: s.email_webhook_url || '',
      login_otp_external: s.login_otp_external === 'true',
      require_totp_first_login: s.require_totp_first_login !== 'false',
      trusted_device_enabled: s.trusted_device_enabled === 'true',
      trusted_device_days: clampTrustDays(s.trusted_device_days, 14),
      database_mode: db.isUsingPostgres() ? 'postgresql' : 'local-fallback'
    });
  } catch (err) {
    res.status(500).json({ error: 'internal_error', message: err.message });
  }
});

async function handleUpdateCiamSettings(req, res) {
  try {
    if (!isStrictSettingsAdmin(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบ (Admin / Super Admin) เท่านั้น' });
    }
    const body = req.body || {};
    const updates = {};
    const stringFields = [
      'app_code',
      'app_domain',
      'ciam_issuer_url',
      'ciam_client_id',
      'ciam_redirect_uri',
      'ciam_post_logout_redirect_uri',
      'ciam_allowed_ips',
      'ciam_portal_url',
      'ciam_auto_provision_group',
      'break_glass_url',
      'ai_provider',
      'ai_provider_url',
      'ai_model_name',
      'ai_system_prompt',
      'telegram_chat_id',
      'smtp_host',
      'smtp_port',
      'smtp_user',
      'smtp_from',
      'email_webhook_url'
    ];
    for (const f of stringFields) {
      if (body[f] !== undefined) updates[f] = String(body[f]).trim();
    }
    if (body.ciam_session_ttl_minutes !== undefined) {
      const ttl = parseInt(body.ciam_session_ttl_minutes, 10);
      if (Number.isFinite(ttl) && ttl >= 5 && ttl <= 10080) {
        updates.ciam_session_ttl_minutes = String(ttl);
      }
    }
    if (body.ciam_idle_timeout_minutes !== undefined) {
      const idleMin = parseInt(body.ciam_idle_timeout_minutes, 10);
      if (Number.isFinite(idleMin) && idleMin >= 1 && idleMin <= 1440) {
        updates.ciam_idle_timeout_minutes = String(idleMin);
      }
    }
    if (body.ciam_idle_warning_seconds !== undefined) {
      const warnSec = parseInt(body.ciam_idle_warning_seconds, 10);
      if (Number.isFinite(warnSec) && warnSec >= 10 && warnSec <= 300) {
        updates.ciam_idle_warning_seconds = String(warnSec);
      }
    }
    if (body.trusted_device_days !== undefined) {
      updates.trusted_device_days = String(clampTrustDays(body.trusted_device_days, 14));
    }
    const boolFields = [
      'ciam_enabled',
      'ciam_log_ingest_enabled',
      'break_glass_enabled',
      'ai_copilot_enabled',
      'ai_allow_mcp_tools',
      'require_login',
      'telegram_enabled',
      'telegram_notify_login',
      'telegram_notify_user_provision',
      'telegram_notify_security_alert',
      'email_enabled',
      'login_otp_external',
      'require_totp_first_login',
      'trusted_device_enabled'
    ];
    for (const bf of boolFields) {
      if (body[bf] !== undefined) updates[bf] = String(Boolean(body[bf]));
    }

    for (const urlField of ['ciam_issuer_url', 'email_webhook_url', 'ai_provider_url']) {
      if (updates[urlField]) {
        const chk = validateOutboundUrl(updates[urlField], { allowHttpLocal: false });
        if (!chk.ok) {
          return res.status(400).json({ error: 'invalid_url', field: urlField, message: chk.message });
        }
      }
    }
    if (updates.break_glass_url) {
      const bgChk = validateOutboundUrl(updates.break_glass_url, { allowHttpLocal: true });
      if (!bgChk.ok) {
        return res.status(400).json({ error: 'invalid_url', field: 'break_glass_url', message: bgChk.message });
      }
    }

    if (body.ciam_client_secret && !String(body.ciam_client_secret).includes('••••')) {
      updates.ciam_client_secret = String(body.ciam_client_secret).trim();
    }
    if (body.ciam_management_api_key && !String(body.ciam_management_api_key).includes('••••')) {
      updates.ciam_management_api_key = String(body.ciam_management_api_key).trim();
    }
    if (body.ai_api_key && !String(body.ai_api_key).includes('••••')) {
      updates.ai_api_key = String(body.ai_api_key).trim();
    }
    if (body.telegram_bot_token && !String(body.telegram_bot_token).includes('••••')) {
      updates.telegram_bot_token = String(body.telegram_bot_token).trim();
    }
    if (body.smtp_password && !String(body.smtp_password).includes('••••')) {
      updates.smtp_password = String(body.smtp_password).trim();
    }
    if (body.admin_local_password && !String(body.admin_local_password).includes('••••')) {
      const pwd = String(body.admin_local_password).trim();
      const compErr = validatePasswordComplexity(pwd, 'admin');
      if (compErr) {
        return res.status(400).json({ error: 'complexity_violation', message: compErr });
      }
      updates.admin_password_hash = db.hashPassword(pwd);
    }

    await db.updateSystemSettings(updates, req.apexUser.id);
    await db.insertAuditLog({
      eventCode: 'CFG-01',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email,
      actorRole: req.apexUser.role,
      ipAddress: getClientIp(req),
      targetResource: 'system_settings',
      details: { updated_keys: Object.keys(updates) }
    });

    res.json({ status: 'ok', message: 'บันทึกการตั้งค่า Central IAM, Telegram & Security ลงตาราง system_settings เรียบร้อยแล้ว' });
  } catch (err) {
    res.status(500).json({ error: 'internal_error', message: err.message });
  }
}

// Support both PUT (Spec A.2) and POST for backwards compatibility
router.put('/api/settings/ciam-sso', handleUpdateCiamSettings);
router.post('/api/settings/ciam-sso', handleUpdateCiamSettings);

router.post('/api/settings/notifications/test-telegram', testEndpointLimiter, async (req, res) => {
  try {
    if (!isStrictSettingsAdmin(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบ (Admin / Super Admin) เท่านั้น' });
    }
    const result = await notifier.sendTelegramNotification({
      text: `<b>[APEX Test] ทดสอบการเชื่อมต่อ Telegram Notification</b>\n• ผู้ทดสอบ: ${req.apexUser.name || req.apexUser.id}\n• เวลา: ${new Date().toLocaleString('th-TH')}`,
      chatId: req.body?.chat_id || '',
      eventType: 'manual_test',
      actor: req.apexUser,
      ipAddress: getClientIp(req),
      targetResource: 'settings/telegram',
      forceTest: true
    });
    res.json({ status: result.ok ? 'ok' : 'error', ...result });
  } catch (err) {
    res.status(500).json({ error: 'telegram_test_error', message: err.message });
  }
});

router.post('/api/settings/notifications/test-email', testEndpointLimiter, async (req, res) => {
  try {
    if (!isStrictSettingsAdmin(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบ (Admin / Super Admin) เท่านั้น' });
    }
    const s = await db.getSystemSettings();
    const to = String(req.body?.to || req.apexUser.email || s.smtp_user || '').trim();
    if (!to) {
      return res.status(400).json({
        error: 'missing_recipient',
        message: 'กรุณาระบุอีเมลปลายทางสำหรับการทดสอบ'
      });
    }
    const result = await notifier.sendEmailNotification({
      to,
      subject: '[APEX Security] ทดสอบการส่งอีเมลและ OTP',
      text: `นี่คือข้อความทดสอบระบบส่งอีเมลและรหัส OTP ของ APEX (${s.app_domain || 'https://apex.windowasia.com'}) โดย ${req.apexUser.name || req.apexUser.id}`,
      html: `<p>ทดสอบระบบส่งอีเมลแจ้งเตือนและ OTP ของ <strong>APEX</strong> สำเร็จ (ผู้ทดสอบ: ${req.apexUser.name || req.apexUser.id})</p>`,
      eventType: 'manual_test',
      actor: req.apexUser,
      ipAddress: getClientIp(req),
      targetResource: 'settings/email',
      forceTest: true
    });
    res.json({ status: result.ok ? 'ok' : 'error', ...result });
  } catch (err) {
    res.status(500).json({ error: 'email_test_error', message: err.message });
  }
});

async function handleTestCiamConnection(req, res) {
  try {
    if (!isStrictSettingsAdmin(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบ (Admin / Super Admin) เท่านั้น' });
    }
    const s = await db.getSystemSettings();
    const targetIssuer = String(req.body?.ciam_issuer_url || s.ciam_issuer_url || 'https://ciam.windowasia.com').trim().replace(/\/+$/, '');
    const urlCheck = validateOutboundUrl(targetIssuer, { allowHttpLocal: false });
    if (!urlCheck.ok) {
      return res.status(400).json({ error: 'invalid_url', reason: urlCheck.reason, message: urlCheck.message });
    }
    const discoveryUrl = `${targetIssuer}/.well-known/openid-configuration`;

    const startedAt = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const resp = await fetch(discoveryUrl, { signal: controller.signal, redirect: 'manual' });
      clearTimeout(timer);
      const latencyMs = Date.now() - startedAt;
      if (resp.ok) {
        const meta = await resp.json();
        return res.json({
          status: 'ok',
          connected: true,
          latency_ms: latencyMs,
          discovery_url: discoveryUrl,
          issuer: meta.issuer,
          authorization_endpoint: meta.authorization_endpoint,
          token_endpoint: meta.token_endpoint,
          jwks_uri: meta.jwks_uri
        });
      }
      return res.json({
        status: 'warning',
        latency_ms: latencyMs,
        discovery_url: discoveryUrl,
        http_status: resp.status,
        message: `เชื่อมต่อเซิร์ฟเวอร์ได้ แต่ได้รับสถานะ HTTP ${resp.status}`
      });
    } catch (netErr) {
      clearTimeout(timer);
      return res.json({
        status: 'unreachable',
        latency_ms: Date.now() - startedAt,
        discovery_url: discoveryUrl,
        message: `ยังไม่สามารถติดต่อ ${discoveryUrl} จากสภาพแวดล้อมนี้ (${netErr.message})`
      });
    }
  } catch (err) {
    res.status(500).json({ error: 'internal_error', message: err.message });
  }
}

router.post('/api/settings/ciam-sso/test', testEndpointLimiter, handleTestCiamConnection);
router.post('/api/settings/ciam-sso/test-connection', testEndpointLimiter, handleTestCiamConnection);

// ============================================================================
// GROUP B: OAuth2/OIDC + PKCE (S256) + Local/Admin Login + Break-Glass + Inactive Guard (SSO-04)
// ============================================================================

router.get('/api/auth/session', async (req, res) => {
  try {
    const s = await db.getSystemSettings();
    const isAuthenticated = Boolean(req.apexAuthenticated && req.apexUser);
    const isAdminSession =
      isAuthenticated &&
      ['admin', 'super_admin'].includes(String(req.apexUser?.role || '').toLowerCase()) &&
      Array.isArray(req.apexUser?.permissions) &&
      req.apexUser.permissions.includes('users');

    res.json({
      authenticated: isAuthenticated,
      require_login: true,
      ciam_enabled: s.ciam_enabled === 'true',
      break_glass_enabled: s.break_glass_enabled === 'true',
      ciam_issuer_url: s.ciam_issuer_url || 'https://ciam.windowasia.com',
      app_domain: s.app_domain || 'https://apex.windowasia.com',
      idle_timeout_minutes: Math.max(1, Number(s.ciam_idle_timeout_minutes) || 30),
      idle_warning_seconds: Math.max(10, Number(s.ciam_idle_warning_seconds) || 60),
      trusted_device_enabled: s.trusted_device_enabled === 'true',
      trusted_device_days: clampTrustDays(s.trusted_device_days, 14),
      framework_version: CIAM_FRAMEWORK_VERSION,
      ...(isAdminSession
        ? { database_mode: db.isUsingPostgres() ? 'postgresql' : 'local-fallback' }
        : {}),
      user: isAuthenticated ? req.apexUser : null
    });
  } catch (err) {
    res.status(500).json({ error: 'session_check_error', message: err.message });
  }
});

router.post('/api/auth/session/keepalive', async (req, res) => {
  try {
    if (!req.apexAuthenticated || !req.apexUser) {
      return res.status(401).json({ error: 'unauthenticated' });
    }
    const cookies = parseCookies(req.headers?.cookie || '');
    const sessionToken = cookies.apex_session;
    const nowMs = Date.now();
    if (sessionToken) {
      const sess = ssoSessions.get(sessionToken);
      if (sess) sess.lastActivityAt = nowMs;
      await db.touchSessionActivity(sessionToken, nowMs);
    }
    const s = await db.getSystemSettings();
    res.json({
      status: 'ok',
      last_activity_at: new Date(nowMs).toISOString(),
      idle_timeout_minutes: Math.max(1, Number(s.ciam_idle_timeout_minutes) || 30)
    });
  } catch (err) {
    res.status(500).json({ error: 'keepalive_error', message: err.message });
  }
});

// Public SSO Config probe endpoint (Spec Section B.1 - consumed by Central-IAM health check)
router.get('/api/auth/sso/config', async (req, res) => {
  try {
    const s = await db.getSystemSettings();
    const ssoEnabled = s.ciam_enabled === 'true';
    const breakGlassActive = s.break_glass_enabled === 'true';
    res.setHeader('X-CIAM-Framework-Version', CIAM_FRAMEWORK_VERSION);
    res.json({
      app_code: s.app_code || 'apex',
      framework_version: CIAM_FRAMEWORK_VERSION,
      sso_enabled: ssoEnabled,
      ciam_enabled: ssoEnabled,
      break_glass_active: breakGlassActive,
      break_glass_enabled: breakGlassActive,
      issuer_url: s.ciam_issuer_url || 'https://ciam.windowasia.com',
      ciam_base_url: s.ciam_issuer_url || 'https://ciam.windowasia.com',
      client_id: s.ciam_client_id || 'apex-spoke-client',
      idle_timeout_minutes: Math.max(1, Number(s.ciam_idle_timeout_minutes) || 30),
      require_totp_first_login: s.require_totp_first_login !== 'false',
      trusted_device_enabled: s.trusted_device_enabled === 'true',
      trusted_device_days: clampTrustDays(s.trusted_device_days, 14),
      login_button_label: 'เข้าสู่ระบบด้วย Window Asia SSO',
      fallback_ad_available: true
    });
  } catch (err) {
    res.status(500).json({ error: 'sso_config_error', message: err.message });
  }
});

router.post('/api/auth/login', authRateLimiter, async (req, res) => {
  try {
    const passedGuards = await checkBotDefenseGuards(req, res, {
      targetResource: '/api/auth/login',
      checkTiming: true
    });
    if (!passedGuards) return;

    const { username, identifier, password } = req.body || {};
    const s = await db.getSystemSettings();
    const users = await db.getCollection('users');
    const cleanId = String(username || identifier || '').trim().toLowerCase();
    const clientIp = getClientIp(req);

    if (!cleanId || !password) {
      return res.status(400).json({
        error: 'missing_credentials',
        message: 'กรุณาระบุ Username และรหัสผ่านให้ครบถ้วน'
      });
    }

    let userRecord = findUserFlexible(users, cleanId);

    if (!userRecord && (cleanId === 'admin' || cleanId === 'admin@windowasia.com' || cleanId === 'u01@windowasia.co.th')) {
      userRecord = users.find(u => isPrimaryAdminUser(u) || u.id === 'U01') || null;
    }

    if (!userRecord) {
      await db.insertAuditLog({
        eventCode: 'SSO-02',
        actorEmail: cleanId,
        ipAddress: clientIp,
        targetResource: '/api/auth/login',
        details: { reason: 'user_not_found', identifier: cleanId }
      });
      return res.status(401).json({
        error: 'invalid_credentials',
        message: 'รหัสผู้ใช้งานหรือรหัสผ่านไม่ถูกต้อง'
      });
    }

    // MANDATORY RULE: Inactive Account Guard (SSO-04)
    if (userRecord.active === false) {
      await db.insertAuditLog({
        eventCode: 'SSO-04',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/login',
        details: { reason: 'inactive_account_blocked', status_origin: userRecord.status_origin || 'LOCAL' }
      });
      return res.status(403).json({
        error: 'account_inactive',
        code: 'SSO-04',
        message: 'บัญชีผู้ใช้งานของคุณถูกระงับการใช้งาน (SSO-04) กรุณาติดต่อผู้ดูแลระบบ'
      });
    }

    if (await rejectIfAccountExpired(userRecord, req, res, '/api/auth/login')) {
      return;
    }

    const isExternal = isExternalAccount(userRecord);
    const isAdUser = isAdManagedAccount(userRecord);

    // 3-Tier Policy (1a): Internal Users with AD Account MUST login via AD SSO only
    if (isAdUser) {
      if (s.ciam_enabled === 'true' && s.break_glass_enabled !== 'true') {
        await db.insertAuditLog({
          eventCode: 'SSO-02',
          actorId: userRecord.id,
          actorEmail: userRecord.email || cleanId,
          actorRole: userRecord.role,
          ipAddress: clientIp,
          targetResource: '/api/auth/login',
          details: { reason: 'ad_account_must_use_sso', ciam_enabled: true }
        });
        return res.status(403).json({
          error: 'ad_sso_required',
          message: 'บัญชีนี้เป็นบัญชีพนักงาน AD กรุณาเข้าสู่ระบบผ่านปุ่ม Window Asia Central IAM (SSO) เท่านั้น'
        });
      }
      if (s.break_glass_enabled !== 'true' && !userRecord.password_hash) {
        await db.insertAuditLog({
          eventCode: 'SSO-02',
          actorId: userRecord.id,
          actorEmail: userRecord.email || cleanId,
          actorRole: userRecord.role,
          ipAddress: clientIp,
          targetResource: '/api/auth/login',
          details: { reason: 'ad_account_must_use_sso', no_local_password: true }
        });
        return res.status(403).json({
          error: 'ad_sso_required',
          message: 'บัญชีนี้เป็นบัญชีพนักงาน AD (ไม่มีรหัสผ่าน Local) กรุณาเข้าสู่ระบบผ่าน Central IAM SSO'
        });
      }
    }

    // 3-Tier Policy (1b & 2): Non-AD Local Users without initial password must complete First-Time Registration
    if (!isAdUser && !userRecord.password_hash && !isPrimaryAdminUser(userRecord)) {
      return res.status(403).json({
        error: 'registration_required',
        username: userRecord.username || userRecord.id,
        message: 'บัญชีนี้ยังไม่ได้ตั้งรหัสผ่านครั้งแรก กรุณาลงทะเบียนเข้าใช้งานครั้งแรกด้วยรหัสเชิญ/OTP'
      });
    }

    // Verify per-user password_hash (or primary admin's admin_password_hash ONLY)
    let passwordValid = false;
    let usedBreakGlassGateway = false;
    if (userRecord.password_hash) {
      passwordValid = db.verifyPassword(String(password), userRecord.password_hash);
    } else if (isPrimaryAdminUser(userRecord) && s.admin_password_hash) {
      passwordValid = db.verifyPassword(String(password), s.admin_password_hash);
    }

    // Break-Glass Direct AD Gateway Fallback (Spec Section B.4 & Section 9)
    if (!passwordValid && s.break_glass_enabled === 'true' && isAdUser) {
      const gwBase = (s.break_glass_url || 'http://172.18.0.1:3100').replace(/\/+$/, '');
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      try {
        const gwResp = await fetch(`${gwBase}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            username: userRecord.username || userRecord.uid || cleanId,
            password: String(password)
          }),
          signal: controller.signal
        });
        clearTimeout(timer);
        if (gwResp.ok) {
          passwordValid = true;
          usedBreakGlassGateway = true;
        }
      } catch (_) {
        clearTimeout(timer);
      }
    }

    if (!passwordValid) {
      if (
        userRecord.otp_password_verified_until ||
        userRecord.otp_challenge_token_hash ||
        userRecord.otp_purpose === 'login_2fa' ||
        userRecord.totp_pending_secret_enc ||
        userRecord.totp_enroll_verified_at ||
        userRecord.totp_enroll_verified_via
      ) {
        await db.updateDoc(
          'users',
          userRecord.id,
          {
            otp_password_verified_at: null,
            otp_password_verified_until: null,
            otp_challenge_token_hash: null,
            otp_code_hash: null,
            otp_expires_at: null,
            otp_attempts: 0,
            otp_purpose: null,
            totp_pending_secret_enc: null,
            totp_enroll_verified_at: null,
            totp_enroll_verified_via: null
          },
          userRecord.id
        );
      }
      await db.insertAuditLog({
        eventCode: 'SSO-02',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/login',
        details: { reason: 'invalid_password' }
      });
      if (s.telegram_enabled === 'true' && s.telegram_notify_security_alert === 'true') {
        await notifier.sendTelegramNotification({
          text: `<b>[APEX Security Alert]</b> ความพยายามเข้าสู่ระบบรหัสผ่านไม่ถูกต้อง (SSO-02)\n• บัญชี: <code>${userRecord.username || userRecord.id}</code>\n• IP: <code>${clientIp}</code>`,
          eventType: 'security_alert_sso02',
          actor: userRecord,
          ipAddress: clientIp,
          targetResource: '/api/auth/login'
        }).catch(() => {});
      }
      return res.status(401).json({
        error: 'invalid_credentials',
        message: 'รหัสผู้ใช้งานหรือรหัสผ่านไม่ถูกต้อง'
      });
    }

    // Optional 2FA (TOTP Authenticator or Email OTP) + Trusted Device (7-14 Days)
    const hasTotpEnrolled = Boolean(userRecord.totp_enabled && userRecord.totp_secret_enc);
    const requires2fa =
      !isAdUser &&
      (userRecord.otp_enabled === true ||
        hasTotpEnrolled ||
        (isExternal && s.login_otp_external === 'true'));

    let trustedDeviceMatched = null;
    if (requires2fa && s.trusted_device_enabled === 'true') {
      trustedDeviceMatched = await verifyTrustedDeviceCookie(req, userRecord);
      if (trustedDeviceMatched) {
        await db.touchTrustedDevice(trustedDeviceMatched.deviceId, clientIp);
      }
    }

    if (requires2fa && !trustedDeviceMatched) {
      // SECURITY FIX (PR #17): Never issue a TOTP enrollment QR code after password alone.
      // Existing accounts protected by Email OTP MUST verify their existing Email OTP first;
      // /api/auth/otp/verify will transition to TOTP enrollment after the Email OTP succeeds.
      const nowIso = new Date().toISOString();
      const pwdVerifiedUntil = new Date(Date.now() + 10 * 60 * 1000).toISOString();
      const preAuthToken = crypto.randomBytes(32).toString('hex');
      const verifiedUser = await db.updateDoc(
        'users',
        userRecord.id,
        {
          otp_password_verified_at: nowIso,
          otp_password_verified_until: pwdVerifiedUntil,
          otp_challenge_token_hash: db.hashPassword(preAuthToken),
          otp_attempts: 0,
          totp_pending_secret_enc: null,
          totp_enroll_verified_at: null,
          totp_enroll_verified_via: null
        },
        userRecord.id
      );

      const availableMethods = hasTotpEnrolled ? ['totp', 'email'] : ['email'];
      const activeMethod =
        hasTotpEnrolled && userRecord.preferred_2fa_method !== 'email' ? 'totp' : 'email';
      const totpEnrollmentAfterOtp =
        !hasTotpEnrolled && s.require_totp_first_login !== 'false';

      let challenge = null;
      if (activeMethod === 'email') {
        challenge = await notifier.createAndSendOtpChallenge(
          verifiedUser || userRecord,
          'login_2fa',
          clientIp
        );
      }

      const maskedEmail = challenge?.masked_email || notifier.maskEmail(userRecord.email || '');
      const defaultTrustDays = clampTrustDays(s.trusted_device_days, 14);
      res.setHeader('Set-Cookie', buildOtpChallengeCookie(req, preAuthToken, 600));
      return res.json({
        status: 'otp_required',
        otp_required: true,
        totp_enrollment_after_otp: totpEnrollmentAfterOtp,
        method: activeMethod,
        available_methods: availableMethods,
        totp_enabled: hasTotpEnrolled,
        preferred_2fa_method: userRecord.preferred_2fa_method || (hasTotpEnrolled ? 'totp' : 'email'),
        pre_auth_token: preAuthToken,
        identifier: userRecord.username || userRecord.id,
        masked_email: maskedEmail,
        expires_at: challenge?.expires_at || pwdVerifiedUntil,
        trusted_device_enabled: s.trusted_device_enabled === 'true',
        trusted_device_default_days: defaultTrustDays,
        trusted_device_min_days: 7,
        trusted_device_max_days: 14,
        message:
          activeMethod === 'totp'
            ? 'กรุณากรอกรหัส 6 หลักจากแอป Authenticator (หรือสลับไปใช้ Email OTP)'
            : totpEnrollmentAfterOtp
              ? 'กรุณายืนยันรหัส Email OTP เดิมก่อน (หลังผ่านแล้วระบบจะแสดง QR Code เพื่อผูก Google Authenticator)'
              : 'กรุณากรอกรหัส OTP 6 หลักที่ส่งไปยังอีเมล/Telegram ของคุณ'
      });
    }

    // MANDATORY RULE: 90-Day Forced Password Rotation (Spec v2.12.0 หมวด G - Local Only)
    let mustChangePassword = false;
    let passwordExpired = false;
    let daysLeft = 90;

    if (!isAdUser) {
      const expiry = checkPasswordExpiry90Days(userRecord.password_changed_at, userRecord.createdAt);
      passwordExpired = expiry.expired;
      daysLeft = expiry.daysLeft;
      mustChangePassword = Boolean(userRecord.must_change_password) || expiry.expired;
    }

    const { sessionPayload } = await issueUserSession(req, res, userRecord, {
      authMethod: usedBreakGlassGateway
        ? 'break_glass_ad'
        : trustedDeviceMatched
          ? 'local_trusted_device'
          : 'local_credentials',
      mustChangePassword,
      settings: s
    });

    await db.insertAuditLog({
      eventCode: usedBreakGlassGateway ? 'BG-02' : 'SSO-01',
      actorId: userRecord.id,
      actorEmail: userRecord.email || cleanId,
      actorRole: userRecord.role,
      ipAddress: clientIp,
      targetResource: '/api/auth/login',
      details: {
        auth_method: sessionPayload.authMethod,
        app_code: 'apex',
        is_ad_user: isAdUser,
        must_change_password: mustChangePassword,
        ...(trustedDeviceMatched
          ? {
              trusted_device_used: true,
              device_id: trustedDeviceMatched.deviceId,
              device_label: trustedDeviceMatched.deviceLabel
            }
          : {}),
        ...(usedBreakGlassGateway ? { gateway: s.break_glass_url || 'http://172.18.0.1:3100' } : {})
      }
    });

    if (s.telegram_enabled === 'true' && s.telegram_notify_login === 'true') {
      await notifier.sendTelegramNotification({
        text: `<b>[APEX Login]</b> เข้าสู่ระบบสำเร็จ (${sessionPayload.authMethod})\n• ผู้ใช้: <b>${userRecord.name}</b> (<code>${userRecord.username || userRecord.id}</code>)\n• บทบาท: ${userRecord.role}\n• IP: <code>${clientIp}</code>`,
        eventType: 'login_success',
        actor: userRecord,
        ipAddress: clientIp,
        targetResource: '/api/auth/login'
      }).catch(() => {});
    }

    res.json({
      status: 'ok',
      message: `เข้าสู่ระบบสำเร็จในชื่อ ${userRecord.name}`,
      must_change_password: mustChangePassword,
      password_expired: passwordExpired,
      password_days_left: daysLeft,
      trusted_device_used: Boolean(trustedDeviceMatched),
      user: buildAuthUserProfile(userRecord, isAdUser)
    });
  } catch (err) {
    res.status(500).json({ error: 'login_error', message: err.message });
  }
});

/**
 * Request an Email/Telegram 6-digit OTP for First-Time Registration or 2FA Login Verification
 */
router.post('/api/auth/otp/request', authRateLimiter, async (req, res) => {
  try {
    const passedGuards = await checkBotDefenseGuards(req, res, {
      targetResource: '/api/auth/otp/request',
      checkTiming: false
    });
    if (!passedGuards) return;

    const { identifier, purpose } = req.body || {};
    const cleanId = String(identifier || '').trim();
    const clientIp = getClientIp(req);
    if (!cleanId) {
      return res.status(400).json({ error: 'missing_identifier', message: 'กรุณาระบุ Username หรืออีเมล' });
    }

    const users = await db.getCollection('users');
    const userRecord = findUserFlexible(users, cleanId);
    if (!userRecord) {
      return res.status(404).json({ error: 'user_not_found', message: 'ไม่พบบัญชีผู้ใช้งานในระบบ' });
    }
    if (userRecord.active === false) {
      await db.insertAuditLog({
        eventCode: 'SSO-04',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/otp/request',
        details: { reason: 'inactive_account_blocked' }
      });
      return res.status(403).json({ error: 'account_inactive', message: 'บัญชีนี้ถูกระงับการใช้งาน (SSO-04)' });
    }
    if (await rejectIfAccountExpired(userRecord, req, res, '/api/auth/otp/request')) {
      return;
    }
    if (isAdManagedAccount(userRecord)) {
      return res.status(400).json({
        error: 'ad_sso_required',
        message: 'บัญชีพนักงาน AD ใช้การยืนยันตัวตนผ่าน Central IAM SSO ไม่ต้องขอรหัส OTP Local'
      });
    }

    const rawPurpose =
      purpose === undefined || purpose === null || purpose === ''
        ? 'login_2fa'
        : String(purpose).trim();
    if (!['register', 'login_2fa'].includes(rawPurpose)) {
      return res.status(400).json({
        error: 'invalid_otp_purpose',
        message: 'วัตถุประสงค์ของรหัส OTP ไม่ถูกต้อง (รองรับเฉพาะ register หรือ login_2fa)'
      });
    }

    if (rawPurpose === 'register') {
      const hasPendingInvite =
        userRecord.registration_status === 'pending_invite' ||
        Boolean(userRecord.invite_token_hash || userRecord.invite_otp_hash);
      if (userRecord.password_hash && !hasPendingInvite) {
        await db.insertAuditLog({
          eventCode: 'OTP-FAIL',
          actorId: userRecord.id,
          actorEmail: userRecord.email || cleanId,
          actorRole: userRecord.role,
          ipAddress: clientIp,
          targetResource: '/api/auth/otp/request',
          details: { reason: 'register_otp_requested_for_already_registered_user' }
        });
        return res.status(403).json({
          error: 'already_registered',
          message: 'บัญชีนี้ตั้งรหัสผ่านแล้ว ไม่สามารถขอรหัส OTP สำหรับลงทะเบียนครั้งแรกได้'
        });
      }
    } else {
      const s = await db.getSystemSettings();
      const suppliedPreAuthToken = getPreAuthChallengeToken(req);
      const pwdVerifiedOk =
        hasVerifiedPasswordSource(userRecord, s) &&
        Boolean(userRecord.otp_challenge_token_hash) &&
        Boolean(suppliedPreAuthToken) &&
        userRecord.otp_password_verified_until &&
        new Date(userRecord.otp_password_verified_until).getTime() > Date.now() &&
        db.verifyPassword(suppliedPreAuthToken, userRecord.otp_challenge_token_hash);
      if (!pwdVerifiedOk) {
        await db.insertAuditLog({
          eventCode: 'OTP-FAIL',
          actorId: userRecord.id,
          actorEmail: userRecord.email || cleanId,
          actorRole: userRecord.role,
          ipAddress: clientIp,
          targetResource: '/api/auth/otp/request',
          details: { reason: 'password_not_verified_or_challenge_token_mismatch' }
        });
        return res.status(403).json({
          error: 'password_verification_required',
          message: 'กรุณายืนยันรหัสผ่านที่หน้าเข้าสู่ระบบจากอุปกรณ์เดียวกันให้ผ่านก่อนขอรหัส 2FA OTP'
        });
      }
    }

    const challenge = await notifier.createAndSendOtpChallenge(
      userRecord,
      rawPurpose,
      clientIp
    );

    res.json({
      status: 'ok',
      masked_email: challenge.masked_email,
      expires_at: challenge.expires_at,
      message: challenge.masked_email
        ? `ส่งรหัส OTP 6 หลักไปยัง ${challenge.masked_email} และ Telegram แล้ว`
        : 'สร้างรหัส OTP 6 หลักและแจ้งเตือนเรียบร้อยแล้ว'
    });
  } catch (err) {
    res.status(500).json({ error: 'otp_request_error', message: err.message });
  }
});

/**
 * First-Time Registration & Password Activation for Non-AD Local Users
 */
router.post('/api/auth/register-first-time', authRateLimiter, async (req, res) => {
  try {
    const passedGuards = await checkBotDefenseGuards(req, res, {
      targetResource: '/api/auth/register-first-time',
      checkTiming: true
    });
    if (!passedGuards) return;

    const { identifier, token_or_otp, new_password } = req.body || {};
    const cleanId = String(identifier || '').trim();
    const code = String(token_or_otp || '').trim();
    const pwd = String(new_password || '').trim();
    const clientIp = getClientIp(req);

    if (!cleanId || !code || !pwd) {
      return res.status(400).json({
        error: 'missing_fields',
        message: 'กรุณากรอก Username, รหัสลงทะเบียน/OTP และรหัสผ่านใหม่ให้ครบถ้วน'
      });
    }

    const s = await db.getSystemSettings();
    const users = await db.getCollection('users');
    const userRecord = findUserFlexible(users, cleanId);
    if (!userRecord) {
      return res.status(404).json({ error: 'user_not_found', message: 'ไม่พบบัญชีผู้ใช้งานในระบบ' });
    }
    if (userRecord.active === false) {
      await db.insertAuditLog({
        eventCode: 'SSO-04',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/register-first-time',
        details: { reason: 'inactive_account_blocked' }
      });
      return res.status(403).json({ error: 'account_inactive', message: 'บัญชีนี้ถูกระงับการใช้งาน (SSO-04)' });
    }
    if (await rejectIfAccountExpired(userRecord, req, res, '/api/auth/register-first-time')) {
      return;
    }
    if (isAdManagedAccount(userRecord)) {
      return res.status(403).json({
        error: 'ad_sso_required',
        message: 'บัญชีพนักงาน AD ใช้การล็อกอินผ่าน Central IAM SSO เท่านั้น'
      });
    }

    const nowMs = Date.now();
    const inviteNotExpired =
      userRecord.invite_expires_at && new Date(userRecord.invite_expires_at).getTime() > nowMs;
    const otpNotExpired =
      userRecord.otp_expires_at &&
      new Date(userRecord.otp_expires_at).getTime() > nowMs &&
      Number(userRecord.otp_attempts || 0) < 5;

    const matchesInvite =
      inviteNotExpired &&
      (db.verifyPassword(code, userRecord.invite_token_hash) ||
        db.verifyPassword(code, userRecord.invite_otp_hash));
    const matchesOtpHash = otpNotExpired && db.verifyPassword(code, userRecord.otp_code_hash);

    if (!matchesInvite && matchesOtpHash && userRecord.otp_purpose !== 'register') {
      await db.updateDoc(
        'users',
        userRecord.id,
        { otp_attempts: Number(userRecord.otp_attempts || 0) + 1 },
        userRecord.id
      );
      await db.insertAuditLog({
        eventCode: 'OTP-FAIL',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/register-first-time',
        details: {
          reason: 'otp_purpose_mismatch',
          expected_purpose: 'register',
          actual_purpose: userRecord.otp_purpose || null
        }
      });
      return res.status(400).json({
        error: 'otp_purpose_mismatch',
        message: 'ห้ามนำรหัส OTP ที่ออกสำหรับวัตถุประสงค์อื่นมาใช้ตั้งรหัสผ่านครั้งแรก'
      });
    }

    const matchesOtp = matchesOtpHash && userRecord.otp_purpose === 'register';

    if (!matchesInvite && !matchesOtp) {
      if (userRecord.otp_code_hash) {
        await db.updateDoc(
          'users',
          userRecord.id,
          { otp_attempts: Number(userRecord.otp_attempts || 0) + 1 },
          userRecord.id
        );
      }
      await db.insertAuditLog({
        eventCode: 'OTP-FAIL',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/register-first-time',
        details: { reason: 'invalid_or_expired_invite_otp' }
      });
      return res.status(401).json({
        error: 'invalid_or_expired_token',
        message: 'รหัสเชิญ หรือรหัส OTP ไม่ถูกต้องหรือหมดอายุแล้ว กรุณาขอรหัสใหม่จากผู้ดูแลระบบ'
      });
    }

    if (userRecord.password_hash && userRecord.registration_status !== 'pending_invite' && !matchesInvite) {
      await db.insertAuditLog({
        eventCode: 'OTP-FAIL',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/register-first-time',
        details: { reason: 'already_registered' }
      });
      return res.status(403).json({
        error: 'already_registered',
        message: 'บัญชีนี้ลงทะเบียนและตั้งรหัสผ่านแล้ว กรุณาเข้าสู่ระบบตามปกติ'
      });
    }

    const usernameForCheck = String(userRecord.username || userRecord.uid || userRecord.id).trim();
    const compErr = validatePasswordComplexity(pwd, usernameForCheck);
    if (compErr) {
      return res.status(400).json({ error: 'complexity_violation', message: compErr });
    }

    const nowIso = new Date().toISOString();
    const updatedUser = await db.updateDoc(
      'users',
      userRecord.id,
      {
        password_hash: db.hashPassword(pwd),
        password_changed_at: nowIso,
        must_change_password: false,
        registration_status: 'registered',
        invite_token_hash: null,
        invite_otp_hash: null,
        invite_expires_at: null,
        otp_code_hash: null,
        otp_expires_at: null,
        otp_attempts: 0,
        otp_purpose: null,
        otp_password_verified_at: null,
        otp_password_verified_until: null,
        otp_challenge_token_hash: null
      },
      userRecord.id
    );

    const regIsExternal = isExternalAccount(updatedUser);
    const regHasTotpEnrolled = Boolean(updatedUser.totp_enabled && updatedUser.totp_secret_enc);
    const regRequires2fa =
      updatedUser.otp_enabled === true ||
      regHasTotpEnrolled ||
      (regIsExternal && s.login_otp_external === 'true');
    const requireForcedTotpEnroll =
      regRequires2fa && !regHasTotpEnrolled && s.require_totp_first_login !== 'false';

    if (!requireForcedTotpEnroll) {
      await issueUserSession(req, res, updatedUser, {
        authMethod: 'first_time_register',
        mustChangePassword: false,
        settings: s
      });
    }

    await db.insertAuditLog({
      eventCode: 'USER-REGISTER',
      actorId: userRecord.id,
      actorEmail: userRecord.email || cleanId,
      actorRole: userRecord.role,
      ipAddress: clientIp,
      targetResource: `users/${userRecord.id}`,
      details: {
        username: usernameForCheck,
        kind: userRecord.kind || 'external',
        method: matchesInvite ? 'invite_token_or_otp' : 'self_service_otp',
        totp_enrollment_required: requireForcedTotpEnroll
      }
    });

    if (userRecord.email) {
      await notifier.sendEmailNotification({
        to: userRecord.email,
        subject: '[APEX] ลงทะเบียนเปิดใช้งานบัญชีเรียบร้อยแล้ว',
        text: `บัญชีของคุณ (${usernameForCheck}) ตั้งรหัสผ่านครั้งแรกและเปิดใช้งานในระบบ APEX เรียบร้อยแล้ว`,
        eventType: 'first_time_registration_complete',
        actor: updatedUser,
        ipAddress: clientIp,
        targetResource: `users/${userRecord.id}`
      }).catch(() => {});
    }

    if (s.telegram_enabled === 'true' && s.telegram_notify_user_provision === 'true') {
      await notifier.sendTelegramNotification({
        text: `<b>[APEX Onboarding]</b> ผู้ใช้ลงทะเบียนตั้งรหัสผ่านครั้งแรกสำเร็จ\n• ผู้ใช้: <b>${userRecord.name}</b> (<code>${usernameForCheck}</code>)\n• IP: <code>${clientIp}</code>`,
        chatId: userRecord.telegram_chat_id || '',
        eventType: 'first_time_registration_complete',
        actor: updatedUser,
        ipAddress: clientIp,
        targetResource: `users/${userRecord.id}`
      }).catch(() => {});
    }

    if (requireForcedTotpEnroll) {
      const enrollPayload = await issueFirstLoginTotpEnrollment(req, res, updatedUser, s, {
        verifiedVia: 'registration_invite_otp'
      });
      return res.json({
        ...enrollPayload,
        registration_completed: true
      });
    }

    res.json({
      status: 'ok',
      message: 'ลงทะเบียนตั้งรหัสผ่านครั้งแรกสำเร็จ กำลังเข้าสู่ระบบ...',
      must_change_password: false,
      user: buildAuthUserProfile(updatedUser, false)
    });
  } catch (err) {
    res.status(500).json({ error: 'register_error', message: err.message });
  }
});

/**
 * 2FA Verification Step (Email OTP or TOTP Authenticator) + Trusted Device (7-14 Days)
 */
router.post('/api/auth/otp/verify', authRateLimiter, async (req, res) => {
  try {
    const passedGuards = await checkBotDefenseGuards(req, res, {
      targetResource: '/api/auth/otp/verify',
      checkTiming: false
    });
    if (!passedGuards) return;

    const { identifier, otp_code, method, remember_device, trust_days } = req.body || {};
    const cleanId = String(identifier || '').trim();
    const code = String(otp_code || '').trim();
    const clientIp = getClientIp(req);

    if (!cleanId || !code) {
      return res.status(400).json({ error: 'missing_otp', message: 'กรุณากรอก Username และรหัส OTP 6 หลัก' });
    }

    const s = await db.getSystemSettings();
    const users = await db.getCollection('users');
    const userRecord = findUserFlexible(users, cleanId);
    if (!userRecord) {
      return res.status(401).json({ error: 'invalid_otp', message: 'ข้อมูลไม่ถูกต้อง' });
    }
    if (userRecord.active === false) {
      await db.insertAuditLog({
        eventCode: 'SSO-04',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/otp/verify',
        details: { reason: 'inactive_account_blocked' }
      });
      return res.status(403).json({ error: 'account_inactive', message: 'บัญชีนี้ถูกระงับการใช้งาน (SSO-04)' });
    }
    if (await rejectIfAccountExpired(userRecord, req, res, '/api/auth/otp/verify')) {
      return;
    }

    const hasTotpEnrolled = Boolean(userRecord.totp_enabled && userRecord.totp_secret_enc);
    const requestedMethod = String(method || '').trim().toLowerCase();
    if (requestedMethod && !['totp', 'email'].includes(requestedMethod)) {
      return res.status(400).json({
        error: 'invalid_2fa_method',
        message: 'ช่องทางยืนยันตัวตนไม่ถูกต้อง (รองรับเฉพาะ totp หรือ email)'
      });
    }
    const verifyMethod =
      requestedMethod === 'totp' ||
      (!requestedMethod && hasTotpEnrolled && !userRecord.otp_code_hash)
        ? 'totp'
        : 'email';

    const attempts = Number(userRecord.otp_attempts || 0);

    if (verifyMethod === 'email' && userRecord.otp_code_hash && userRecord.otp_purpose !== 'login_2fa') {
      const nextAttempts = attempts + 1;
      await db.updateDoc('users', userRecord.id, { otp_attempts: nextAttempts }, userRecord.id);
      await db.insertAuditLog({
        eventCode: 'OTP-FAIL',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/otp/verify',
        details: {
          method: 'email',
          reason: 'otp_purpose_mismatch',
          expected_purpose: 'login_2fa',
          actual_purpose: userRecord.otp_purpose || null,
          attempts: nextAttempts
        }
      });
      return res.status(400).json({
        error: 'otp_purpose_mismatch',
        message: 'รหัส OTP นี้ไม่ได้ออกสำหรับการยืนยันตัวตนเข้าสู่ระบบ (2FA) ห้ามใช้ผิดวัตถุประสงค์'
      });
    }

    const suppliedPreAuthToken = getPreAuthChallengeToken(req);
    const pwdVerifiedOk =
      hasVerifiedPasswordSource(userRecord, s) &&
      Boolean(userRecord.otp_challenge_token_hash) &&
      Boolean(suppliedPreAuthToken) &&
      userRecord.otp_password_verified_until &&
      new Date(userRecord.otp_password_verified_until).getTime() > Date.now() &&
      db.verifyPassword(suppliedPreAuthToken, userRecord.otp_challenge_token_hash);
    if (!pwdVerifiedOk) {
      await db.insertAuditLog({
        eventCode: 'OTP-FAIL',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/otp/verify',
        details: { reason: 'password_not_verified_or_challenge_token_mismatch' }
      });
      return res.status(403).json({
        error: 'password_verification_required',
        message: 'กรุณายืนยันรหัสผ่านที่หน้าเข้าสู่ระบบจากอุปกรณ์เดียวกันให้ผ่านก่อนใช้รหัส 2FA OTP'
      });
    }

    if (attempts >= 5) {
      return res.status(429).json({
        error: 'otp_max_attempts',
        message: 'กรอกรหัส 2FA/OTP ผิดเกิน 5 ครั้ง กรุณาเข้าสู่ระบบหรือขอรหัส OTP ใหม่'
      });
    }

    let totpMatchedStep = null;

    if (verifyMethod === 'totp') {
      if (!hasTotpEnrolled) {
        return res.status(400).json({
          error: 'totp_not_enrolled',
          message: 'บัญชีนี้ยังไม่ได้เปิดใช้งานแอป Authenticator (TOTP)'
        });
      }
      const plainSecret = totp.decryptTotpSecret(userRecord.totp_secret_enc);
      const totpRes = totp.verifyTotpCode(plainSecret, code, {
        lastUsedStep: userRecord.totp_last_used_step ?? null
      });
      if (!totpRes.ok) {
        await db.updateDoc('users', userRecord.id, { otp_attempts: attempts + 1 }, userRecord.id);
        await db.insertAuditLog({
          eventCode: 'OTP-FAIL',
          actorId: userRecord.id,
          actorEmail: userRecord.email || cleanId,
          actorRole: userRecord.role,
          ipAddress: clientIp,
          targetResource: '/api/auth/otp/verify',
          details: {
            method: 'totp',
            reason: totpRes.reason,
            attempts: attempts + 1
          }
        });
        return res.status(401).json({
          error: totpRes.reason === 'totp_code_replayed' ? 'otp_replayed' : 'invalid_otp',
          message:
            totpRes.reason === 'totp_code_replayed'
              ? 'รหัส Authenticator นี้ถูกใช้งานไปแล้ว กรุณารอรหัสชุดถัดไป (30 วินาที)'
              : 'รหัส Authenticator (TOTP) 6 หลักไม่ถูกต้อง'
        });
      }
      totpMatchedStep = totpRes.matchedStep;
    } else {
      if (
        !userRecord.otp_code_hash ||
        !userRecord.otp_expires_at ||
        new Date(userRecord.otp_expires_at).getTime() <= Date.now()
      ) {
        return res.status(401).json({
          error: 'otp_expired',
          message: 'รหัส OTP หมดอายุหรือยังไม่ได้ขอรหัส กรุณาขอรหัส OTP ใหม่'
        });
      }

      if (!db.verifyPassword(code, userRecord.otp_code_hash)) {
        await db.updateDoc('users', userRecord.id, { otp_attempts: attempts + 1 }, userRecord.id);
        await db.insertAuditLog({
          eventCode: 'OTP-FAIL',
          actorId: userRecord.id,
          actorEmail: userRecord.email || cleanId,
          actorRole: userRecord.role,
          ipAddress: clientIp,
          targetResource: '/api/auth/otp/verify',
          details: { method: 'email', attempts: attempts + 1 }
        });
        return res.status(401).json({ error: 'invalid_otp', message: 'รหัส OTP ไม่ถูกต้อง' });
      }
    }

    // SECURITY FIX (PR #17): After existing Email OTP succeeds, require TOTP enrollment
    // before issuing a session when require_totp_first_login is enabled and TOTP is unenrolled.
    const requireEnrollAfterEmailOtp =
      verifyMethod === 'email' &&
      !isAdManagedAccount(userRecord) &&
      !hasTotpEnrolled &&
      s.require_totp_first_login !== 'false';
    if (requireEnrollAfterEmailOtp) {
      await db.insertAuditLog({
        eventCode: 'OTP-VERIFY',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/otp/verify',
        details: {
          username: userRecord.username || userRecord.id,
          method: 'email',
          stage: 'pre_totp_enrollment_verified'
        }
      });
      const enrollPayload = await issueFirstLoginTotpEnrollment(req, res, userRecord, s, {
        verifiedVia: 'email_otp'
      });
      return res.json({
        ...enrollPayload,
        email_otp_verified: true
      });
    }

    const clearedUser = await db.updateDoc(
      'users',
      userRecord.id,
      {
        otp_code_hash: null,
        otp_expires_at: null,
        otp_attempts: 0,
        otp_purpose: null,
        otp_password_verified_at: null,
        otp_password_verified_until: null,
        otp_challenge_token_hash: null,
        ...(totpMatchedStep !== null ? { totp_last_used_step: totpMatchedStep } : {})
      },
      userRecord.id
    );

    const isAdUser = isAdManagedAccount(clearedUser);
    let mustChangePassword = false;
    let passwordExpired = false;
    let daysLeft = 90;
    if (!isAdUser) {
      const expiry = checkPasswordExpiry90Days(clearedUser.password_changed_at, clearedUser.createdAt);
      passwordExpired = expiry.expired;
      daysLeft = expiry.daysLeft;
      mustChangePassword = Boolean(clearedUser.must_change_password) || expiry.expired;
    }

    const extraCookies = [clearOtpChallengeCookie(req)];
    let trustedInfo = null;
    if (remember_device === true && s.trusted_device_enabled === 'true') {
      const resolvedDays = clampTrustDays(trust_days, Number(s.trusted_device_days) || 14);
      trustedInfo = await createTrustedDeviceForUser(req, clearedUser, resolvedDays, clientIp);
      extraCookies.push(trustedInfo.cookieHeader);
    }

    await issueUserSession(req, res, clearedUser, {
      authMethod: verifyMethod === 'totp' ? 'local_totp_2fa' : 'local_otp_2fa',
      mustChangePassword,
      settings: s,
      extraCookies
    });

    await db.insertAuditLog({
      eventCode: 'OTP-VERIFY',
      actorId: clearedUser.id,
      actorEmail: clearedUser.email || cleanId,
      actorRole: clearedUser.role,
      ipAddress: clientIp,
      targetResource: '/api/auth/otp/verify',
      details: {
        username: clearedUser.username || clearedUser.id,
        method: verifyMethod,
        trusted_device_issued: Boolean(trustedInfo),
        ...(trustedInfo ? { trust_days: trustedInfo.trustDays, device_id: trustedInfo.deviceId } : {})
      }
    });

    if (s.telegram_enabled === 'true' && s.telegram_notify_login === 'true') {
      await notifier.sendTelegramNotification({
        text: `<b>[APEX Login 2FA (${verifyMethod.toUpperCase()})]</b> เข้าสู่ระบบสำเร็จ\n• ผู้ใช้: <b>${clearedUser.name}</b> (<code>${clearedUser.username || clearedUser.id}</code>)\n• IP: <code>${clientIp}</code>`,
        eventType: 'login_otp_verified',
        actor: clearedUser,
        ipAddress: clientIp,
        targetResource: '/api/auth/otp/verify'
      }).catch(() => {});
    }

    res.json({
      status: 'ok',
      method: verifyMethod,
      message: `ยืนยันตัวตน 2 ชั้นสำเร็จในชื่อ ${clearedUser.name}`,
      must_change_password: mustChangePassword,
      password_expired: passwordExpired,
      password_days_left: daysLeft,
      trusted_device_issued: Boolean(trustedInfo),
      trusted_device_expires_at: trustedInfo ? trustedInfo.expiresAt : null,
      trusted_device_days: trustedInfo ? trustedInfo.trustDays : null,
      user: buildAuthUserProfile(clearedUser, isAdUser)
    });
  } catch (err) {
    res.status(500).json({ error: 'otp_verify_error', message: err.message });
  }
});

// ============================================================================
// Self-Service 2FA (TOTP Authenticator + Email OTP) & Trusted Device (7-14d)
// ============================================================================

async function issueFirstLoginTotpEnrollment(
  req,
  res,
  userRecord,
  settings,
  { verifiedVia = 'email_otp' } = {}
) {
  const nowIso = new Date().toISOString();
  const pwdVerifiedUntil = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  const preAuthToken = crypto.randomBytes(32).toString('hex');
  const secret = totp.generateTotpSecret(20);
  const accountName = userRecord.username || userRecord.uid || userRecord.email || userRecord.id;
  const issuer = 'APEX Window Asia';
  const otpauthUri = totp.buildOtpAuthUri({ issuer, accountName, secretBase32: secret });
  const qrSvg = totp.generateQrSvg(otpauthUri, { size: 220, margin: 4 });

  await db.updateDoc(
    'users',
    userRecord.id,
    {
      totp_pending_secret_enc: totp.encryptTotpSecret(secret),
      totp_enroll_verified_at: nowIso,
      totp_enroll_verified_via: verifiedVia,
      otp_password_verified_at: nowIso,
      otp_password_verified_until: pwdVerifiedUntil,
      otp_challenge_token_hash: db.hashPassword(preAuthToken),
      otp_attempts: 0,
      otp_code_hash: null,
      otp_expires_at: null,
      otp_purpose: null
    },
    userRecord.id
  );

  const defaultTrustDays = clampTrustDays(settings?.trusted_device_days, 14);
  res.setHeader('Set-Cookie', buildOtpChallengeCookie(req, preAuthToken, 600));
  return {
    status: 'totp_enrollment_required',
    otp_required: true,
    totp_enrollment_required: true,
    method: 'totp_enroll',
    available_methods: ['totp_enroll'],
    totp_enabled: false,
    preferred_2fa_method: 'totp',
    pre_auth_token: preAuthToken,
    identifier: userRecord.username || userRecord.id,
    issuer,
    account_name: accountName,
    manual_secret: totp.formatManualSecret(secret),
    otpauth_uri: otpauthUri,
    qr_svg: qrSvg,
    expires_at: pwdVerifiedUntil,
    trusted_device_enabled: settings?.trusted_device_enabled === 'true',
    trusted_device_default_days: defaultTrustDays,
    trusted_device_min_days: 7,
    trusted_device_max_days: 14,
    message: 'กรุณาสแกน QR Code ด้วย Google Authenticator และกรอกรหัส 6 หลักเพื่อผูก 2FA ก่อนเข้าใช้งานครั้งแรก'
  };
}

/**
 * Forced First-Login Google Authenticator (TOTP) Enrollment (Pre-Auth, bound to pre_auth_token)
 */
router.post('/api/auth/totp/enroll-first-login', authRateLimiter, async (req, res) => {
  try {
    const passedGuards = await checkBotDefenseGuards(req, res, {
      targetResource: '/api/auth/totp/enroll-first-login',
      checkTiming: false
    });
    if (!passedGuards) return;

    const { identifier, totp_code, otp_code, remember_device, trust_days } = req.body || {};
    const cleanId = String(identifier || '').trim();
    const code = String(totp_code || otp_code || '').trim();
    const clientIp = getClientIp(req);

    if (!cleanId || !code) {
      return res.status(400).json({
        error: 'missing_totp',
        message: 'กรุณาระบุ Username และรหัส 6 หลักจากแอป Google Authenticator'
      });
    }

    const s = await db.getSystemSettings();
    const users = await db.getCollection('users');
    const userRecord = findUserFlexible(users, cleanId);
    if (!userRecord) {
      return res.status(401).json({ error: 'invalid_otp', message: 'ข้อมูลไม่ถูกต้อง' });
    }
    if (userRecord.active === false) {
      await db.insertAuditLog({
        eventCode: 'SSO-04',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/totp/enroll-first-login',
        details: { reason: 'inactive_account_blocked' }
      });
      return res.status(403).json({ error: 'account_inactive', message: 'บัญชีนี้ถูกระงับการใช้งาน (SSO-04)' });
    }
    if (await rejectIfAccountExpired(userRecord, req, res, '/api/auth/totp/enroll-first-login')) {
      return;
    }
    if (isAdManagedAccount(userRecord)) {
      return res.status(403).json({
        error: 'ad_sso_required',
        message: 'บัญชีพนักงาน AD ใช้การยืนยันตัวตนผ่าน Central IAM SSO ไม่สามารถผูก Local TOTP ได้'
      });
    }

    const suppliedPreAuthToken = getPreAuthChallengeToken(req);
    const pwdVerifiedOk =
      hasVerifiedPasswordSource(userRecord, s) &&
      Boolean(userRecord.otp_challenge_token_hash) &&
      Boolean(suppliedPreAuthToken) &&
      userRecord.otp_password_verified_until &&
      new Date(userRecord.otp_password_verified_until).getTime() > Date.now() &&
      db.verifyPassword(suppliedPreAuthToken, userRecord.otp_challenge_token_hash);
    if (!pwdVerifiedOk) {
      await db.insertAuditLog({
        eventCode: 'OTP-FAIL',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/totp/enroll-first-login',
        details: { reason: 'password_not_verified_or_challenge_token_mismatch' }
      });
      return res.status(403).json({
        error: 'password_verification_required',
        message: 'กรุณายืนยันรหัสผ่านที่หน้าเข้าสู่ระบบจากอุปกรณ์เดียวกันให้ผ่านก่อนผูก Google Authenticator'
      });
    }

    const attempts = Number(userRecord.otp_attempts || 0);
    if (attempts >= 5) {
      return res.status(429).json({
        error: 'otp_max_attempts',
        message: 'กรอกรหัส Authenticator ผิดเกิน 5 ครั้ง กรุณากลับไปเข้าสู่ระบบใหม่'
      });
    }

    if (!userRecord.totp_enroll_verified_at || !userRecord.totp_pending_secret_enc) {
      await db.insertAuditLog({
        eventCode: 'OTP-FAIL',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/totp/enroll-first-login',
        details: { reason: 'existing_otp_verification_required_before_totp_enroll' }
      });
      return res.status(403).json({
        error: 'otp_verification_required',
        message: 'กรุณายืนยันรหัส Email OTP เดิมให้ผ่านก่อนผูกแอป Google Authenticator'
      });
    }

    const plainSecret = totp.decryptTotpSecret(userRecord.totp_pending_secret_enc);
    const check = totp.verifyTotpCode(plainSecret, code);
    if (!check.ok) {
      await db.updateDoc('users', userRecord.id, { otp_attempts: attempts + 1 }, userRecord.id);
      await db.insertAuditLog({
        eventCode: 'OTP-FAIL',
        actorId: userRecord.id,
        actorEmail: userRecord.email || cleanId,
        actorRole: userRecord.role,
        ipAddress: clientIp,
        targetResource: '/api/auth/totp/enroll-first-login',
        details: {
          method: 'totp_first_enroll',
          reason: check.reason,
          attempts: attempts + 1
        }
      });
      return res.status(401).json({
        error: 'invalid_otp',
        message: 'รหัส 6 หลักจากแอป Google Authenticator ไม่ถูกต้อง กรุณาตรวจสอบเวลาบนมือถือแล้วลองใหม่'
      });
    }

    const nowIso = new Date().toISOString();
    const updatedUser = await db.updateDoc(
      'users',
      userRecord.id,
      {
        totp_secret_enc: userRecord.totp_pending_secret_enc,
        totp_pending_secret_enc: null,
        totp_enroll_verified_at: null,
        totp_enroll_verified_via: null,
        totp_enabled: true,
        otp_enabled: true,
        preferred_2fa_method: 'totp',
        totp_enrolled_at: nowIso,
        totp_last_used_step: check.matchedStep,
        otp_code_hash: null,
        otp_expires_at: null,
        otp_attempts: 0,
        otp_purpose: null,
        otp_password_verified_at: null,
        otp_password_verified_until: null,
        otp_challenge_token_hash: null
      },
      userRecord.id
    );

    const expiry = checkPasswordExpiry90Days(updatedUser.password_changed_at, updatedUser.createdAt);
    const passwordExpired = expiry.expired;
    const daysLeft = expiry.daysLeft;
    const mustChangePassword = Boolean(updatedUser.must_change_password) || expiry.expired;

    const extraCookies = [clearOtpChallengeCookie(req)];
    let trustedInfo = null;
    if (remember_device === true && s.trusted_device_enabled === 'true') {
      const resolvedDays = clampTrustDays(trust_days, Number(s.trusted_device_days) || 14);
      trustedInfo = await createTrustedDeviceForUser(req, updatedUser, resolvedDays, clientIp);
      extraCookies.push(trustedInfo.cookieHeader);
    }

    await issueUserSession(req, res, updatedUser, {
      authMethod: 'local_totp_first_enroll',
      mustChangePassword,
      settings: s,
      extraCookies
    });

    await db.insertAuditLog({
      eventCode: 'TOTP-ENROLL',
      actorId: updatedUser.id,
      actorEmail: updatedUser.email || cleanId,
      actorRole: updatedUser.role,
      ipAddress: clientIp,
      targetResource: `users/${updatedUser.id}`,
      details: {
        username: updatedUser.username || updatedUser.id,
        stage: 'first_login_forced',
        verified_via: userRecord.totp_enroll_verified_via || 'unknown',
        preferred_2fa_method: 'totp',
        trusted_device_issued: Boolean(trustedInfo),
        ...(trustedInfo ? { trust_days: trustedInfo.trustDays, device_id: trustedInfo.deviceId } : {})
      }
    });

    if (s.telegram_enabled === 'true' && s.telegram_notify_login === 'true') {
      await notifier.sendTelegramNotification({
        text: `<b>[APEX Login 2FA TOTP Enrolled]</b> ผูก Google Authenticator ครั้งแรกและเข้าสู่ระบบสำเร็จ\n• ผู้ใช้: <b>${updatedUser.name}</b> (<code>${updatedUser.username || updatedUser.id}</code>)\n• IP: <code>${clientIp}</code>`,
        eventType: 'login_totp_first_enroll',
        actor: updatedUser,
        ipAddress: clientIp,
        targetResource: '/api/auth/totp/enroll-first-login'
      }).catch(() => {});
    }

    res.json({
      status: 'ok',
      totp_enabled: true,
      preferred_2fa_method: 'totp',
      totp_enrolled_at: nowIso,
      message: `ผูก Google Authenticator สำเร็จ และเข้าสู่ระบบในชื่อ ${updatedUser.name}`,
      must_change_password: mustChangePassword,
      password_expired: passwordExpired,
      password_days_left: daysLeft,
      trusted_device_issued: Boolean(trustedInfo),
      trusted_device_expires_at: trustedInfo ? trustedInfo.expiresAt : null,
      trusted_device_days: trustedInfo ? trustedInfo.trustDays : null,
      user: buildAuthUserProfile(updatedUser, false)
    });
  } catch (err) {
    res.status(500).json({ error: 'totp_enroll_first_login_error', message: err.message });
  }
});

async function resolveAuthenticatedLocalUser(req, res) {
  if (!req.apexAuthenticated || !req.apexUser) {
    res.status(401).json({ error: 'unauthorized', message: 'กรุณาเข้าสู่ระบบก่อนดำเนินการ' });
    return null;
  }
  const users = await db.getCollection('users');
  const userRecord = users.find(u => u.id === req.apexUser.id);
  if (!userRecord) {
    res.status(404).json({ error: 'user_not_found', message: 'ไม่พบบัญชีผู้ใช้' });
    return null;
  }
  if (isAdManagedAccount(userRecord)) {
    res.status(403).json({
      error: 'ad_sso_required',
      message: 'บัญชีพนักงาน AD ใช้การยืนยันตัวตนผ่าน Central IAM SSO ไม่สามารถตั้งค่า 2FA Local/TOTP ได้'
    });
    return null;
  }
  return userRecord;
}

router.get('/api/auth/2fa/status', async (req, res) => {
  try {
    if (!req.apexAuthenticated || !req.apexUser) {
      return res.status(401).json({ error: 'unauthorized', message: 'กรุณาเข้าสู่ระบบก่อน' });
    }
    const users = await db.getCollection('users');
    const userRecord = users.find(u => u.id === req.apexUser.id);
    if (!userRecord) {
      return res.status(404).json({ error: 'user_not_found' });
    }
    const s = await db.getSystemSettings();
    const isAdUser = isAdManagedAccount(userRecord);
    const hasTotp = Boolean(userRecord.totp_enabled && userRecord.totp_secret_enc);
    const devices = await db.listUserTrustedDevices(userRecord);
    const currentCookie = getTrustedDeviceCookieParts(req);

    res.json({
      status: 'ok',
      username: userRecord.username || userRecord.id,
      name: userRecord.name || userRecord.id,
      use_ad_auth: isAdUser,
      otp_enabled: Boolean(userRecord.otp_enabled),
      totp_enabled: hasTotp,
      totp_enrolled_at: userRecord.totp_enrolled_at || null,
      preferred_2fa_method: userRecord.preferred_2fa_method || (hasTotp ? 'totp' : 'email'),
      available_methods: isAdUser ? [] : hasTotp ? ['totp', 'email'] : ['email'],
      account_expires_at: userRecord.account_expires_at || null,
      trusted_device_enabled: s.trusted_device_enabled === 'true',
      trusted_device_days: clampTrustDays(s.trusted_device_days, 14),
      trusted_devices: devices.map(d => ({
        ...d,
        is_current: Boolean(currentCookie && currentCookie.deviceId === d.device_id)
      }))
    });
  } catch (err) {
    res.status(500).json({ error: '2fa_status_error', message: err.message });
  }
});

router.post('/api/auth/totp/setup', async (req, res) => {
  try {
    const userRecord = await resolveAuthenticatedLocalUser(req, res);
    if (!userRecord) return;
    const secret = totp.generateTotpSecret(20);
    const accountName = userRecord.username || userRecord.uid || userRecord.email || userRecord.id;
    const issuer = 'APEX Window Asia';
    const otpauthUri = totp.buildOtpAuthUri({ issuer, accountName, secretBase32: secret });
    const qrSvg = totp.generateQrSvg(otpauthUri, { size: 220, margin: 4 });

    await db.updateDoc(
      'users',
      userRecord.id,
      { totp_pending_secret_enc: totp.encryptTotpSecret(secret) },
      userRecord.id
    );

    res.json({
      status: 'ok',
      issuer,
      account_name: accountName,
      manual_secret: totp.formatManualSecret(secret),
      otpauth_uri: otpauthUri,
      qr_svg: qrSvg
    });
  } catch (err) {
    res.status(500).json({ error: 'totp_setup_error', message: err.message });
  }
});

router.post('/api/auth/totp/verify-setup', async (req, res) => {
  try {
    const userRecord = await resolveAuthenticatedLocalUser(req, res);
    if (!userRecord) return;
    const code = String(req.body?.totp_code || req.body?.otp_code || '').trim();
    if (!code) {
      return res.status(400).json({ error: 'missing_totp', message: 'กรุณากรอกรหัส 6 หลักจากแอป Authenticator' });
    }
    if (!userRecord.totp_pending_secret_enc) {
      return res.status(400).json({ error: 'no_pending_totp', message: 'กรุณากดสร้าง QR Code ใหม่ก่อนยืนยัน' });
    }

    const plainSecret = totp.decryptTotpSecret(userRecord.totp_pending_secret_enc);
    const check = totp.verifyTotpCode(plainSecret, code);
    if (!check.ok) {
      return res.status(400).json({
        error: 'invalid_totp',
        message: 'รหัส 6 หลักจากแอป Authenticator ไม่ถูกต้อง กรุณาตรวจสอบเวลาบนมือถือแล้วลองใหม่'
      });
    }

    // Do not activate the new TOTP secret if revocation fails.
    await db.deleteUserTrustedDevices([userRecord.id, userRecord.uid, userRecord.username, userRecord.email]);

    const nowIso = new Date().toISOString();
    await db.updateDoc(
      'users',
      userRecord.id,
      {
        totp_secret_enc: userRecord.totp_pending_secret_enc,
        totp_pending_secret_enc: null,
        totp_enabled: true,
        otp_enabled: true,
        preferred_2fa_method: 'totp',
        totp_enrolled_at: nowIso,
        totp_last_used_step: check.matchedStep
      },
      userRecord.id
    );

    res.setHeader('Set-Cookie', clearTrustedDeviceCookie(req));

    await db.insertAuditLog({
      eventCode: 'TOTP-ENROLL',
      actorId: userRecord.id,
      actorEmail: userRecord.email || '',
      actorRole: userRecord.role,
      ipAddress: getClientIp(req),
      targetResource: `users/${userRecord.id}`,
      details: { username: userRecord.username || userRecord.id, preferred_2fa_method: 'totp', trusted_devices_revoked: true }
    });

    res.json({
      status: 'ok',
      totp_enabled: true,
      preferred_2fa_method: 'totp',
      totp_enrolled_at: nowIso,
      trusted_devices_revoked: true,
      message: 'ผูกแอป Authenticator (TOTP) เรียบร้อยแล้ว และตั้งเป็นช่องทาง 2FA หลักของคุณ'
    });
  } catch (err) {
    res.status(500).json({ error: 'totp_verify_setup_error', message: err.message });
  }
});

router.post('/api/auth/2fa/preference', async (req, res) => {
  try {
    const userRecord = await resolveAuthenticatedLocalUser(req, res);
    if (!userRecord) return;
    const method = String(req.body?.method || '').trim().toLowerCase();
    if (!['totp', 'email'].includes(method)) {
      return res.status(400).json({
        error: 'invalid_2fa_method',
        message: 'ช่องทาง 2FA ต้องเป็น totp หรือ email เท่านั้น'
      });
    }
    if (method === 'totp' && !(userRecord.totp_enabled && userRecord.totp_secret_enc)) {
      return res.status(400).json({
        error: 'totp_not_enrolled',
        message: 'กรุณาผูกแอป Authenticator (TOTP) ก่อนเลือกใช้เป็นช่องทางหลัก'
      });
    }
    await db.updateDoc('users', userRecord.id, { preferred_2fa_method: method }, userRecord.id);
    await db.insertAuditLog({
      eventCode: '2FA-PREF-UPDATE',
      actorId: userRecord.id,
      actorEmail: userRecord.email || '',
      actorRole: userRecord.role,
      ipAddress: getClientIp(req),
      targetResource: `users/${userRecord.id}`,
      details: { preferred_2fa_method: method }
    });
    res.json({
      status: 'ok',
      preferred_2fa_method: method,
      message:
        method === 'totp'
          ? 'ตั้งค่าช่องทาง 2FA หลักเป็น Authenticator App (TOTP) แล้ว'
          : 'ตั้งค่าช่องทาง 2FA หลักเป็น Email OTP แล้ว'
    });
  } catch (err) {
    res.status(500).json({ error: '2fa_pref_error', message: err.message });
  }
});

router.post('/api/auth/totp/disable', async (req, res) => {
  try {
    const userRecord = await resolveAuthenticatedLocalUser(req, res);
    if (!userRecord) return;
    const pwd = String(req.body?.password || '');
    if (!pwd) {
      return res.status(400).json({ error: 'missing_password', message: 'กรุณายืนยันรหัสผ่านปัจจุบันก่อนยกเลิก Authenticator' });
    }
    const s = await db.getSystemSettings();
    let pwdOk = false;
    if (userRecord.password_hash) {
      pwdOk = db.verifyPassword(pwd, userRecord.password_hash);
    } else if (isPrimaryAdminUser(userRecord) && s.admin_password_hash) {
      pwdOk = db.verifyPassword(pwd, s.admin_password_hash);
    }
    if (!pwdOk) {
      return res.status(401).json({ error: 'invalid_password', message: 'รหัสผ่านปัจจุบันไม่ถูกต้อง' });
    }

    await db.updateDoc(
      'users',
      userRecord.id,
      {
        totp_enabled: false,
        totp_secret_enc: null,
        totp_pending_secret_enc: null,
        totp_last_used_step: null,
        totp_enrolled_at: null,
        preferred_2fa_method: 'email'
      },
      userRecord.id
    );
    await db.deleteUserTrustedDevices([userRecord.id, userRecord.uid, userRecord.username, userRecord.email]).catch(() => {});

    await db.insertAuditLog({
      eventCode: 'TOTP-DISABLE',
      actorId: userRecord.id,
      actorEmail: userRecord.email || '',
      actorRole: userRecord.role,
      ipAddress: getClientIp(req),
      targetResource: `users/${userRecord.id}`,
      details: { username: userRecord.username || userRecord.id }
    });

    res.setHeader('Set-Cookie', clearTrustedDeviceCookie(req));
    res.json({
      status: 'ok',
      totp_enabled: false,
      preferred_2fa_method: 'email',
      message: 'ยกเลิกการผูก Authenticator (TOTP) และอุปกรณ์ที่จดจำไว้ทั้งหมดเรียบร้อยแล้ว'
    });
  } catch (err) {
    res.status(500).json({ error: 'totp_disable_error', message: err.message });
  }
});

router.get('/api/auth/trusted-devices', async (req, res) => {
  try {
    if (!req.apexAuthenticated || !req.apexUser) {
      return res.status(401).json({ error: 'unauthorized' });
    }
    const devices = await db.listUserTrustedDevices(req.apexUser);
    const currentCookie = getTrustedDeviceCookieParts(req);
    res.json({
      status: 'ok',
      trusted_devices: devices.map(d => ({
        ...d,
        is_current: Boolean(currentCookie && currentCookie.deviceId === d.device_id)
      }))
    });
  } catch (err) {
    res.status(500).json({ error: 'trusted_devices_error', message: err.message });
  }
});

router.delete('/api/auth/trusted-devices/:deviceId', async (req, res) => {
  try {
    if (!req.apexAuthenticated || !req.apexUser) {
      return res.status(401).json({ error: 'unauthorized' });
    }
    const deviceId = String(req.params.deviceId || '').trim();
    const removed = await db.deleteTrustedDevice(deviceId, req.apexUser.id);
    if (!removed) {
      return res.status(404).json({ error: 'device_not_found', message: 'ไม่พบอุปกรณ์ที่ต้องการยกเลิก' });
    }
    await db.insertAuditLog({
      eventCode: 'TRUSTED-DEVICE-REVOKE',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email || '',
      actorRole: req.apexUser.role,
      ipAddress: getClientIp(req),
      targetResource: `users/${req.apexUser.id}/trusted_devices/${deviceId}`,
      details: { scope: 'single_device', device_id: deviceId }
    });
    const currentCookie = getTrustedDeviceCookieParts(req);
    if (currentCookie && currentCookie.deviceId === deviceId) {
      res.setHeader('Set-Cookie', clearTrustedDeviceCookie(req));
    }
    res.json({ status: 'ok', message: 'ยกเลิกการจดจำอุปกรณ์เรียบร้อยแล้ว' });
  } catch (err) {
    res.status(500).json({ error: 'revoke_device_error', message: err.message });
  }
});

router.delete('/api/auth/trusted-devices', async (req, res) => {
  try {
    if (!req.apexAuthenticated || !req.apexUser) {
      return res.status(401).json({ error: 'unauthorized' });
    }
    const count = await db.deleteUserTrustedDevices([
      req.apexUser.id,
      req.apexUser.uid,
      req.apexUser.username,
      req.apexUser.email
    ]);
    await db.insertAuditLog({
      eventCode: 'TRUSTED-DEVICE-REVOKE',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email || '',
      actorRole: req.apexUser.role,
      ipAddress: getClientIp(req),
      targetResource: `users/${req.apexUser.id}/trusted_devices`,
      details: { scope: 'all_devices', revoked_count: count }
    });
    res.setHeader('Set-Cookie', clearTrustedDeviceCookie(req));
    res.json({ status: 'ok', revoked_count: count, message: 'ยกเลิกการจดจำอุปกรณ์ทั้งหมดเรียบร้อยแล้ว' });
  } catch (err) {
    res.status(500).json({ error: 'revoke_all_devices_error', message: err.message });
  }
});

router.post('/api/v1/users/:id/reset-totp', async (req, res) => {
  try {
    if (!req.apexUser?.permissions?.includes('users')) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบเท่านั้น' });
    }
    const users = await db.getCollection('users');
    const target = users.find(u => u.id === req.params.id);
    if (!target) {
      return res.status(404).json({ error: 'user_not_found', message: 'ไม่พบบัญชีผู้ใช้' });
    }
    await db.updateDoc(
      'users',
      target.id,
      {
        totp_enabled: false,
        totp_secret_enc: null,
        totp_pending_secret_enc: null,
        totp_last_used_step: null,
        totp_enrolled_at: null,
        preferred_2fa_method: 'email'
      },
      req.apexUser.id
    );
    await db.deleteUserTrustedDevices([target.id, target.uid, target.username, target.email]).catch(() => {});
    await db.insertAuditLog({
      eventCode: 'TOTP-RESET',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email || '',
      actorRole: req.apexUser.role,
      ipAddress: getClientIp(req),
      targetResource: `users/${target.id}`,
      details: { target_username: target.username || target.id }
    });
    res.json({
      status: 'ok',
      message: `รีเซ็ตแอป Authenticator (TOTP) และอุปกรณ์ที่จดจำไว้ของ ${target.name || target.id} เรียบร้อยแล้ว`
    });
  } catch (err) {
    res.status(500).json({ error: 'reset_totp_error', message: err.message });
  }
});

router.post('/api/v1/users/:id/revoke-trusted-devices', async (req, res) => {
  try {
    if (!req.apexUser?.permissions?.includes('users')) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบเท่านั้น' });
    }
    const users = await db.getCollection('users');
    const target = users.find(u => u.id === req.params.id);
    if (!target) {
      return res.status(404).json({ error: 'user_not_found', message: 'ไม่พบบัญชีผู้ใช้' });
    }
    const count = await db.deleteUserTrustedDevices([target.id, target.uid, target.username, target.email]);
    await db.insertAuditLog({
      eventCode: 'TRUSTED-DEVICE-REVOKE',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email || '',
      actorRole: req.apexUser.role,
      ipAddress: getClientIp(req),
      targetResource: `users/${target.id}/trusted_devices`,
      details: { scope: 'admin_revoke_all', target_username: target.username || target.id, revoked_count: count }
    });
    res.json({
      status: 'ok',
      revoked_count: count,
      message: `ยกเลิกอุปกรณ์ที่จดจำไว้ของ ${target.name || target.id} (${count} อุปกรณ์) เรียบร้อยแล้ว`
    });
  } catch (err) {
    res.status(500).json({ error: 'revoke_user_devices_error', message: err.message });
  }
});

async function findActiveProjectsForUser(userRecord) {
  const projects = await db.getCollection('projects');
  const openings = await db.getCollection('openings');

  function isProjectDone(code) {
    const proj = projects.find(p => p && (p.id === code || p.code === code));
    const projOpenings = openings.filter(o => o && o.project === code);
    if (!proj && projOpenings.length === 0) return true;
    if (proj?.closedAt) return true;
    if (projOpenings.length > 0 && projOpenings.every(o => Number(o.stage || 0) >= 7)) return true;
    return false;
  }

  let candidateCodes = [];
  if (userRecord.projects === 'all') {
    const codeSet = new Set();
    for (const p of projects) {
      const c = String(p?.id || p?.code || '').trim();
      if (c) codeSet.add(c);
    }
    for (const o of openings) {
      const c = String(o?.project || '').trim();
      if (c) codeSet.add(c);
    }
    candidateCodes = Array.from(codeSet);
  } else if (Array.isArray(userRecord.projects)) {
    candidateCodes = Array.from(
      new Set(userRecord.projects.map(c => String(c || '').trim()).filter(Boolean))
    );
  }

  return candidateCodes.filter(code => !isProjectDone(code));
}

async function summarizeUserBusinessTransactions(userRecord) {
  const keys = new Set(
    [userRecord.id, userRecord.uid, userRecord.username, userRecord.email, userRecord.name]
      .filter(Boolean)
      .map(v => String(v).trim().toLowerCase())
  );
  if (keys.size === 0) return { totalCount: 0, collections: {} };

  const scanCols = [
    'openings',
    'ncrs',
    'claims',
    'dailies',
    'issues',
    'timesheets',
    'handovers',
    'drawings',
    'engagements',
    'bids',
    'cinvoices',
    'labor'
  ];
  const actorFields = [
    'updatedBy',
    'createdBy',
    'openedBy',
    'closedBy',
    'by',
    'submittedBy',
    'owner',
    'signer'
  ];
  const collections = {};
  let totalCount = 0;

  for (const col of scanCols) {
    const docs = await db.getCollection(col);
    let colCount = 0;
    for (const doc of docs) {
      if (!doc || typeof doc !== 'object') continue;
      let matched = actorFields.some(f => {
        const val = doc[f];
        return val && keys.has(String(val).trim().toLowerCase());
      });
      if (!matched && Array.isArray(doc.history)) {
        matched = doc.history.some(h => h?.by && keys.has(String(h.by).trim().toLowerCase()));
      }
      if (matched) colCount += 1;
    }
    if (colCount > 0) {
      collections[col] = colCount;
      totalCount += colCount;
    }
  }

  return { totalCount, collections };
}

async function handleDeleteExternalUser(req, res) {
  try {
    const user = req.apexUser;
    const isStrictNonImpersonatingAdmin = Boolean(
      req.apexAuthenticated &&
        user &&
        ['admin', 'super_admin'].includes(String(user.role || '').toLowerCase()) &&
        Array.isArray(user.permissions) &&
        user.permissions.includes('users') &&
        user.id === (user.realUserId || user.id)
    );
    if (!isStrictNonImpersonatingAdmin) {
      return res.status(403).json({
        error: 'forbidden',
        message: 'เฉพาะผู้ดูแลระบบ (Admin) ที่มีสิทธิ์จัดการผู้ใช้เท่านั้นที่สามารถลบบัญชีภายนอกได้'
      });
    }

    const rawId = String(req.params.id || '').trim();
    const users = await db.getCollection('users');
    const target = users.find(u => u && u.id === rawId) || findUserFlexible(users, rawId);
    if (!target) {
      return res.status(404).json({ error: 'user_not_found', message: 'ไม่พบบัญชีผู้ใช้งานที่ต้องการลบ' });
    }
    if (isPrimaryAdminUser(target)) {
      return res.status(403).json({
        error: 'forbidden',
        message: 'ไม่อนุญาตให้ลบบัญชีผู้ดูแลระบบหลัก (admin)'
      });
    }
    if (target.id === user.id) {
      return res.status(403).json({
        error: 'forbidden',
        message: 'ไม่สามารถลบบัญชีที่กำลังเข้าใช้งานอยู่ได้'
      });
    }
    if (target.is_status_locked === true) {
      return res.status(409).json({
        error: 'status_locked',
        message: 'บัญชีนี้ถูกจัดการและล็อกสถานะโดย Central IAM (CIAM) ไม่สามารถลบจากฝั่ง Spoke ได้'
      });
    }
    if (!isExternalAccount(target)) {
      return res.status(403).json({
        error: 'external_account_only',
        message: 'รองรับการลบเฉพาะบัญชีผู้ใช้งานภายนอก (External Account) เท่านั้น บัญชีพนักงานภายในให้ใช้วิธีระงับการใช้งานแทน'
      });
    }

    const activeProjects = await findActiveProjectsForUser(target);
    const accountStillActive =
      target.active !== false && target.is_active !== false && !isAccountExpired(target);
    if (accountStillActive && activeProjects.length > 0) {
      return res.status(409).json({
        error: 'active_project_linked',
        active_projects: activeProjects,
        message: `ไม่สามารถลบบัญชีภายนอกนี้ได้ เนื่องจากบัญชียัง Active กับโครงการที่กำลังดำเนินการ: ${activeProjects.join(', ')} (กรุณาระงับบัญชีหรือรอปิดโครงการก่อน)`
      });
    }

    // Preserve all historical audit logs and business transactions as evidence (never delete them)
    const auditCount = await db.countUserAuditLogs(
      [target.id, target.uid, target.username, target.email],
      [`users/${target.id}`]
    );
    const bizEvidence = await summarizeUserBusinessTransactions(target);

    // Revoke all trusted devices without suppressing persistence errors.
    await db.deleteUserTrustedDevices([target.id, target.uid, target.username, target.external_id, target.email]);
    await revokeUserSessions(target);

    const deletedAccountSnapshot = {
      id: target.id,
      uid: target.uid || target.id,
      username: target.username || target.id,
      name: target.name || '',
      email: target.email || '',
      phone: target.phone || '',
      company: target.company || '',
      ext_type: target.extType || target.ext_type || '',
      role: target.role || '',
      kind: target.kind || 'external',
      team: target.team || '',
      projects: target.projects ?? [],
      active_before_delete: target.active !== false && target.is_active !== false,
      account_expires_at: target.account_expires_at || null,
      created_at: target.createdAt || target.created_at || null,
      last_login_at: target.last_login_at || target.lastSeen || null
    };

    const deletionEligibility =
      activeProjects.length === 0
        ? 'no_active_projects'
        : target.active === false || target.is_active === false
          ? 'account_suspended'
          : 'account_expired';

    const deleted = await db.deleteExternalUserWithAudit(target, {
      eventCode: 'USER-DELETE',
      actorId: user.id,
      actorEmail: user.email || '',
      actorRole: user.role,
      ipAddress: getClientIp(req),
      targetResource: `users/${target.id}`,
      details: {
        action: 'delete_external_account',
        evidence_preserved: true,
        historical_audit_log_count: auditCount,
        historical_business_tx_count: bizEvidence.totalCount,
        historical_business_collections: bizEvidence.collections,
        deletion_eligibility: deletionEligibility,
        deleted_account_snapshot: deletedAccountSnapshot
      }
    });
    if (!deleted) {
      return res.status(409).json({ error: 'account_changed', message: 'ข้อมูลบัญชีมีการเปลี่ยนแปลง กรุณาตรวจสอบแล้วลองใหม่' });
    }

    res.json({
      status: 'ok',
      id: target.id,
      evidence_preserved: true,
      historical_audit_log_count: auditCount,
      historical_business_tx_count: bizEvidence.totalCount,
      message: `ลบบัญชีภายนอก ${target.name || target.id} เรียบร้อยแล้ว (เก็บประวัติธุรกรรม ${auditCount + bizEvidence.totalCount} รายการไว้เป็นหลักฐานในระบบแล้ว)`
    });
  } catch (err) {
    res.status(500).json({ error: 'delete_external_user_error', message: err.message });
  }
}

router.delete('/api/v1/users/:id', handleDeleteExternalUser);
router.delete('/api/v1/db/users/:id', handleDeleteExternalUser);

/**
 * Admin Endpoint: Generate & Dispatch First-Time Registration Invite + OTP for Non-AD User
 */
router.post('/api/v1/users/:id/send-invite', async (req, res) => {
  try {
    if (!req.apexUser?.permissions?.includes('users')) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบเท่านั้น' });
    }
    const users = await db.getCollection('users');
    const userRecord = users.find(u => u.id === req.params.id);
    if (!userRecord) {
      return res.status(404).json({ error: 'user_not_found', message: 'ไม่พบบัญชีผู้ใช้ที่ต้องการส่งคำเชิญ' });
    }
    if (isAdManagedAccount(userRecord)) {
      return res.status(400).json({
        error: 'ad_user_no_invite_needed',
        message: 'บัญชีพนักงาน AD ใช้การล็อกอินผ่าน Central IAM SSO ไม่ต้องส่งลิงก์ตั้งรหัสผ่าน Local'
      });
    }

    const invite = await notifier.createRegistrationInvite(userRecord, req.apexUser, getClientIp(req));
    res.json({
      status: 'ok',
      message: `สร้างคำเชิญลงทะเบียนเข้าใช้งานครั้งแรกให้ ${userRecord.name || userRecord.id} เรียบร้อยแล้ว`,
      username: userRecord.username || userRecord.uid || userRecord.id,
      email: userRecord.email || '',
      ...invite
    });
  } catch (err) {
    res.status(500).json({ error: 'invite_error', message: err.message });
  }
});

/**
 * Enterprise Local Account Password Change API (Spec v2.12.0 หมวด G.4.A/B)
 * Enforces 8-16 characters complexity and updates password_changed_at (valid for 90 days).
 * STRICT RULE: Only local accounts or local admin may use this. AD accounts are forbidden.
 */
router.post('/api/auth/local/change-password', async (req, res) => {
  try {
    if (!req.apexAuthenticated || !req.apexUser) {
      return res.status(401).json({ error: 'unauthorized', message: 'กรุณาเข้าสู่ระบบก่อนเปลี่ยนรหัสผ่าน' });
    }
    const { old_password, new_password } = req.body || {};
    if (!old_password || !new_password) {
      return res.status(400).json({
        error: 'missing_fields',
        message: 'กรุณากรอกรหัสผ่านเดิมและรหัสผ่านใหม่ให้ครบถ้วน'
      });
    }

    const users = await db.getCollection('users');
    const userRecord = users.find(u => u.id === req.apexUser.id);
    if (!userRecord) {
      return res.status(404).json({ error: 'user_not_found', message: 'ไม่พบบัญชีผู้ใช้' });
    }

    // MANDATORY RULE: AD accounts cannot change local password here
    const isAdUser = userRecord.use_ad_auth === true || (userRecord.use_ad_auth === undefined && userRecord.kind !== 'external');
    if (isAdUser && !isPrimaryAdminUser(userRecord)) {
      return res.status(403).json({
        error: 'ad_account_forbidden',
        message: 'บัญชี Active Directory ไม่ได้รับอนุญาตให้เปลี่ยนรหัสผ่านท้องถิ่น กรุณาเปลี่ยนผ่าน Windows หรือ Central IAM Portal'
      });
    }

    const s = await db.getSystemSettings();
    let oldValid = false;
    if (userRecord.password_hash) {
      oldValid = db.verifyPassword(String(old_password), userRecord.password_hash);
    } else if (isPrimaryAdminUser(userRecord) && s.admin_password_hash) {
      oldValid = db.verifyPassword(String(old_password), s.admin_password_hash);
    }

    if (!oldValid) {
      return res.status(400).json({ error: 'invalid_old_password', message: 'รหัสผ่านเดิมไม่ถูกต้อง' });
    }

    // Complexity check: 8-16 chars, Uppercase, Lowercase, Digit, Special char, No username
    const userIdentity =
      userRecord.username ||
      userRecord.uid ||
      (userRecord.email ? String(userRecord.email).split('@')[0] : '') ||
      userRecord.id;
    const complexityErr = validatePasswordComplexity(String(new_password).trim(), userIdentity);
    if (complexityErr) {
      return res.status(400).json({ error: 'complexity_violation', message: complexityErr });
    }

    const newHash = db.hashPassword(String(new_password).trim());
    const nowIso = new Date().toISOString();

    if (isPrimaryAdminUser(userRecord)) {
      await db.updateSystemSettings({ admin_password_hash: newHash }, userRecord.id);
    }

    await db.updateDoc(
      'users',
      userRecord.id,
      {
        password_hash: newHash,
        password_changed_at: nowIso,
        must_change_password: false
      },
      userRecord.id
    );
    await db.deleteUserTrustedDevices([userRecord.id, userRecord.uid, userRecord.username, userRecord.email]).catch(() => {});

    // Update active session flag
    const cookies = parseCookies(req.headers.cookie || '');
    if (cookies.apex_session) {
      const sess = ssoSessions.get(cookies.apex_session) || (await db.getSession(cookies.apex_session));
      if (sess) {
        sess.mustChangePassword = false;
        ssoSessions.set(cookies.apex_session, sess);
        await db.saveSession(cookies.apex_session, sess);
      }
    }

    await db.insertAuditLog({
      eventCode: 'PW_CHANGE',
      actorId: userRecord.id,
      actorEmail: userRecord.email || '',
      actorRole: userRecord.role,
      ipAddress: getClientIp(req),
      targetResource: `users/${userRecord.id}`,
      details: { action: 'local_password_rotated_90_days', days_valid: 90 }
    });

    res.json({
      status: 'ok',
      message: 'เปลี่ยนรหัสผ่านเรียบร้อยแล้ว (มีผลบังคับใช้ 90 วันตามมาตรฐาน ISO 27001)',
      password_changed_at: nowIso,
      must_change_password: false
    });
  } catch (err) {
    res.status(500).json({ error: 'change_password_error', message: err.message });
  }
});

// RFC 9700 Seamless Bounce Entry Point
async function clearApexSessionCookie(req, res) {
  const cookies = parseCookies(req?.headers?.cookie || '');
  const existingToken = cookies.apex_session;
  const existingSession = existingToken
    ? (ssoSessions.get(existingToken) || (await db.getSession(existingToken)))
    : null;
  if (existingToken) {
    ssoSessions.delete(existingToken);
    await db.deleteSession(existingToken);
  }
  if (res && typeof res.setHeader === 'function') {
    const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
    res.setHeader('Set-Cookie', `apex_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`);
  }
  return existingSession;
}

router.get('/auth/start', ssoInitLimiter, async (req, res) => {
  await clearApexSessionCookie(req, res);
  if (req.query?.code && req.query?.state) {
    const qs = new URLSearchParams(req.query).toString();
    return res.redirect(`/api/auth/sso/callback?${qs}`);
  }
  const s = await db.getSystemSettings();
  const isPortalLaunch = String(req.query?.launch || '').trim().toLowerCase() === 'portal';
  const fwdParams = new URLSearchParams();
  if (isPortalLaunch) fwdParams.set('launch', 'portal');
  const reason = String(req.query?.reason || '').trim().toLowerCase();
  const prompt = String(req.query?.prompt || '').trim().toLowerCase();
  if (prompt === 'login' || reason === 'idle_timeout') {
    fwdParams.set('prompt', 'login');
  }
  if (reason === 'idle_timeout') {
    fwdParams.set('reason', 'idle_timeout');
  }
  const fwdQs = fwdParams.toString() ? `?${fwdParams.toString()}` : '';
  if (s.ciam_enabled === 'true') {
    return res.redirect(`/api/auth/sso/login${fwdQs}`);
  }
  return res.redirect(reason === 'idle_timeout' ? '/?reason=idle_timeout' : '/');
});

router.get('/api/auth/sso/login', ssoInitLimiter, async (req, res) => {
  try {
    await clearApexSessionCookie(req, res);
    const s = await db.getSystemSettings();
    const baseIssuer =
      s.break_glass_enabled === 'true'
        ? (s.break_glass_url || 'http://172.18.0.1:3100').replace(/\/+$/, '')
        : (s.ciam_issuer_url || 'https://ciam.windowasia.com').replace(/\/+$/, '');

    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
    const state = crypto.randomBytes(16).toString('hex');
    const redirectUri = s.ciam_redirect_uri || 'https://apex.windowasia.com/api/auth/sso/callback';

    pkceStore.set(state, {
      codeVerifier,
      redirectUri,
      createdAt: Date.now(),
      returnTo: req.query.return_to || '/',
      launchOrigin: String(req.query?.launch || '').trim().toLowerCase() === 'portal' ? 'portal' : 'direct'
    });

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: s.ciam_client_id || 'apex-spoke-client',
      redirect_uri: redirectUri,
      scope: 'openid profile email roles',
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256'
    });

    const reason = String(req.query?.reason || '').trim().toLowerCase();
    const prompt = String(req.query?.prompt || '').trim().toLowerCase();
    if (prompt === 'login' || reason === 'idle_timeout') {
      params.set('prompt', 'login');
    }
    if (reason === 'idle_timeout') {
      params.set('reason', 'idle_timeout');
    }

    res.redirect(`${baseIssuer}/oauth/authorize?${params.toString()}`);
  } catch (err) {
    res.status(500).json({ error: 'sso_login_error', message: err.message });
  }
});

async function handleSsoCallback(req, res) {
  try {
    await clearApexSessionCookie(req, res);
    const { code, state } = req.query || {};
    const stateStr = state ? String(state) : '';
    const pkce = stateStr ? pkceStore.get(stateStr) : null;
    if (stateStr) pkceStore.delete(stateStr);

    const s = await db.getSystemSettings();
    const ssoActive = s.ciam_enabled === 'true' || s.break_glass_enabled === 'true';
    if (!ssoActive || !s.ciam_client_secret) {
      await db.insertAuditLog({
        eventCode: 'SSO-02',
        ipAddress: getClientIp(req),
        targetResource: '/api/auth/sso/callback',
        details: { reason: 'sso_not_configured_or_disabled' }
      });
      return res.status(403).json({
        error: 'sso_not_configured',
        message: 'ระบบ Central IAM SSO ยังไม่ได้เปิดใช้งานหรือยังไม่ได้ตั้งค่า Client Secret'
      });
    }

    const pkceValid = Boolean(pkce && pkce.codeVerifier && Date.now() - pkce.createdAt <= 10 * 60 * 1000);
    const isPortalDirectLaunch = Boolean(stateStr && stateStr.startsWith('ciam_launch_'));
    if (!code || !stateStr || (!pkceValid && !isPortalDirectLaunch)) {
      await db.insertAuditLog({
        eventCode: 'SSO-02',
        ipAddress: getClientIp(req),
        targetResource: '/api/auth/sso/callback',
        details: {
          reason: !code ? 'missing_authorization_code' : 'invalid_or_expired_pkce_state',
          pkce_valid: pkceValid
        }
      });
      return res.status(400).json({
        error: 'invalid_grant',
        message: 'ข้อมูลยืนยันตัวตน (Authorization Code หรือ PKCE State) ไม่ถูกต้องหรือหมดอายุ'
      });
    }

    const baseIssuer =
      s.break_glass_enabled === 'true'
        ? (s.break_glass_url || 'http://172.18.0.1:3100').replace(/\/+$/, '')
        : (s.ciam_issuer_url || 'https://ciam.windowasia.com').replace(/\/+$/, '');

    const appDomain = (s.app_domain || 'https://apex.windowasia.com').replace(/\/+$/, '');
    const reqPath = String(req.path || '');
    const origPath = String(req.query?._sso_orig_path || '');
    const primaryRedirectUri =
      pkce?.redirectUri ||
      (reqPath === '/auth/callback'
        ? `${appDomain}/auth/callback`
        : origPath === '/'
          ? appDomain
          : (s.ciam_redirect_uri || `${appDomain}/api/auth/sso/callback`));

    const redirectCandidates = pkceValid
      ? [primaryRedirectUri]
      : [...new Set([
          primaryRedirectUri,
          s.ciam_redirect_uri,
          `${appDomain}/api/auth/sso/callback`,
          `${appDomain}/auth/callback`,
          appDomain,
          `${appDomain}/`
        ].filter(Boolean))];

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    let verifiedEmail = '';
    let verifiedSub = '';
    let verifiedName = '';
    let verifiedRole = '';
    let verifiedDept = '';
    let verifiedCiamOriginIp = CIAM_ORIGIN_IP;
    try {
      let tokenResp = null;
      for (const candidateRedirect of redirectCandidates) {
        const tokenParams = new URLSearchParams({
          grant_type: 'authorization_code',
          code: String(code),
          redirect_uri: candidateRedirect,
          client_id: s.ciam_client_id || 'apex-spoke-client',
          client_secret: s.ciam_client_secret
        });
        if (pkce?.codeVerifier) {
          tokenParams.set('code_verifier', pkce.codeVerifier);
        }

        tokenResp = await fetch(`${baseIssuer}/api/v1/oauth/token`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json'
          },
          body: tokenParams.toString(),
          signal: controller.signal
        });

        if (tokenResp.ok || tokenResp.status !== 400 || pkceValid) {
          break;
        }
      }

      if (!tokenResp || !tokenResp.ok) {
        clearTimeout(timer);
        await db.insertAuditLog({
          eventCode: 'SSO-02',
          ipAddress: getClientIp(req),
          targetResource: '/api/auth/sso/callback',
          details: { reason: 'token_exchange_failed', status: tokenResp ? tokenResp.status : 'no_response' }
        });
        return res.status(401).json({
          error: 'token_exchange_failed',
          message: 'ไม่สามารถแลกเปลี่ยน Authorization Code กับเซิร์ฟเวอร์ Central IAM ได้'
        });
      }
      const tokenData = await tokenResp.json();
      if (!tokenData.access_token) {
        clearTimeout(timer);
        return res.status(401).json({
          error: 'missing_access_token',
          message: 'ไม่ได้รับ Access Token จากเซิร์ฟเวอร์ Central IAM'
        });
      }

      const userInfoResp = await fetch(`${baseIssuer}/api/v1/oauth/userinfo`, {
        headers: {
          Authorization: `Bearer ${tokenData.access_token}`,
          Accept: 'application/json'
        },
        signal: controller.signal
      });
      clearTimeout(timer);
      if (!userInfoResp.ok) {
        await db.insertAuditLog({
          eventCode: 'SSO-02',
          ipAddress: getClientIp(req),
          targetResource: '/api/auth/sso/callback',
          details: { reason: 'userinfo_fetch_failed', status: userInfoResp.status }
        });
        return res.status(401).json({
          error: 'userinfo_failed',
          message: 'ไม่สามารถตรวจสอบข้อมูลผู้ใช้จาก Central IAM ได้'
        });
      }
      const profile = await userInfoResp.json();
      verifiedEmail = String(profile.email || '').trim().toLowerCase();
      verifiedSub = String(profile.preferred_username || profile.username || profile.sub || '').trim();
      verifiedName = String(profile.name || profile.full_name || verifiedSub || '').trim();
      const rawRoles =
        profile.roles && typeof profile.roles === 'object' && !Array.isArray(profile.roles)
          ? (profile.roles[s.app_code || 'apex'] || profile.roles.admin || Object.values(profile.roles)[0] || '')
          : (Array.isArray(profile.roles) ? profile.roles[0] : (profile.roles || ''));
      verifiedRole = String(
        profile.role || rawRoles || (Array.isArray(profile.groups) ? profile.groups[0] : '') || ''
      ).trim();
      verifiedDept = String(profile.department || '').trim();
      verifiedCiamOriginIp =
        String(profile.ciam_origin_ip || tokenData.ciam_origin_ip || CIAM_ORIGIN_IP).trim() || CIAM_ORIGIN_IP;
    } catch (netErr) {
      clearTimeout(timer);
      await db.insertAuditLog({
        eventCode: 'SSO-02',
        ipAddress: getClientIp(req),
        targetResource: '/api/auth/sso/callback',
        details: { reason: 'ciam_network_error', error: netErr.message }
      });
      return res.status(502).json({
        error: 'ciam_unreachable',
        message: 'ไม่สามารถติดต่อเซิร์ฟเวอร์ Central IAM เพื่อตรวจสอบ Token ได้'
      });
    }

    if (!verifiedEmail && !verifiedSub) {
      return res.status(401).json({
        error: 'unverified_identity',
        message: 'ไม่พบข้อมูลอีเมลหรือรหัสประจำตัวจาก Central IAM'
      });
    }

    const users = await db.getCollection('users');
    const subLower = verifiedSub.toLowerCase();
    let userRecord = users.find(u => {
      if (subLower) {
        const ids = [u.uid, u.id, u.username, u.external_id]
          .filter(Boolean)
          .map(x => String(x).trim().toLowerCase());
        if (ids.includes(subLower)) return true;
      }
      if (verifiedEmail && u.email) {
        const uEmail = String(u.email).trim().toLowerCase();
        if (
          (uEmail === 'u01@windowasia.co.th' || uEmail === 'admin@windowasia.com') &&
          subLower &&
          subLower !== 'admin' &&
          subLower !== 'u01'
        ) {
          return false;
        }
        if (uEmail === verifiedEmail) return true;
      }
      return false;
    });

    const nowIso = new Date().toISOString();
    // JIT Auto-Provision verified AD/CIAM user if not yet in APEX users directory
    if (!userRecord) {
      const newUserId = verifiedSub || verifiedEmail.split('@')[0];
      const isCiamAdmin =
        ['SUPER_ADMIN', 'ADMIN', 'admin'].includes(verifiedRole) ||
        ['super_admin', 'admin'].includes(verifiedRole.toLowerCase());
      const defaultProvisionRole = resolveRoleKeyFromCiam(s.ciam_auto_provision_group, null, 'viewer');
      const assignedRole = isCiamAdmin
        ? 'admin'
        : (defaultProvisionRole === 'admin' ? 'viewer' : defaultProvisionRole);
      userRecord = {
        id: newUserId,
        uid: verifiedSub || newUserId,
        username: verifiedSub || newUserId,
        external_id: verifiedSub || newUserId,
        name: verifiedName || verifiedSub || newUserId,
        title: verifiedDept || (isCiamAdmin ? 'ผู้ดูแลระบบ (Central IAM)' : 'พนักงาน (Central IAM)'),
        department: verifiedDept || (isCiamAdmin ? 'IT Security' : 'Operations'),
        email: verifiedEmail || `${newUserId.toLowerCase()}@windowasia.com`,
        role: assignedRole,
        kind: 'internal',
        use_ad_auth: true,
        active: true,
        is_active: true,
        status_origin: 'CIAM',
        projects: 'all',
        grant: [],
        deny: [],
        lastSeen: nowIso,
        last_login_at: nowIso,
        createdAt: nowIso
      };
      await db.setDoc('users', newUserId, userRecord, 'ciam-sso-jit');
      await db.insertAuditLog({
        eventCode: 'DIR-PROVISION',
        actorId: newUserId,
        actorEmail: userRecord.email,
        actorRole: userRecord.role,
        ipAddress: verifiedCiamOriginIp,
        targetResource: `users/${newUserId}`,
        details: {
          reason: 'jit_oidc_auto_provision',
          sub: verifiedSub,
          email: verifiedEmail,
          department: verifiedDept,
          ciam_role: verifiedRole,
          assigned_role: assignedRole,
          client_ip: getClientIp(req),
          ciam_origin_ip: verifiedCiamOriginIp
        }
      });
    }

    // MANDATORY RULE: Inactive Account Guard (SSO-04) - NEVER auto-enable disabled local accounts
    if (userRecord.active === false) {
      await db.insertAuditLog({
        eventCode: 'SSO-04',
        actorId: userRecord.id,
        actorEmail: userRecord.email || verifiedEmail,
        actorRole: userRecord.role,
        ipAddress: verifiedCiamOriginIp,
        targetResource: '/api/auth/sso/callback',
        details: {
          reason: 'inactive_account_blocked',
          status_origin: userRecord.status_origin || 'LOCAL',
          client_ip: getClientIp(req),
          ciam_origin_ip: verifiedCiamOriginIp
        }
      });
      return res.status(403).json({
        error: 'account_inactive',
        code: 'SSO-04',
        message: 'บัญชีผู้ใช้งานของคุณถูกระงับการใช้งานในระบบ APEX กรุณาติดต่อผู้ดูแลระบบ'
      });
    }
    if (await rejectIfAccountExpired(userRecord, req, res, '/api/auth/sso/callback')) {
      return;
    }

    await db.updateDoc(
      'users',
      userRecord.id,
      {
        lastSeen: nowIso,
        last_login_at: nowIso,
        ...(userRecord.username ? {} : { username: verifiedSub || userRecord.uid || userRecord.id }),
        ...(verifiedDept && !userRecord.department ? { department: verifiedDept } : {})
      },
      userRecord.id
    );

    const ssoNowMs = Date.now();
    const ssoInvMs = userRecord.sessions_invalidated_at ? Date.parse(String(userRecord.sessions_invalidated_at)) : NaN;
    const ssoAuthIso = new Date(
      Number.isFinite(ssoInvMs) && ssoInvMs >= ssoNowMs ? ssoInvMs + 1 : ssoNowMs
    ).toISOString();
    const ttlMinutes = Math.max(5, Number(s.ciam_session_ttl_minutes) || 480);
    const ssoExpiresAt = clampExpiresAtToAccount(ssoNowMs + ttlMinutes * 60 * 1000, userRecord);
    const maxAgeSeconds = Math.max(1, Math.floor((ssoExpiresAt - ssoNowMs) / 1000));
    const launchOrigin = (
      isPortalDirectLaunch ||
      pkce?.launchOrigin === 'portal' ||
      String(req.query?.launch || '').trim().toLowerCase() === 'portal'
    )
      ? 'portal'
      : 'direct';
    const sessionId = crypto.randomBytes(32).toString('hex');
    const sessionPayload = {
      userId: userRecord.id,
      uid: userRecord.uid || verifiedSub || userRecord.id,
      username: userRecord.username || verifiedSub || userRecord.uid || userRecord.id,
      email: userRecord.email || verifiedEmail,
      authMethod: 'ciam_sso',
      launchOrigin,
      mustChangePassword: false,
      authenticatedAt: ssoAuthIso,
      lastActivityAt: ssoNowMs,
      expiresAt: ssoExpiresAt
    };
    ssoSessions.set(sessionId, sessionPayload);
    await db.saveSession(sessionId, sessionPayload);

    await db.insertAuditLog({
      eventCode: 'SSO-01',
      actorId: userRecord.id,
      actorEmail: userRecord.email || verifiedEmail,
      actorRole: userRecord.role,
      ipAddress: verifiedCiamOriginIp,
      targetResource: '/api/auth/sso/callback',
      details: {
        pkce_verified: pkceValid,
        portal_direct_launch: isPortalDirectLaunch,
        launch_origin: launchOrigin,
        app_code: 'apex',
        sub: verifiedSub,
        client_ip: getClientIp(req),
        ciam_origin_ip: verifiedCiamOriginIp
      }
    });

    res.setHeader('Set-Cookie', buildSessionCookie(req, sessionId, maxAgeSeconds));
    res.redirect((pkce && pkce.returnTo) || '/');
  } catch (err) {
    res.status(500).json({ error: 'callback_error', message: err.message });
  }
}

router.get('/api/auth/sso/callback', handleSsoCallback);
router.get('/auth/callback', handleSsoCallback);

async function handleSsoLogout(req, res) {
  try {
    const sess = (await clearApexSessionCookie(req, res)) || req.apexExpiredSession || null;
    const s = await db.getSystemSettings();
    const isAdUser = req.apexUser
      ? (req.apexUser.use_ad_auth === true || (req.apexUser.use_ad_auth === undefined && req.apexUser.kind !== 'external'))
      : true;
    const isSsoSession = sess?.authMethod === 'ciam_sso';
    const launchOrigin = isSsoSession && sess?.launchOrigin === 'portal' ? 'portal' : 'direct';
    const reason = String(req.body?.reason || req.query?.reason || '').trim().toLowerCase();
    const ciamActive = s.ciam_enabled === 'true' && s.break_glass_enabled !== 'true';
    const ciamIssuer = (s.ciam_issuer_url || 'https://ciam.windowasia.com').replace(/\/+$/, '');
    const appDomain = (s.app_domain || `${req.protocol}://${req.get('host')}`).replace(/\/+$/, '');

    await db.insertAuditLog({
      eventCode: 'SSO-03',
      actorId: req.apexUser?.id || sess?.userId || 'unknown',
      actorEmail: req.apexUser?.email || sess?.email || '',
      actorRole: req.apexUser?.role || '',
      ipAddress: getCiamOriginIp(req, { verifiedCiamFlow: isSsoSession }),
      targetResource: '/api/auth/sso/logout',
      details: {
        action: 'user_logout',
        reason: reason || 'manual',
        is_ad_user: isAdUser,
        auth_method: sess?.authMethod || 'local',
        launch_origin: launchOrigin,
        client_ip: getClientIp(req)
      }
    });

    let redirectUri = '/';
    if (reason === 'idle_timeout') {
      if (isSsoSession && ciamActive) {
        const spokeLoginUrl = `${appDomain}/?reason=idle_timeout`;
        redirectUri = `${ciamIssuer}/api/v1/oauth/logout?full_logout=1&reason=idle_timeout&post_logout_redirect_uri=${encodeURIComponent(spokeLoginUrl)}`;
      } else {
        redirectUri = '/?reason=idle_timeout';
      }
    } else if (isSsoSession && ciamActive) {
      const spokeLoginUrl = `${appDomain}/`;
      if (launchOrigin === 'portal') {
        redirectUri = `${ciamIssuer}/api/v1/oauth/logout?return_to_portal=1&post_logout_redirect_uri=${encodeURIComponent(spokeLoginUrl)}`;
      } else {
        redirectUri = `${ciamIssuer}/api/v1/oauth/logout?full_logout=1&post_logout_redirect_uri=${encodeURIComponent(spokeLoginUrl)}`;
      }
    }

    if (req.method === 'GET') {
      return res.redirect(redirectUri);
    }
    res.json({
      status: 'ok',
      redirect_uri: redirectUri,
      is_sso: isSsoSession,
      launch_origin: launchOrigin
    });
  } catch (err) {
    res.status(500).json({ error: 'logout_error', message: err.message });
  }
}

router.post('/api/auth/sso/logout', handleSsoLogout);
router.get('/api/auth/sso/logout', handleSsoLogout);

async function handleToggleBreakGlass(req, res) {
  try {
    if (!isStrictSettingsAdmin(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบ (Admin / Super Admin) เท่านั้น' });
    }
    const rawFlag = req.body?.break_glass_active !== undefined ? req.body.break_glass_active : req.body?.enabled;
    const enable = Boolean(rawFlag);
    const reason = String(req.body?.reason || 'Emergency Auth Fallback').trim();
    await db.updateSystemSettings({ break_glass_enabled: String(enable) }, req.apexUser.id);

    await db.insertAuditLog({
      eventCode: enable ? 'BG-01' : 'BG-02',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email,
      actorRole: req.apexUser.role,
      ipAddress: getClientIp(req),
      targetResource: 'break_glass_mode',
      details: { break_glass_enabled: enable, reason, fallback_url: 'http://172.18.0.1:3100' }
    });

    res.json({
      status: 'ok',
      break_glass_enabled: enable,
      break_glass_active: enable,
      event_code: enable ? 'BG-01' : 'BG-02'
    });
  } catch (err) {
    res.status(500).json({ error: 'break_glass_error', message: err.message });
  }
}

router.post('/api/auth/sso/break-glass', handleToggleBreakGlass);
router.post('/api/auth/sso/break-glass-toggle', handleToggleBreakGlass);

// ============================================================================
// GROUP C: Push Directory Provisioning (/api/v1/directory/accounts*)
// Enforces X-Management-API-Key + IP Whitelist (157.173.219.153) + 2-Way Status Sync
// ============================================================================

async function verifyCiamManagementAuth(req, res, next) {
  const s = await db.getSystemSettings();
  const originIp = getCiamOriginIp(req);
  const clientIp = getClientIp(req);
  const allowedIps = (s.ciam_allowed_ips || '157.173.219.153,172.18.0.1,127.0.0.1,::1')
    .split(',')
    .map(x => x.trim())
    .filter(Boolean);
  if (!allowedIps.includes(CIAM_ORIGIN_IP)) {
    allowedIps.push(CIAM_ORIGIN_IP);
  }
  if (!allowedIps.includes('172.18.0.1')) {
    allowedIps.push('172.18.0.1');
  }

  if (!allowedIps.includes(originIp) && !allowedIps.includes(clientIp) && !allowedIps.includes('*')) {
    await db.insertAuditLog({
      eventCode: 'DIR-DENY-IP',
      ipAddress: clientIp,
      targetResource: req.originalUrl,
      details: { reason: 'ip_not_whitelisted', clientIp, originIp }
    });
    return res.status(403).json({ error: 'ip_not_allowed', clientIp, originIp });
  }

  const providedKey = req.headers['x-management-api-key'] || '';
  if (!s.ciam_management_api_key || !safeCompare(providedKey, s.ciam_management_api_key)) {
    return res.status(401).json({ error: 'invalid_management_api_key' });
  }
  next();
}

function formatDirectoryAccount(u) {
  const isExternal = u.kind === 'external' || ['contractor', 'customer'].includes(u.role);
  return {
    id: u.id,
    username: u.username || u.uid || u.id,
    external_id: u.external_id || u.uid || u.id,
    full_name: u.name,
    name: u.name,
    email: u.email || '',
    department: u.department || u.title || '',
    group_name: u.group_name || ROLE_DEF[u.role]?.l || u.role,
    role: u.role,
    kind: u.kind || (isExternal ? 'external' : 'internal'),
    use_ad_auth: u.use_ad_auth ?? !isExternal,
    is_active: u.active !== false,
    is_status_locked: Boolean(u.is_status_locked),
    status_origin: u.status_origin || 'LOCAL',
    last_login_at: u.last_login_at || u.lastSeen || null,
    last_seen: u.lastSeen || u.last_login_at || null,
    created_at: u.createdAt || null,
    updated_at: u.updatedAt || null
  };
}

async function handleListDirectoryAccounts(req, res) {
  const users = await db.getCollection('users');
  const statusFilter = String(req.query?.status || 'all').trim().toLowerCase();
  const deptFilter = String(req.query?.department || '').trim().toLowerCase();
  const searchFilter = String(req.query?.search || '').trim().toLowerCase();

  const filtered = users.filter(u => {
    const active = u.active !== false;
    if (statusFilter === 'active' && !active) return false;
    if (statusFilter === 'inactive' && active) return false;
    if (deptFilter && !String(u.department || u.title || '').toLowerCase().includes(deptFilter)) {
      return false;
    }
    if (searchFilter) {
      const hay = [u.id, u.uid, u.username, u.name, u.email, u.department, u.title]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      if (!hay.includes(searchFilter)) return false;
    }
    return true;
  });

  const activeCount = users.filter(u => u.active !== false).length;
  res.setHeader('X-CIAM-Framework-Version', CIAM_FRAMEWORK_VERSION);
  res.json({
    app_code: 'apex',
    application_name: 'APEX (Installation Control System)',
    framework_version: CIAM_FRAMEWORK_VERSION,
    total: filtered.length,
    total_accounts: users.length,
    active_accounts: activeCount,
    inactive_accounts: users.length - activeCount,
    summary: {
      total: users.length,
      active: activeCount,
      inactive: users.length - activeCount
    },
    accounts: filtered.map(formatDirectoryAccount)
  });
}

router.get('/api/v1/directory/accounts', verifyCiamManagementAuth, handleListDirectoryAccounts);
router.get('/api/directory/accounts', verifyCiamManagementAuth, handleListDirectoryAccounts);

async function handleCreateDirectoryAccount(req, res) {
  const b = req.body || {};
  const s = await db.getSystemSettings();
  const users = await db.getCollection('users');

  const rawUsername = String(b.username || b.external_id || b.id || '').trim();
  const existing = findUserFlexible(users, rawUsername || b.email || '');
  if (existing && !b.upsert) {
    return res.status(409).json({
      error: 'account_exists',
      username: existing.username || existing.id,
      message: `บัญชี '${rawUsername || existing.id}' มีอยู่ในระบบแล้ว`
    });
  }

  const username = rawUsername || existing?.username || existing?.id || 'user_' + Date.now().toString(36);
  const id = existing?.id || username;
  const fallbackRole = resolveRoleKeyFromCiam(s.ciam_auto_provision_group, null, 'viewer');
  const resolvedRole = resolveRoleKeyFromCiam(b.role, b.group_name, fallbackRole);
  const kind = b.kind || (['contractor', 'customer'].includes(resolvedRole) ? 'external' : 'internal');
  const resolvedUseAd = b.use_ad_auth ?? existing?.use_ad_auth ?? kind !== 'external';
  const nowIso = new Date().toISOString();

  let passwordFields = {};
  if (resolvedUseAd === false && typeof b.password === 'string' && b.password.trim() !== '') {
    passwordFields = {
      password_hash: db.hashPassword(b.password.trim()),
      password_changed_at: nowIso,
      must_change_password: b.must_change_password !== false,
      registration_status: 'registered'
    };
  } else if (resolvedUseAd === true) {
    passwordFields = {
      password_hash: null,
      must_change_password: false,
      registration_status: 'active_ad'
    };
  } else if (!existing && !existing?.password_hash) {
    passwordFields = {
      registration_status: 'pending_invite'
    };
  }

  const record = {
    ...(existing || {}),
    id,
    uid: username,
    username,
    external_id: b.external_id || username,
    name: b.full_name || b.name || existing?.name || username || 'CIAM Provisioned User',
    title: b.title || b.department || existing?.title || '',
    department: b.department || b.title || existing?.department || '',
    group_name: b.group_name || ROLE_DEF[resolvedRole]?.l || resolvedRole,
    email: b.email || existing?.email || '',
    phone: b.phone || existing?.phone || '',
    role: resolvedRole,
    kind,
    use_ad_auth: Boolean(resolvedUseAd),
    ...passwordFields,
    active: b.is_active !== false,
    is_active: b.is_active !== false,
    status_origin: 'CIAM',
    status_updated_at: nowIso,
    projects: b.projects || existing?.projects || (resolvedRole === 'admin' ? 'all' : []),
    team: b.team || existing?.team || '',
    grant: b.grant || existing?.grant || [],
    deny: b.deny || existing?.deny || [],
    createdAt: existing?.createdAt || nowIso,
    updatedAt: nowIso
  };
  await db.setDoc('users', id, record, 'ciam-push');
  await db.insertAuditLog({
    eventCode: 'DIR-PROVISION',
    actorId: b.created_by || 'CIAM-HUB',
    ipAddress: getCiamOriginIp(req, { verifiedCiamFlow: true }),
    targetResource: `users/${id}`,
    details: {
      username,
      role: record.role,
      use_ad_auth: record.use_ad_auth,
      has_initial_password: Boolean(passwordFields.password_hash),
      is_active: record.active,
      client_ip: getClientIp(req)
    }
  });
  res.status(existing ? 200 : 201).json({
    success: true,
    status: existing ? 'updated' : 'created',
    id,
    username,
    framework_version: CIAM_FRAMEWORK_VERSION,
    account: formatDirectoryAccount(record)
  });
}

router.post('/api/v1/directory/accounts', verifyCiamManagementAuth, handleCreateDirectoryAccount);
router.post('/api/directory/accounts', verifyCiamManagementAuth, handleCreateDirectoryAccount);

router.put('/api/v1/directory/accounts/:id', verifyCiamManagementAuth, async (req, res) => {
  const users = await db.getCollection('users');
  const existing = findUserFlexible(users, req.params.id);
  if (!existing) return res.status(404).json({ error: 'account_not_found' });

  const b = req.body || {};
  if (
    typeof b.is_active === 'boolean' &&
    b.is_active !== (existing.active !== false) &&
    existing.is_status_locked === true &&
    !b.force_override
  ) {
    return res.status(409).json({
      error: 'status_locked',
      message: 'บัญชีนี้ถูกล็อคสิทธิ์เด็ดขาดโดย Central IAM (is_status_locked: true)'
    });
  }

  // True 2-Way Status Sync: If locally disabled (status_origin === 'LOCAL' && existing.active === false)
  // do not auto-enable unless explicit force_override is sent by CIAM Admin
  let nextActive = existing.active !== false;
  let nextOrigin = existing.status_origin || 'LOCAL';
  if (typeof b.is_active === 'boolean') {
    if (existing.active === false && existing.status_origin === 'LOCAL' && !b.force_override) {
      nextActive = false;
      nextOrigin = 'LOCAL';
    } else {
      nextActive = b.is_active;
      nextOrigin = 'CIAM';
    }
  }

  const nextRole = b.role || b.group_name ? resolveRoleKeyFromCiam(b.role, b.group_name, existing.role) : existing.role;
  const updated = await db.updateDoc(
    'users',
    existing.id,
    {
      ...(b.full_name || b.name ? { name: b.full_name || b.name } : {}),
      ...(b.username ? { username: b.username } : {}),
      ...(b.department ? { department: b.department } : {}),
      ...(b.email ? { email: b.email } : {}),
      ...(b.role || b.group_name ? { role: nextRole, group_name: b.group_name || ROLE_DEF[nextRole]?.l || nextRole } : {}),
      ...(typeof b.use_ad_auth === 'boolean' ? { use_ad_auth: b.use_ad_auth } : {}),
      ...(typeof b.is_status_locked === 'boolean' ? { is_status_locked: b.is_status_locked } : {}),
      active: nextActive,
      is_active: nextActive,
      status_origin: nextOrigin,
      updatedAt: new Date().toISOString()
    },
    'ciam-push'
  );
  if (!nextActive) {
    await revokeUserSessions(existing);
  }
  res.json({ status: 'updated', account: formatDirectoryAccount(updated) });
});

/**
 * Spec v2.12.0 หมวด C.3 & D.7:
 * 1-Click Offboarding & Reactivate via Central Identity Management
 * Enforces CIAM Authority Lock (`is_status_locked`) and immediate session revocation.
 */
router.patch('/api/v1/directory/accounts/:username/status', verifyCiamManagementAuth, async (req, res) => {
  try {
    const targetUsername = String(req.params.username || '').trim();
    const users = await db.getCollection('users');
    const existing = findUserFlexible(users, targetUsername);

    if (!existing) {
      return res.status(404).json({ error: 'account_not_found', message: `ไม่พบบัญชี ${targetUsername}` });
    }

    const { is_active, reason, force_override } = req.body || {};
    if (typeof is_active !== 'boolean') {
      return res.status(400).json({ error: 'invalid_status', message: 'กรุณาระบุ is_active เป็น boolean' });
    }

    // CIAM Authority Lock Standard (Spec v2.12.0 หมวด D.7.4)
    if (existing.is_status_locked === true && !force_override) {
      await db.insertAuditLog({
        eventCode: 'SPOKE_OVERRIDE_REJECTED',
        actorId: 'CIAM-HUB',
        ipAddress: getCiamOriginIp(req, { verifiedCiamFlow: true }),
        targetResource: `users/${existing.id}`,
        details: {
          reason: 'account_status_locked_by_central_authority',
          requested_active: is_active,
          client_ip: getClientIp(req)
        }
      });
      return res.status(409).json({
        error: 'status_locked',
        message: 'บัญชีนี้ถูกล็อคสิทธิ์เด็ดขาดโดย Central IAM (is_status_locked: true) ไม่สามารถแก้ไขได้'
      });
    }

    await db.updateDoc(
      'users',
      existing.id,
      {
        active: is_active,
        is_active: is_active,
        status_origin: 'CIAM',
        status_updated_at: new Date().toISOString()
      },
      'ciam-patch'
    );

    // If account deactivated, revoke all active sessions immediately (Spec C.3 & SSO-04)
    if (!is_active) {
      await revokeUserSessions(existing);
    }

    await db.insertAuditLog({
      eventCode: is_active ? 'DIR-REACTIVATE' : 'SSO-04',
      actorId: 'CIAM-HUB',
      actorEmail: existing.email || '',
      actorRole: existing.role,
      ipAddress: getCiamOriginIp(req, { verifiedCiamFlow: true }),
      targetResource: `users/${existing.id}`,
      details: {
        action: is_active ? 'account_reactivated' : '1_click_offboard',
        reason: reason || '1-Click Offboarding via Central Identity Management',
        is_active,
        client_ip: getClientIp(req)
      }
    });

    res.json({
      username: existing.username || existing.id,
      is_active,
      message: `Account status updated to ${is_active}`,
      updated_at: new Date().toISOString()
    });
  } catch (err) {
    res.status(500).json({ error: 'status_update_error', message: err.message });
  }
});

// ============================================================================
// GROUP D: Spoke Pull Agent Heartbeat & Immediate Sync + Audit Logs Viewer
// ============================================================================

router.post('/api/settings/ciam-sso/sync-now', async (req, res) => {
  try {
    if (!isStrictSettingsAdmin(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบ (Admin / Super Admin) เท่านั้น' });
    }
    const nowIso = new Date().toISOString();
    const s = await db.getSystemSettings();
    let users = await db.getCollection('users');

    let syncMode = 'local-inventory';
    let provisionedCount = 0;
    let updatedCount = 0;
    let remoteError = '';

    const apiKey = s.ciam_management_api_key || s.ciam_client_secret || '';
    if (s.ciam_enabled === 'true' && apiKey && s.ciam_issuer_url) {
      const baseIssuer = String(s.ciam_issuer_url).replace(/\/+$/, '');
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      try {
        const resp = await fetch(`${baseIssuer}/api/v1/agent/heartbeat`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'X-Spoke-Client-ID': s.ciam_client_id || 'apex-spoke-client',
            'X-Spoke-API-Key': apiKey,
            'X-Request-Timestamp': String(Math.floor(Date.now() / 1000))
          },
          body: JSON.stringify({
            app_code: s.app_code || 'apex',
            status: 'HEALTHY',
            framework_version: CIAM_FRAMEWORK_VERSION,
            sync_type: 'FULL_SYNC',
            accounts: users.map(formatDirectoryAccount)
          }),
          signal: controller.signal
        });
        clearTimeout(timer);

        if (resp.ok) {
          syncMode = 'remote';
          const payload = await resp.json().catch(() => ({}));
          const assignedList = Array.isArray(payload.assigned_accounts) ? payload.assigned_accounts : [];
          const pendingCommands = Array.isArray(payload.pending_commands) ? payload.pending_commands : [];

          const fallbackRole = resolveRoleKeyFromCiam(s.ciam_auto_provision_group, null, 'viewer');

          for (const acct of assignedList) {
            const uname = String(acct.username || acct.external_id || '').trim();
            if (!uname) continue;
            const found = findUserFlexible(users, uname || acct.email);
            if (!found) {
              const rKey = resolveRoleKeyFromCiam(acct.role, acct.group_name, fallbackRole);
              const isExt = ['contractor', 'customer'].includes(rKey);
              const newDoc = {
                id: uname,
                uid: uname,
                username: uname,
                external_id: uname,
                name: acct.full_name || acct.name || uname,
                department: acct.department || '',
                title: acct.department || 'พนักงาน (Central IAM)',
                email: acct.email || '',
                role: rKey,
                kind: isExt ? 'external' : 'internal',
                use_ad_auth: acct.use_ad_auth ?? !isExt,
                active: acct.is_active !== false,
                is_active: acct.is_active !== false,
                status_origin: 'CIAM',
                projects: rKey === 'admin' ? 'all' : [],
                grant: [],
                deny: [],
                createdAt: nowIso
              };
              await db.setDoc('users', uname, newDoc, 'ciam-sync');
              users.push(newDoc);
              provisionedCount++;
            }
          }

          for (const cmd of pendingCommands) {
            const uname = String(cmd.username || '').trim();
            const action = String(cmd.action || '').toUpperCase();
            if (!uname || uname === 'ALL_ACCOUNTS') continue;
            const target = findUserFlexible(users, uname);
            const cmdTs = cmd.issued_at ? new Date(cmd.issued_at).getTime() : Date.now();
            const targetTs = target?.status_updated_at ? new Date(target.status_updated_at).getTime() : 0;
            const remoteIsNewer = !Number.isFinite(targetTs) || cmdTs >= targetTs;

            if (action === 'PROVISION_USER' && !target) {
              const acctMeta = assignedList.find(a => String(a.username || '').trim().toLowerCase() === uname.toLowerCase()) || {};
              const rKey = resolveRoleKeyFromCiam(acctMeta.role, acctMeta.group_name, fallbackRole);
              const isExt = ['contractor', 'customer'].includes(rKey);
              const newDoc = {
                id: uname,
                uid: uname,
                username: uname,
                external_id: uname,
                name: acctMeta.full_name || acctMeta.name || uname,
                department: acctMeta.department || '',
                title: acctMeta.department || 'พนักงาน (Central IAM)',
                email: acctMeta.email || '',
                role: rKey,
                kind: isExt ? 'external' : 'internal',
                use_ad_auth: acctMeta.use_ad_auth ?? !isExt,
                active: true,
                is_active: true,
                status_origin: 'CIAM',
                status_updated_at: nowIso,
                projects: rKey === 'admin' ? 'all' : [],
                grant: [],
                deny: [],
                createdAt: nowIso
              };
              await db.setDoc('users', uname, newDoc, 'ciam-sync');
              users.push(newDoc);
              provisionedCount++;
            } else if (action === 'DISABLE_USER' && target && !isPrimaryAdminUser(target) && !target.is_status_locked) {
              if (target.active !== false && remoteIsNewer) {
                await db.updateDoc(
                  'users',
                  target.id,
                  { active: false, is_active: false, status_origin: 'CIAM', status_updated_at: nowIso },
                  'ciam-sync'
                );
                await revokeUserSessions(target);
                updatedCount++;
              }
            } else if (action === 'ENABLE_USER' && target && !target.is_status_locked) {
              if (target.active === false && (target.status_origin !== 'LOCAL' || remoteIsNewer)) {
                await db.updateDoc(
                  'users',
                  target.id,
                  { active: true, is_active: true, status_origin: 'CIAM', status_updated_at: nowIso },
                  'ciam-sync'
                );
                updatedCount++;
              }
            }
          }
          users = await db.getCollection('users');
        } else {
          remoteError = `HTTP ${resp.status}`;
        }
      } catch (netErr) {
        clearTimeout(timer);
        remoteError = netErr.message;
      }
    }

    await db.updateSystemSettings({ last_directory_sync_at: nowIso }, req.apexUser.id);

    await db.insertAuditLog({
      eventCode: 'SYNC-01',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email,
      actorRole: req.apexUser.role,
      ipAddress: getClientIp(req),
      targetResource: 'ciam_directory_sync',
      details: {
        mode: syncMode,
        synced_accounts: users.length,
        provisioned: provisionedCount,
        updated: updatedCount,
        ...(remoteError ? { remote_note: remoteError } : {}),
        synced_at: nowIso
      }
    });

    const msg =
      syncMode === 'remote'
        ? `ซิงค์ข้อมูลกับ Central IAM สำเร็จ (${users.length} บัญชี · สร้างใหม่ ${provisionedCount} · ปรับสถานะ ${updatedCount})`
        : `บันทึกการตรวจสอบบัญชีผู้ใช้ในระบบ (${users.length} บัญชี)${remoteError ? ` — หมายเหตุ CIAM: ${remoteError}` : ''}`;

    res.setHeader('X-CIAM-Framework-Version', CIAM_FRAMEWORK_VERSION);
    res.json({
      status: 'ok',
      framework_version: CIAM_FRAMEWORK_VERSION,
      mode: syncMode,
      synced_accounts: users.length,
      provisioned: provisionedCount,
      updated: updatedCount,
      synced_at: nowIso,
      message: msg
    });
  } catch (err) {
    res.status(500).json({ error: 'sync_error', message: err.message });
  }
});

function buildAuditFilterOptions(query = {}) {
  return {
    limit: query.limit || 100,
    event_id: query.event_id,
    category: query.category,
    severity: query.severity,
    status: query.status,
    search: query.search,
    date_from: query.date_from,
    date_to: query.date_to
  };
}

async function handleGetAuditLogs(req, res) {
  try {
    if (!isAuditViewer(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบหรือผู้ตรวจสอบ (Auditor) เท่านั้น' });
    }
    const logs = await db.getAuditLogs(buildAuditFilterOptions(req.query));
    res.json({
      status: 'ok',
      source_app: 'apex',
      framework_version: CIAM_FRAMEWORK_VERSION,
      count: logs.length,
      logs
    });
  } catch (err) {
    res.status(500).json({ error: 'audit_log_error', message: err.message });
  }
}

async function handleExportAuditLogs(req, res) {
  try {
    if (!isAuditViewer(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบหรือผู้ตรวจสอบ (Auditor) เท่านั้น' });
    }
    const format = String(req.query?.format || 'json').trim().toLowerCase();
    if (!['csv', 'json', 'cef'].includes(format)) {
      return res.status(400).json({ error: 'invalid_format', message: 'รองรับเฉพาะ format=csv, json หรือ cef' });
    }
    const logs = await db.getAuditLogs({ ...buildAuditFilterOptions(req.query), limit: req.query?.limit || 500 });
    const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    await db.insertAuditLog({
      eventCode: 'AUDIT-EXPORT',
      eventId: 5602,
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email || '',
      actorRole: req.apexUser.role || '',
      ipAddress: getClientIp(req),
      targetResource: 'transaction_logs',
      details: { format, count: logs.length }
    });

    if (format === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="apex-audit-logs-${stamp}.csv"`);
      return res.send(formatAuditLogsCsv(logs));
    }
    if (format === 'cef') {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="apex-audit-logs-${stamp}.cef"`);
      return res.send(formatAuditLogsCef(logs, { frameworkVersion: CIAM_FRAMEWORK_VERSION }));
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="apex-audit-logs-${stamp}.ecs.json"`);
    return res.json(formatAuditLogsEcsJson(logs, { appCode: 'apex', frameworkVersion: CIAM_FRAMEWORK_VERSION }));
  } catch (err) {
    res.status(500).json({ error: 'audit_export_error', message: err.message });
  }
}

router.get('/api/v1/audit/logs', handleGetAuditLogs);
router.get('/api/v1/audit-logs', handleGetAuditLogs);
router.get('/api/v1/audit-logs/export', auditExportLimiter, handleExportAuditLogs);
router.get('/api/v1/audit/logs/export', auditExportLimiter, handleExportAuditLogs);

router.CIAM_FRAMEWORK_VERSION = CIAM_FRAMEWORK_VERSION;
router.createLoginChallenge = createLoginChallenge;
router.verifyLoginChallenge = verifyLoginChallenge;
router.validatePasswordComplexity = validatePasswordComplexity;
router.checkPasswordExpiry90Days = checkPasswordExpiry90Days;
router.LOCAL_PASSWORD_EXPIRY_DAYS = LOCAL_PASSWORD_EXPIRY_DAYS;

module.exports = router;
