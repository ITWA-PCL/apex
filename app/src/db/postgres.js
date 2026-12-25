/**
 * APEX (apex.windowasia.com) - Database Layer (PostgreSQL + Local Fallback)
 * Enforces Zero .env Dependency for CIAM/AI Settings (`system_settings` table)
 * and ISO/IEC 27001:2022 Audit Logging (`transaction_logs` table).
 */
const { Pool } = require('pg');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { resolveAuditTaxonomy, redactSensitiveDetails } = require('../security/audit-taxonomy');
const logShipper = require('../security/log-shipper');

function hashPassword(plainText) {
  const salt = crypto.randomBytes(16).toString('hex');
  const iterations = 100000;
  const derived = crypto.pbkdf2Sync(String(plainText), salt, iterations, 32, 'sha256').toString('hex');
  return `pbkdf2_sha256$${iterations}$${salt}$${derived}`;
}

function verifyPassword(plainText, storedHash) {
  if (!plainText || !storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
  const iterations = parseInt(parts[1], 10);
  const salt = parts[2];
  const expectedHex = parts[3];
  if (!iterations || !salt || !expectedHex) return false;
  const actualBuf = crypto.pbkdf2Sync(String(plainText), salt, iterations, 32, 'sha256');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

/**
 * Safely migrates legacy plaintext `admin_local_password` to `admin_password_hash`
 * without ever overwriting a previously configured admin password with a source default,
 * and initializes `admin_password_hash` from `APEX_INITIAL_ADMIN_PASSWORD` only if none is set.
 */
function reconcileAdminPasswordSettings(settingsObj = {}, envInitialPassword = process.env.APEX_INITIAL_ADMIN_PASSWORD) {
  const legacyPlain = typeof settingsObj.admin_local_password === 'string'
    ? settingsObj.admin_local_password.trim()
    : '';
  const existingHash = typeof settingsObj.admin_password_hash === 'string'
    ? settingsObj.admin_password_hash.trim()
    : '';
  const envPass = typeof envInitialPassword === 'string' ? envInitialPassword.trim() : '';

  if (legacyPlain) {
    return {
      admin_password_hash: hashPassword(legacyPlain),
      migratedFromLegacy: true,
      removeLegacyKey: true
    };
  }

  if (existingHash && existingHash.startsWith('pbkdf2_sha256$')) {
    return {
      admin_password_hash: existingHash,
      migratedFromLegacy: false,
      removeLegacyKey: Boolean('admin_local_password' in settingsObj)
    };
  }

  if (envPass) {
    return {
      admin_password_hash: hashPassword(envPass),
      migratedFromLegacy: false,
      removeLegacyKey: Boolean('admin_local_password' in settingsObj)
    };
  }

  return {
    admin_password_hash: '',
    migratedFromLegacy: false,
    removeLegacyKey: Boolean('admin_local_password' in settingsObj)
  };
}

const VALID_COLLECTIONS = new Set([
  'openings', 'ncrs', 'teams', 'projects', 'customers', 'sales',
  'materials', 'labor', 'budgets', 'others', 'drawings', 'issues',
  'dailies', 'engagements', 'claims', 'cinvoices', 'handovers',
  'users', 'roles', 'timesheets', 'bids', 'settings', 'assets'
]);

const DEFAULT_SYSTEM_SETTINGS = {
  app_code: 'apex',
  app_domain: 'https://apex.windowasia.com',
  ciam_enabled: 'false',
  ciam_issuer_url: 'https://ciam.windowasia.com',
  ciam_client_id: 'apex-spoke-client',
  ciam_client_secret: '',
  ciam_redirect_uri: 'https://apex.windowasia.com/api/auth/sso/callback',
  ciam_post_logout_redirect_uri: 'https://apex.windowasia.com/auth/start',
  ciam_portal_url: 'https://ciam.windowasia.com/portal',
  ciam_management_api_key: '',
  ciam_log_ingest_enabled: 'true',
  ciam_allowed_ips: '157.173.219.153,172.18.0.1,127.0.0.1,::1',
  ciam_auto_provision_group: 'viewer',
  ciam_session_ttl_minutes: '480',
  ciam_idle_timeout_minutes: '30',
  ciam_idle_warning_seconds: '60',
  break_glass_enabled: 'false',
  break_glass_url: 'http://172.18.0.1:3100',
  ai_copilot_enabled: 'true',
  ai_provider: 'openai',
  ai_provider_url: 'https://api.openai.com/v1/chat/completions',
  ai_api_key: '',
  ai_model_name: 'gpt-4o-mini',
  ai_system_prompt: '',
  ai_allow_mcp_tools: 'true',
  admin_password_hash: '',
  require_login: 'true',
  last_directory_sync_at: '',
  telegram_enabled: 'false',
  telegram_bot_token: '',
  telegram_chat_id: '',
  telegram_notify_login: 'true',
  telegram_notify_user_provision: 'true',
  telegram_notify_security_alert: 'true',
  email_enabled: 'false',
  smtp_host: '',
  smtp_port: '587',
  smtp_user: '',
  smtp_password: '',
  smtp_from: 'APEX Security <noreply@windowasia.com>',
  email_webhook_url: '',
  login_otp_external: 'false',
  require_totp_first_login: 'true',
  trusted_device_enabled: 'false',
  trusted_device_days: '14'
};

function buildPrimaryAdminRecord(existing = null) {
  const preserved =
    existing && typeof existing === 'object'
      ? {
          ...(existing.password_hash ? { password_hash: existing.password_hash } : {}),
          ...(existing.password_changed_at ? { password_changed_at: existing.password_changed_at } : {}),
          ...(existing.must_change_password !== undefined
            ? { must_change_password: Boolean(existing.must_change_password) }
            : {}),
          ...(existing.phone ? { phone: existing.phone } : {}),
          ...(existing.telegram_chat_id ? { telegram_chat_id: existing.telegram_chat_id } : {}),
          ...(existing.otp_enabled !== undefined ? { otp_enabled: Boolean(existing.otp_enabled) } : {}),
          ...(existing.totp_enabled !== undefined ? { totp_enabled: Boolean(existing.totp_enabled) } : {}),
          ...(existing.totp_secret_enc ? { totp_secret_enc: existing.totp_secret_enc } : {}),
          ...(existing.totp_enrolled_at ? { totp_enrolled_at: existing.totp_enrolled_at } : {}),
          ...(existing.preferred_2fa_method ? { preferred_2fa_method: existing.preferred_2fa_method } : {}),
          ...(existing.createdAt ? { createdAt: existing.createdAt } : {}),
          ...(existing.lastSeen ? { lastSeen: existing.lastSeen } : {}),
          ...(existing.last_login_at ? { last_login_at: existing.last_login_at } : {})
        }
      : {};

  return {
    ...preserved,
    id: 'admin',
    uid: 'admin',
    username: 'admin',
    name: 'ผู้ดูแลระบบ (Local Admin)',
    title: 'ผู้ดูแลระบบ (IT Security)',
    department: 'IT Security',
    email: 'admin@windowasia.com',
    role: 'admin',
    kind: 'internal',
    use_ad_auth: false,
    active: true,
    is_active: true,
    status_origin: 'LOCAL',
    projects: 'all',
    grant: [],
    deny: []
  };
}

function migrateLegacyU01UserMap(usersMap = {}) {
  const target = usersMap && typeof usersMap === 'object' ? usersMap : {};
  let mutated = false;
  const legacyU01 = target.U01 || null;
  if (legacyU01) {
    if (!target.admin) {
      target.admin = buildPrimaryAdminRecord(legacyU01);
    }
    delete target.U01;
    mutated = true;
  } else if (!target.admin) {
    target.admin = buildPrimaryAdminRecord(null);
    mutated = true;
  }
  return { users: target, mutated };
}

const connectionString =
  process.env.DATABASE_URL ||
  'postgresql://apex:apex_password@postgres:5432/apex';

let pool = null;
let usePostgres = false;
const fallbackFile = path.join(__dirname, '..', '..', 'data', 'local-store.json');

let memoryStore = {
  collections: {},
  system_settings: { ...DEFAULT_SYSTEM_SETTINGS },
  transaction_logs: [],
  active_sessions: {},
  trusted_devices: {}
};

function loadFallbackStore() {
  try {
    if (fs.existsSync(fallbackFile)) {
      const raw = JSON.parse(fs.readFileSync(fallbackFile, 'utf8'));
      memoryStore.collections = raw.collections || {};
      memoryStore.system_settings = { ...DEFAULT_SYSTEM_SETTINGS, ...(raw.system_settings || {}) };
      memoryStore.transaction_logs = raw.transaction_logs || [];
      memoryStore.active_sessions = raw.active_sessions || {};
      memoryStore.trusted_devices = raw.trusted_devices || {};
    }
    const reconciled = reconcileAdminPasswordSettings(memoryStore.system_settings);
    memoryStore.system_settings.admin_password_hash = reconciled.admin_password_hash;
    delete memoryStore.system_settings.admin_local_password;
  } catch (err) {
    console.warn('[DB] Could not load fallback store, starting fresh:', err.message);
  }
}

function saveFallbackStore() {
  try {
    const dir = path.dirname(fallbackFile);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(fallbackFile, JSON.stringify(memoryStore, null, 2), 'utf8');
  } catch (err) {
    console.warn('[DB] Could not write fallback store:', err.message);
  }
}

async function initDatabase() {
  pool = new Pool({
    connectionString,
    connectionTimeoutMillis: 4000,
    max: 20
  });

  for (let attempt = 1; attempt <= 5; attempt++) {
    try {
      const client = await pool.connect();
      try {
        await client.query(`
          CREATE TABLE IF NOT EXISTS apex_documents (
            collection VARCHAR(64) NOT NULL,
            doc_id VARCHAR(191) NOT NULL,
            data JSONB NOT NULL DEFAULT '{}'::jsonb,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_by VARCHAR(128),
            PRIMARY KEY (collection, doc_id)
          );
          CREATE INDEX IF NOT EXISTS idx_apex_docs_collection ON apex_documents(collection);

          CREATE TABLE IF NOT EXISTS system_settings (
            setting_key VARCHAR(128) PRIMARY KEY,
            setting_value TEXT NOT NULL DEFAULT '',
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_by VARCHAR(128)
          );

          CREATE TABLE IF NOT EXISTS transaction_logs (
            id SERIAL PRIMARY KEY,
            event_code VARCHAR(32) NOT NULL,
            event_id INTEGER NOT NULL DEFAULT 5603,
            category VARCHAR(32) NOT NULL DEFAULT 'SPOKE_APP',
            severity VARCHAR(16) NOT NULL DEFAULT 'INFO',
            status VARCHAR(16) NOT NULL DEFAULT 'SUCCESS',
            external_event_id VARCHAR(96),
            actor_id VARCHAR(128),
            actor_email VARCHAR(255),
            actor_role VARCHAR(64),
            ip_address VARCHAR(64) NOT NULL DEFAULT '127.0.0.1 (SYSTEM)',
            target_resource VARCHAR(255),
            details JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
          );
          ALTER TABLE transaction_logs ADD COLUMN IF NOT EXISTS event_id INTEGER NOT NULL DEFAULT 5603;
          ALTER TABLE transaction_logs ADD COLUMN IF NOT EXISTS category VARCHAR(32) NOT NULL DEFAULT 'SPOKE_APP';
          ALTER TABLE transaction_logs ADD COLUMN IF NOT EXISTS severity VARCHAR(16) NOT NULL DEFAULT 'INFO';
          ALTER TABLE transaction_logs ADD COLUMN IF NOT EXISTS status VARCHAR(16) NOT NULL DEFAULT 'SUCCESS';
          ALTER TABLE transaction_logs ADD COLUMN IF NOT EXISTS external_event_id VARCHAR(96);
          UPDATE transaction_logs SET ip_address = '127.0.0.1 (SYSTEM)' WHERE ip_address IS NULL OR TRIM(ip_address) = '';
          ALTER TABLE transaction_logs ALTER COLUMN ip_address SET DEFAULT '127.0.0.1 (SYSTEM)';
          ALTER TABLE transaction_logs ALTER COLUMN ip_address SET NOT NULL;
          CREATE INDEX IF NOT EXISTS idx_tx_logs_created_at ON transaction_logs(created_at DESC);
          CREATE INDEX IF NOT EXISTS idx_tx_logs_event_code ON transaction_logs(event_code);
          CREATE INDEX IF NOT EXISTS idx_tx_logs_event_id ON transaction_logs(event_id);
          CREATE INDEX IF NOT EXISTS idx_tx_logs_category ON transaction_logs(category);
          CREATE INDEX IF NOT EXISTS idx_tx_logs_severity ON transaction_logs(severity);
          CREATE INDEX IF NOT EXISTS idx_tx_logs_ip ON transaction_logs(ip_address);

          CREATE TABLE IF NOT EXISTS active_sessions (
            session_id VARCHAR(128) PRIMARY KEY,
            user_id VARCHAR(128) NOT NULL,
            uid VARCHAR(128),
            username VARCHAR(128),
            email VARCHAR(255),
            auth_method VARCHAR(64) DEFAULT 'local',
            launch_origin VARCHAR(32) DEFAULT 'direct',
            must_change_password BOOLEAN DEFAULT FALSE,
            authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at TIMESTAMPTZ NOT NULL
          );
          ALTER TABLE active_sessions ADD COLUMN IF NOT EXISTS last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
          ALTER TABLE active_sessions ADD COLUMN IF NOT EXISTS launch_origin VARCHAR(32) DEFAULT 'direct';
          CREATE INDEX IF NOT EXISTS idx_active_sessions_user_id ON active_sessions(user_id);

          CREATE TABLE IF NOT EXISTS trusted_devices (
            device_id VARCHAR(64) PRIMARY KEY,
            user_id VARCHAR(128) NOT NULL,
            uid VARCHAR(128),
            username VARCHAR(128),
            email VARCHAR(255),
            token_hash VARCHAR(128) NOT NULL,
            device_label VARCHAR(160) NOT NULL DEFAULT 'Unknown Device',
            user_agent TEXT NOT NULL DEFAULT '',
            ip_address VARCHAR(64) NOT NULL DEFAULT '127.0.0.1',
            trust_days INTEGER NOT NULL DEFAULT 14,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at TIMESTAMPTZ NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_trusted_devices_user_id ON trusted_devices(user_id);
        `);

        for (const [k, v] of Object.entries(DEFAULT_SYSTEM_SETTINGS)) {
          await client.query(
            `INSERT INTO system_settings (setting_key, setting_value, updated_by)
             VALUES ($1, $2, 'system-init')
             ON CONFLICT (setting_key) DO NOTHING`,
            [k, String(v)]
          );
        }

        // Safely migrate legacy admin_local_password or bootstrap from APEX_INITIAL_ADMIN_PASSWORD
        const pwRows = await client.query(
          `SELECT setting_key, setting_value FROM system_settings
           WHERE setting_key IN ('admin_local_password', 'admin_password_hash')`
        );
        const pwMap = {};
        for (const r of pwRows.rows) pwMap[r.setting_key] = r.setting_value;
        const reconciled = reconcileAdminPasswordSettings(pwMap);
        if (reconciled.admin_password_hash) {
          await client.query(
            `INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at)
             VALUES ('admin_password_hash', $1, 'system-migration', NOW())
             ON CONFLICT (setting_key) DO UPDATE SET
               setting_value = EXCLUDED.setting_value,
               updated_by = 'system-migration',
               updated_at = NOW()`,
            [reconciled.admin_password_hash]
          );
        }
        if (reconciled.removeLegacyKey) {
          await client.query(`DELETE FROM system_settings WHERE setting_key = 'admin_local_password'`);
        }

        // Migrate legacy U01 (even if previously edited to Patinun.T) -> canonical Local Admin ('admin')
        const existingAdminRows = await client.query(
          `SELECT doc_id, data FROM apex_documents
           WHERE collection = 'users' AND doc_id IN ('U01', 'admin')`
        );
        const u01Row = existingAdminRows.rows.find(r => r.doc_id === 'U01');
        const adminRow = existingAdminRows.rows.find(r => r.doc_id === 'admin');
        if (!adminRow) {
          const canonicalAdmin = buildPrimaryAdminRecord(u01Row ? u01Row.data : null);
          await client.query(
            `INSERT INTO apex_documents (collection, doc_id, data, updated_by)
             VALUES ('users', 'admin', $1::jsonb, 'system-init')
             ON CONFLICT (collection, doc_id) DO NOTHING`,
            [JSON.stringify(canonicalAdmin)]
          );
        }
        if (u01Row) {
          await client.query(
            `DELETE FROM apex_documents WHERE collection = 'users' AND doc_id = 'U01'`
          );
          await client.query(
            `UPDATE active_sessions
             SET user_id = 'admin', uid = 'admin', username = 'admin'
             WHERE LOWER(user_id) = 'u01' OR LOWER(COALESCE(uid, '')) = 'u01'`
          );
        }
        usePostgres = true;
        console.log('[DB] Connected to PostgreSQL (dept-db) and verified schema.');
        return true;
      } finally {
        client.release();
      }
    } catch (err) {
      console.warn(`[DB] PostgreSQL connection attempt ${attempt}/5 failed: ${err.message}`);
      await new Promise(r => setTimeout(r, 1200));
    }
  }

  console.warn('[DB] Falling back to local persistent JSON store (app/data/local-store.json).');
  loadFallbackStore();
  if (!memoryStore.collections.users) memoryStore.collections.users = {};
  const migratedUsers = migrateLegacyU01UserMap(memoryStore.collections.users);
  let migratedSessions = false;
  if (memoryStore.active_sessions) {
    for (const sess of Object.values(memoryStore.active_sessions)) {
      if (sess && (String(sess.userId || '').toLowerCase() === 'u01' || String(sess.uid || '').toLowerCase() === 'u01')) {
        sess.userId = 'admin';
        sess.uid = 'admin';
        sess.username = 'admin';
        migratedSessions = true;
      }
    }
  }
  if (migratedUsers.mutated || migratedSessions) {
    saveFallbackStore();
  }
  return false;
}

// --- Collection CRUD Operations ---

async function getCollection(collection) {
  if (!VALID_COLLECTIONS.has(collection)) {
    throw new Error(`Invalid collection: ${collection}`);
  }
  if (usePostgres) {
    const res = await pool.query(
      'SELECT doc_id, data FROM apex_documents WHERE collection = $1 ORDER BY doc_id ASC',
      [collection]
    );
    return res.rows.map(r => ({ id: r.doc_id, ...r.data }));
  }
  const col = memoryStore.collections[collection] || {};
  return Object.entries(col).map(([id, data]) => ({ id, ...data }));
}

async function getAllCollectionsSnapshot() {
  const result = {};
  for (const col of VALID_COLLECTIONS) {
    if (col === 'assets') continue;
    result[col] = [];
  }
  if (usePostgres) {
    const res = await pool.query(
      "SELECT collection, doc_id, data FROM apex_documents WHERE collection <> 'assets'"
    );
    for (const row of res.rows) {
      if (!result[row.collection]) result[row.collection] = [];
      result[row.collection].push({ id: row.doc_id, ...row.data });
    }
    return result;
  }
  for (const col of Object.keys(result)) {
    const map = memoryStore.collections[col] || {};
    result[col] = Object.entries(map).map(([id, data]) => ({ id, ...data }));
  }
  return result;
}

async function getDoc(collection, docId) {
  if (!VALID_COLLECTIONS.has(collection)) {
    throw new Error(`Invalid collection: ${collection}`);
  }
  if (usePostgres) {
    const res = await pool.query(
      'SELECT doc_id, data FROM apex_documents WHERE collection = $1 AND doc_id = $2',
      [collection, String(docId)]
    );
    if (!res.rows.length) return null;
    return { id: res.rows[0].doc_id, ...res.rows[0].data };
  }
  const col = memoryStore.collections[collection] || {};
  const d = col[String(docId)];
  return d ? { id: String(docId), ...d } : null;
}

async function setDoc(collection, docId, data, actorId = 'system') {
  if (!VALID_COLLECTIONS.has(collection)) {
    throw new Error(`Invalid collection: ${collection}`);
  }
  const id = String(docId);
  const payload = { ...data, id };
  if (usePostgres) {
    await pool.query(
      `INSERT INTO apex_documents (collection, doc_id, data, updated_at, updated_by)
       VALUES ($1, $2, $3::jsonb, NOW(), $4)
       ON CONFLICT (collection, doc_id)
       DO UPDATE SET data = $3::jsonb, updated_at = NOW(), updated_by = $4`,
      [collection, id, JSON.stringify(payload), actorId]
    );
  } else {
    if (!memoryStore.collections[collection]) memoryStore.collections[collection] = {};
    memoryStore.collections[collection][id] = payload;
    saveFallbackStore();
  }
  return payload;
}

async function updateDoc(collection, docId, patch, actorId = 'system') {
  if (!VALID_COLLECTIONS.has(collection)) {
    throw new Error(`Invalid collection: ${collection}`);
  }
  const id = String(docId);
  const existing = (await getDoc(collection, id)) || { id };
  const merged = { ...existing, ...patch, id };
  return setDoc(collection, id, merged, actorId);
}

async function deleteDoc(collection, docId) {
  if (!VALID_COLLECTIONS.has(collection)) {
    throw new Error(`Invalid collection: ${collection}`);
  }
  const id = String(docId);
  if (usePostgres) {
    await pool.query(
      'DELETE FROM apex_documents WHERE collection = $1 AND doc_id = $2',
      [collection, id]
    );
  } else {
    if (memoryStore.collections[collection]) {
      delete memoryStore.collections[collection][id];
      saveFallbackStore();
    }
  }
  return true;
}

// --- System Settings (Zero .env Dependency) ---

let settingsCache = null;
let settingsCacheExpiresAt = 0;

function invalidateSettingsCache() {
  settingsCache = null;
  settingsCacheExpiresAt = 0;
}

async function getSystemSettings() {
  if (settingsCache && Date.now() < settingsCacheExpiresAt) {
    return { ...settingsCache };
  }
  if (usePostgres) {
    const res = await pool.query('SELECT setting_key, setting_value FROM system_settings');
    const out = { ...DEFAULT_SYSTEM_SETTINGS };
    for (const r of res.rows) out[r.setting_key] = r.setting_value;
    settingsCache = out;
    settingsCacheExpiresAt = Date.now() + 15000;
    return { ...out };
  }
  const out = { ...DEFAULT_SYSTEM_SETTINGS, ...memoryStore.system_settings };
  settingsCache = out;
  settingsCacheExpiresAt = Date.now() + 15000;
  return { ...out };
}

async function updateSystemSettings(updates, actorId = 'admin') {
  invalidateSettingsCache();
  if (usePostgres) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const [k, v] of Object.entries(updates)) {
        if (!(k in DEFAULT_SYSTEM_SETTINGS)) continue;
        await client.query(
          `INSERT INTO system_settings (setting_key, setting_value, updated_at, updated_by)
           VALUES ($1, $2, NOW(), $3)
           ON CONFLICT (setting_key)
           DO UPDATE SET setting_value = $2, updated_at = NOW(), updated_by = $3`,
          [k, String(v ?? ''), actorId]
        );
      }
      await client.query('COMMIT');
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  } else {
    for (const [k, v] of Object.entries(updates)) {
      if (k in DEFAULT_SYSTEM_SETTINGS) {
        memoryStore.system_settings[k] = String(v ?? '');
      }
    }
    saveFallbackStore();
  }
  return getSystemSettings();
}

// --- Transaction Audit Logs (ISO/IEC 27001:2022 A.8.15) ---

async function insertAuditLog({
  eventCode,
  actorId = 'anonymous',
  actorEmail = '',
  actorRole = '',
  ipAddress = '127.0.0.1 (SYSTEM)',
  targetResource = '',
  details = {},
  eventId,
  category,
  severity,
  status,
  skipCiamShip = false
}, queryClient = null) {
  const safeIp = String(ipAddress || '').trim() || '127.0.0.1 (SYSTEM)';
  const safeDetails = redactSensitiveDetails(details || {});
  const tax = resolveAuditTaxonomy(eventCode, safeDetails, {
    event_id: eventId,
    category,
    severity,
    status
  });
  const externalEventId = `apex-tx-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const createdAtIso = new Date().toISOString();

  let savedRow = {
    id: null,
    event_code: eventCode,
    event_id: tax.event_id,
    category: tax.category,
    severity: tax.severity,
    status: tax.status,
    external_event_id: externalEventId,
    actor_id: actorId,
    actor_email: actorEmail,
    actor_role: actorRole,
    ip_address: safeIp,
    target_resource: targetResource,
    details: safeDetails,
    created_at: createdAtIso
  };

  if (usePostgres) {
    const res = await (queryClient || pool).query(
      `INSERT INTO transaction_logs
       (event_code, event_id, category, severity, status, external_event_id, actor_id, actor_email, actor_role, ip_address, target_resource, details, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, NOW())
       RETURNING id, created_at`,
      [
        eventCode,
        tax.event_id,
        tax.category,
        tax.severity,
        tax.status,
        externalEventId,
        actorId,
        actorEmail,
        actorRole,
        safeIp,
        targetResource,
        JSON.stringify(safeDetails)
      ]
    );
    if (res.rows[0]) {
      savedRow.id = res.rows[0].id;
      savedRow.created_at = res.rows[0].created_at;
    }
  } else {
    savedRow.id = memoryStore.transaction_logs.length + 1;
    memoryStore.transaction_logs.unshift(savedRow);
    memoryStore.transaction_logs = memoryStore.transaction_logs.slice(0, 500);
    saveFallbackStore();
  }

  if (!skipCiamShip) {
    logShipper.enqueueLogShipToCiam(savedRow, () => getSystemSettings());
  }
  return savedRow;
}

async function getAuditLogs(limitOrOptions = 100) {
  const opts =
    limitOrOptions && typeof limitOrOptions === 'object'
      ? limitOrOptions
      : { limit: limitOrOptions };
  const safeLimit = Math.min(Math.max(1, Number(opts.limit) || 100), 500);
  const filterEventId =
    opts.event_id !== undefined && opts.event_id !== null && String(opts.event_id).trim() !== ''
      ? Number(opts.event_id)
      : null;
  const filterCategory = opts.category ? String(opts.category).trim().toUpperCase() : '';
  const filterSeverity = opts.severity ? String(opts.severity).trim().toUpperCase() : '';
  const filterStatus = opts.status ? String(opts.status).trim().toUpperCase() : '';
  const filterSearch = opts.search ? String(opts.search).trim().toLowerCase() : '';
  const filterFromMs = opts.date_from ? Date.parse(String(opts.date_from)) : NaN;
  const filterToMs = opts.date_to ? Date.parse(String(opts.date_to)) : NaN;

  if (usePostgres) {
    const clauses = [];
    const params = [];
    if (Number.isFinite(filterEventId)) {
      params.push(filterEventId);
      clauses.push(`event_id = $${params.length}`);
    }
    if (filterCategory) {
      params.push(filterCategory);
      clauses.push(`UPPER(category) = $${params.length}`);
    }
    if (filterSeverity) {
      params.push(filterSeverity);
      clauses.push(`UPPER(severity) = $${params.length}`);
    }
    if (filterStatus) {
      params.push(filterStatus);
      clauses.push(`UPPER(status) = $${params.length}`);
    }
    if (Number.isFinite(filterFromMs)) {
      params.push(new Date(filterFromMs).toISOString());
      clauses.push(`created_at >= $${params.length}::timestamptz`);
    }
    if (Number.isFinite(filterToMs)) {
      params.push(new Date(filterToMs).toISOString());
      clauses.push(`created_at <= $${params.length}::timestamptz`);
    }
    if (filterSearch) {
      params.push(`%${filterSearch}%`);
      const idx = params.length;
      clauses.push(
        `(LOWER(COALESCE(event_code,'')) LIKE $${idx} OR LOWER(COALESCE(actor_id,'')) LIKE $${idx} OR LOWER(COALESCE(actor_email,'')) LIKE $${idx} OR LOWER(COALESCE(target_resource,'')) LIKE $${idx} OR LOWER(COALESCE(ip_address,'')) LIKE $${idx} OR LOWER(details::text) LIKE $${idx})`
      );
    }
    params.push(safeLimit);
    const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await pool.query(
      `SELECT id, event_code, event_id, category, severity, status, external_event_id, actor_id, actor_email, actor_role, ip_address, target_resource, details, created_at
       FROM transaction_logs
       ${whereSql}
       ORDER BY created_at DESC
       LIMIT $${params.length}`,
      params
    );
    return res.rows;
  }

  return memoryStore.transaction_logs
    .filter(row => {
      const tax = resolveAuditTaxonomy(row.event_code, row.details, row);
      if (Number.isFinite(filterEventId) && Number(tax.event_id) !== filterEventId) return false;
      if (filterCategory && tax.category !== filterCategory) return false;
      if (filterSeverity && tax.severity !== filterSeverity) return false;
      if (filterStatus && tax.status !== filterStatus) return false;
      const rowMs = row.created_at ? Date.parse(row.created_at) : NaN;
      if (Number.isFinite(filterFromMs) && (!Number.isFinite(rowMs) || rowMs < filterFromMs)) return false;
      if (Number.isFinite(filterToMs) && (!Number.isFinite(rowMs) || rowMs > filterToMs)) return false;
      if (filterSearch) {
        const hay = [
          row.event_code,
          tax.event_id,
          row.actor_id,
          row.actor_email,
          row.target_resource,
          row.ip_address,
          JSON.stringify(row.details || {})
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(filterSearch)) return false;
      }
      return true;
    })
    .slice(0, safeLimit);
}

// Delete only the exact reviewed user document and preserve the audit snapshot atomically in PostgreSQL.
async function deleteExternalUserWithAudit(expectedUser, auditEvent) {
  if (!expectedUser?.id || auditEvent?.eventCode !== 'USER-DELETE') {
    throw new Error('Invalid external user deletion request');
  }
  const id = String(expectedUser.id);
  if (usePostgres) {
    const client = await pool.connect();
    let savedRow;
    try {
      await client.query('BEGIN');
      const result = await client.query(
        "DELETE FROM apex_documents WHERE collection = 'users' AND doc_id = $1 AND (data - 'id') = ($2::jsonb - 'id')",
        [id, JSON.stringify(expectedUser)]
      );
      if (result.rowCount !== 1) {
        await client.query('ROLLBACK');
        return false;
      }
      savedRow = await insertAuditLog({ ...auditEvent, skipCiamShip: true }, client);
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
    if (!auditEvent.skipCiamShip) {
      logShipper.enqueueLogShipToCiam(savedRow, () => getSystemSettings());
    }
    return true;
  }

  // Local verification store: require the same document and successful audit first.
  const existing = await getDoc('users', id);
  if (!existing || !require('util').isDeepStrictEqual(existing, expectedUser)) return false;
  await insertAuditLog(auditEvent);
  await deleteDoc('users', id);
  return true;
}

async function countUserAuditLogs(identifiers = [], targetResources = []) {
  const keys = Array.from(
    new Set(
      (Array.isArray(identifiers) ? identifiers : [identifiers])
        .filter(Boolean)
        .map(v => String(v).trim().toLowerCase())
    )
  );
  const resKeys = Array.from(
    new Set(
      (Array.isArray(targetResources) ? targetResources : [targetResources])
        .filter(Boolean)
        .map(v => String(v).trim().toLowerCase())
    )
  );
  if (!keys.length && !resKeys.length) return 0;

  if (usePostgres) {
    const res = await pool.query(
      `SELECT COUNT(*)::int AS cnt
       FROM transaction_logs
       WHERE LOWER(COALESCE(actor_id,'')) = ANY($1::text[])
          OR LOWER(COALESCE(actor_email,'')) = ANY($1::text[])
          OR LOWER(COALESCE(target_resource,'')) = ANY($2::text[])`,
      [keys, resKeys]
    );
    return Number(res.rows[0]?.cnt || 0);
  }

  return memoryStore.transaction_logs.filter(row => {
    const aId = String(row.actor_id || '').trim().toLowerCase();
    const aEmail = String(row.actor_email || '').trim().toLowerCase();
    const tRes = String(row.target_resource || '').trim().toLowerCase();
    return (
      (aId && keys.includes(aId)) ||
      (aEmail && keys.includes(aEmail)) ||
      (tRes && resKeys.includes(tRes))
    );
  }).length;
}

function isUsingPostgres() {
  return usePostgres;
}

// --- Persistent Active Sessions (ISO/IEC 27001:2022 Session Lifecycle) ---

async function saveSession(sessionId, sessionData = {}) {
  if (!sessionId) return null;
  const expiresAtMs = Number(sessionData.expiresAt) || (Date.now() + 480 * 60 * 1000);
  const expiresIso = new Date(expiresAtMs).toISOString();
  const authIso = sessionData.authenticatedAt || new Date().toISOString();
  const lastActivityAtMs = Number(sessionData.lastActivityAt) || Date.now();
  const lastActivityIso = new Date(lastActivityAtMs).toISOString();
  const normalized = {
    userId: String(sessionData.userId || ''),
    uid: String(sessionData.uid || sessionData.userId || ''),
    username: String(sessionData.username || sessionData.uid || sessionData.userId || ''),
    email: String(sessionData.email || ''),
    authMethod: String(sessionData.authMethod || 'local'),
    launchOrigin: sessionData.launchOrigin === 'portal' ? 'portal' : 'direct',
    mustChangePassword: Boolean(sessionData.mustChangePassword),
    authenticatedAt: authIso,
    lastActivityAt: lastActivityAtMs,
    expiresAt: expiresAtMs
  };

  if (usePostgres) {
    await pool.query(
      `INSERT INTO active_sessions
       (session_id, user_id, uid, username, email, auth_method, launch_origin, must_change_password, authenticated_at, last_activity_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz, $10::timestamptz, $11::timestamptz)
       ON CONFLICT (session_id) DO UPDATE SET
         user_id = EXCLUDED.user_id,
         uid = EXCLUDED.uid,
         username = EXCLUDED.username,
         email = EXCLUDED.email,
         auth_method = EXCLUDED.auth_method,
         launch_origin = EXCLUDED.launch_origin,
         must_change_password = EXCLUDED.must_change_password,
         last_activity_at = EXCLUDED.last_activity_at,
         expires_at = EXCLUDED.expires_at`,
      [
        sessionId,
        normalized.userId,
        normalized.uid,
        normalized.username,
        normalized.email,
        normalized.authMethod,
        normalized.launchOrigin,
        normalized.mustChangePassword,
        authIso,
        lastActivityIso,
        expiresIso
      ]
    );
  } else {
    if (!memoryStore.active_sessions) memoryStore.active_sessions = {};
    memoryStore.active_sessions[sessionId] = normalized;
    saveFallbackStore();
  }
  return normalized;
}

async function getSession(sessionId) {
  if (!sessionId) return null;
  if (usePostgres) {
    const res = await pool.query(
      `SELECT session_id, user_id, uid, username, email, auth_method, launch_origin, must_change_password, authenticated_at, last_activity_at, expires_at
       FROM active_sessions
       WHERE session_id = $1`,
      [sessionId]
    );
    if (!res.rows.length) return null;
    const row = res.rows[0];
    const expiresAtMs = new Date(row.expires_at).getTime();
    if (!Number.isFinite(expiresAtMs) || Date.now() > expiresAtMs) {
      await deleteSession(sessionId);
      return null;
    }
    const authIso = new Date(row.authenticated_at).toISOString();
    const lastActMs = row.last_activity_at
      ? new Date(row.last_activity_at).getTime()
      : new Date(row.authenticated_at).getTime();
    return {
      userId: row.user_id,
      uid: row.uid || row.user_id,
      username: row.username || row.uid || row.user_id,
      email: row.email || '',
      authMethod: row.auth_method || 'local',
      launchOrigin: row.launch_origin === 'portal' ? 'portal' : 'direct',
      mustChangePassword: Boolean(row.must_change_password),
      authenticatedAt: authIso,
      lastActivityAt: Number.isFinite(lastActMs) ? lastActMs : Date.now(),
      expiresAt: expiresAtMs
    };
  }

  const sess = memoryStore.active_sessions?.[sessionId];
  if (!sess) return null;
  if (sess.expiresAt && Date.now() > Number(sess.expiresAt)) {
    delete memoryStore.active_sessions[sessionId];
    saveFallbackStore();
    return null;
  }
  return {
    ...sess,
    launchOrigin: sess.launchOrigin === 'portal' ? 'portal' : 'direct',
    lastActivityAt: Number(sess.lastActivityAt) || new Date(sess.authenticatedAt || Date.now()).getTime()
  };
}

async function touchSessionActivity(sessionId, nowMs = Date.now()) {
  if (!sessionId) return false;
  const ts = Number(nowMs) || Date.now();
  if (usePostgres) {
    await pool.query(
      `UPDATE active_sessions SET last_activity_at = $2::timestamptz WHERE session_id = $1`,
      [sessionId, new Date(ts).toISOString()]
    );
    return true;
  }
  if (memoryStore.active_sessions?.[sessionId]) {
    memoryStore.active_sessions[sessionId].lastActivityAt = ts;
    saveFallbackStore();
    return true;
  }
  return false;
}

async function deleteSession(sessionId) {
  if (!sessionId) return false;
  if (usePostgres) {
    await pool.query('DELETE FROM active_sessions WHERE session_id = $1', [sessionId]);
  } else if (memoryStore.active_sessions && sessionId in memoryStore.active_sessions) {
    delete memoryStore.active_sessions[sessionId];
    saveFallbackStore();
  }
  return true;
}

async function deleteUserSessions(identifiers = []) {
  const keys = Array.from(
    new Set(
      (Array.isArray(identifiers) ? identifiers : [identifiers])
        .filter(Boolean)
        .map(v => String(v).trim().toLowerCase())
        .filter(Boolean)
    )
  );
  if (!keys.length) return 0;

  if (usePostgres) {
    const res = await pool.query(
      `DELETE FROM active_sessions
       WHERE LOWER(COALESCE(user_id, '')) = ANY($1)
          OR LOWER(COALESCE(uid, '')) = ANY($1)
          OR LOWER(COALESCE(username, '')) = ANY($1)
          OR LOWER(COALESCE(email, '')) = ANY($1)`,
      [keys]
    );
    return res.rowCount || 0;
  }

  let removed = 0;
  if (memoryStore.active_sessions) {
    const keySet = new Set(keys);
    for (const [sid, sess] of Object.entries(memoryStore.active_sessions)) {
      const candidates = [sess.userId, sess.uid, sess.username, sess.email]
        .filter(Boolean)
        .map(v => String(v).trim().toLowerCase());
      if (candidates.some(c => keySet.has(c))) {
        delete memoryStore.active_sessions[sid];
        removed++;
      }
    }
    if (removed > 0) saveFallbackStore();
  }
  return removed;
}

// --- Trusted Devices (7-14 Days Remember Device after 2FA) ---

async function saveTrustedDevice({
  deviceId,
  userId,
  uid = '',
  username = '',
  email = '',
  tokenHash,
  deviceLabel = 'Unknown Device',
  userAgent = '',
  ipAddress = '127.0.0.1',
  trustDays = 14,
  expiresAt
} = {}) {
  if (!deviceId || !userId || !tokenHash) return null;
  const clampedDays = Math.min(14, Math.max(7, Number(trustDays) || 14));
  const expiresAtMs = Number(expiresAt) || (Date.now() + clampedDays * 86400 * 1000);
  const nowIso = new Date().toISOString();
  const expiresIso = new Date(expiresAtMs).toISOString();
  const normalized = {
    deviceId: String(deviceId),
    userId: String(userId),
    uid: String(uid || userId),
    username: String(username || uid || userId),
    email: String(email || ''),
    tokenHash: String(tokenHash),
    deviceLabel: String(deviceLabel || 'Unknown Device').slice(0, 160),
    userAgent: String(userAgent || '').slice(0, 500),
    ipAddress: String(ipAddress || '127.0.0.1').slice(0, 64),
    trustDays: clampedDays,
    createdAt: nowIso,
    lastUsedAt: nowIso,
    expiresAt: expiresAtMs
  };

  if (usePostgres) {
    await pool.query(
      `INSERT INTO trusted_devices
       (device_id, user_id, uid, username, email, token_hash, device_label, user_agent, ip_address, trust_days, created_at, last_used_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::timestamptz, $11::timestamptz, $12::timestamptz)
       ON CONFLICT (device_id) DO UPDATE SET
         token_hash = EXCLUDED.token_hash,
         device_label = EXCLUDED.device_label,
         user_agent = EXCLUDED.user_agent,
         ip_address = EXCLUDED.ip_address,
         trust_days = EXCLUDED.trust_days,
         last_used_at = EXCLUDED.last_used_at,
         expires_at = EXCLUDED.expires_at`,
      [
        normalized.deviceId,
        normalized.userId,
        normalized.uid,
        normalized.username,
        normalized.email,
        normalized.tokenHash,
        normalized.deviceLabel,
        normalized.userAgent,
        normalized.ipAddress,
        normalized.trustDays,
        nowIso,
        expiresIso
      ]
    );
  } else {
    if (!memoryStore.trusted_devices) memoryStore.trusted_devices = {};
    memoryStore.trusted_devices[normalized.deviceId] = normalized;
    saveFallbackStore();
  }
  return normalized;
}

async function getTrustedDevice(deviceId) {
  if (!deviceId) return null;
  if (usePostgres) {
    const res = await pool.query(
      `SELECT device_id, user_id, uid, username, email, token_hash, device_label, user_agent, ip_address, trust_days, created_at, last_used_at, expires_at
       FROM trusted_devices
       WHERE device_id = $1`,
      [String(deviceId)]
    );
    if (!res.rows.length) return null;
    const r = res.rows[0];
    const expMs = new Date(r.expires_at).getTime();
    if (!Number.isFinite(expMs) || Date.now() > expMs) {
      await deleteTrustedDevice(deviceId);
      return null;
    }
    return {
      deviceId: r.device_id,
      userId: r.user_id,
      uid: r.uid || r.user_id,
      username: r.username || r.uid || r.user_id,
      email: r.email || '',
      tokenHash: r.token_hash,
      deviceLabel: r.device_label || 'Unknown Device',
      userAgent: r.user_agent || '',
      ipAddress: r.ip_address || '',
      trustDays: Number(r.trust_days) || 14,
      createdAt: new Date(r.created_at).toISOString(),
      lastUsedAt: new Date(r.last_used_at).toISOString(),
      expiresAt: expMs
    };
  }
  const rec = memoryStore.trusted_devices?.[String(deviceId)];
  if (!rec) return null;
  if (!Number.isFinite(Number(rec.expiresAt)) || Date.now() > Number(rec.expiresAt)) {
    delete memoryStore.trusted_devices[String(deviceId)];
    saveFallbackStore();
    return null;
  }
  return { ...rec };
}

function sanitizeTrustedDeviceRecord(rec) {
  return {
    device_id: rec.deviceId,
    device_label: rec.deviceLabel || 'Unknown Device',
    ip_address: rec.ipAddress || '',
    trust_days: Number(rec.trustDays) || 14,
    created_at: rec.createdAt,
    last_used_at: rec.lastUsedAt,
    expires_at: new Date(rec.expiresAt).toISOString()
  };
}

async function listUserTrustedDevices(userOrId) {
  const rawList =
    userOrId && typeof userOrId === 'object'
      ? [userOrId.id, userOrId.uid, userOrId.username, userOrId.email]
      : [userOrId];
  const keys = Array.from(
    new Set(rawList.filter(Boolean).map(v => String(v).trim().toLowerCase()).filter(Boolean))
  );
  if (!keys.length) return [];

  if (usePostgres) {
    const res = await pool.query(
      `SELECT device_id, user_id, uid, username, email, device_label, user_agent, ip_address, trust_days, created_at, last_used_at, expires_at
       FROM trusted_devices
       WHERE (LOWER(COALESCE(user_id, '')) = ANY($1)
          OR LOWER(COALESCE(uid, '')) = ANY($1)
          OR LOWER(COALESCE(username, '')) = ANY($1)
          OR LOWER(COALESCE(email, '')) = ANY($1))
         AND expires_at > NOW()
       ORDER BY last_used_at DESC`,
      [keys]
    );
    return res.rows.map(r => ({
      device_id: r.device_id,
      device_label: r.device_label || 'Unknown Device',
      ip_address: r.ip_address || '',
      trust_days: Number(r.trust_days) || 14,
      created_at: new Date(r.created_at).toISOString(),
      last_used_at: new Date(r.last_used_at).toISOString(),
      expires_at: new Date(r.expires_at).toISOString()
    }));
  }

  const keySet = new Set(keys);
  const now = Date.now();
  let expiredCleaned = false;
  const out = [];
  for (const [did, rec] of Object.entries(memoryStore.trusted_devices || {})) {
    if (!Number.isFinite(Number(rec.expiresAt)) || now > Number(rec.expiresAt)) {
      delete memoryStore.trusted_devices[did];
      expiredCleaned = true;
      continue;
    }
    const candidates = [rec.userId, rec.uid, rec.username, rec.email]
      .filter(Boolean)
      .map(v => String(v).trim().toLowerCase());
    if (candidates.some(c => keySet.has(c))) {
      out.push(sanitizeTrustedDeviceRecord(rec));
    }
  }
  if (expiredCleaned) saveFallbackStore();
  return out.sort((a, b) => new Date(b.last_used_at).getTime() - new Date(a.last_used_at).getTime());
}

async function touchTrustedDevice(deviceId, ipAddress = '') {
  if (!deviceId) return false;
  const nowIso = new Date().toISOString();
  if (usePostgres) {
    await pool.query(
      `UPDATE trusted_devices
       SET last_used_at = $2::timestamptz,
           ip_address = CASE WHEN $3 <> '' THEN $3 ELSE ip_address END
       WHERE device_id = $1`,
      [String(deviceId), nowIso, String(ipAddress || '').slice(0, 64)]
    );
    return true;
  }
  const rec = memoryStore.trusted_devices?.[String(deviceId)];
  if (!rec) return false;
  rec.lastUsedAt = nowIso;
  if (ipAddress) rec.ipAddress = String(ipAddress).slice(0, 64);
  saveFallbackStore();
  return true;
}

async function deleteTrustedDevice(deviceId, userId = null) {
  if (!deviceId) return false;
  const did = String(deviceId);
  if (usePostgres) {
    if (userId) {
      const uidKey = String(userId).trim().toLowerCase();
      const res = await pool.query(
        `DELETE FROM trusted_devices
         WHERE device_id = $1
           AND (LOWER(COALESCE(user_id, '')) = $2 OR LOWER(COALESCE(uid, '')) = $2 OR LOWER(COALESCE(username, '')) = $2)`,
        [did, uidKey]
      );
      return (res.rowCount || 0) > 0;
    }
    const res = await pool.query(`DELETE FROM trusted_devices WHERE device_id = $1`, [did]);
    return (res.rowCount || 0) > 0;
  }
  const rec = memoryStore.trusted_devices?.[did];
  if (!rec) return false;
  if (userId) {
    const uidKey = String(userId).trim().toLowerCase();
    const matches = [rec.userId, rec.uid, rec.username]
      .filter(Boolean)
      .some(v => String(v).trim().toLowerCase() === uidKey);
    if (!matches) return false;
  }
  delete memoryStore.trusted_devices[did];
  saveFallbackStore();
  return true;
}

async function deleteUserTrustedDevices(identifiers = []) {
  const keys = Array.from(
    new Set(
      (Array.isArray(identifiers) ? identifiers : [identifiers])
        .filter(Boolean)
        .map(v => String(v).trim().toLowerCase())
        .filter(Boolean)
    )
  );
  if (!keys.length) return 0;

  if (usePostgres) {
    const res = await pool.query(
      `DELETE FROM trusted_devices
       WHERE LOWER(COALESCE(user_id, '')) = ANY($1)
          OR LOWER(COALESCE(uid, '')) = ANY($1)
          OR LOWER(COALESCE(username, '')) = ANY($1)
          OR LOWER(COALESCE(email, '')) = ANY($1)`,
      [keys]
    );
    return res.rowCount || 0;
  }

  let removed = 0;
  if (memoryStore.trusted_devices) {
    const keySet = new Set(keys);
    for (const [did, rec] of Object.entries(memoryStore.trusted_devices)) {
      const candidates = [rec.userId, rec.uid, rec.username, rec.email]
        .filter(Boolean)
        .map(v => String(v).trim().toLowerCase());
      if (candidates.some(c => keySet.has(c))) {
        delete memoryStore.trusted_devices[did];
        removed++;
      }
    }
    if (removed > 0) saveFallbackStore();
  }
  return removed;
}

module.exports = {
  VALID_COLLECTIONS,
  DEFAULT_SYSTEM_SETTINGS,
  hashPassword,
  verifyPassword,
  reconcileAdminPasswordSettings,
  initDatabase,
  isUsingPostgres,
  getCollection,
  getAllCollectionsSnapshot,
  getDoc,
  setDoc,
  updateDoc,
  deleteDoc,
  getSystemSettings,
  updateSystemSettings,
  invalidateSettingsCache,
  insertAuditLog,
  getAuditLogs,
  countUserAuditLogs,
  deleteExternalUserWithAudit,
  saveSession,
  getSession,
  touchSessionActivity,
  deleteSession,
  deleteUserSessions,
  saveTrustedDevice,
  getTrustedDevice,
  listUserTrustedDevices,
  touchTrustedDevice,
  deleteTrustedDevice,
  deleteUserTrustedDevices,
  buildPrimaryAdminRecord,
  migrateLegacyU01UserMap
};
