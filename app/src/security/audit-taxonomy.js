/**
 * APEX (apex.windowasia.com) - Track A: CIAM v2.20.0 Windows-Aligned Audit Taxonomy & Formatters
 * Maps APEX event codes to Microsoft Windows Security Event IDs (46xx/47xx) & CIAM 51xx-56xx,
 * provides recursive secret redaction, and exports CSV / Elastic Common Schema 8.11 JSON / CEF.
 */

const SENSITIVE_KEY_PATTERN = /(pass(word)?|token|secret|api_?key|authorization|cookie|private_?key|totp_secret|otp_code)/i;

const EVENT_TAXONOMY_MAP = {
  'SSO-01': { event_id: 4624, category: 'AUTH', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_LOGIN_SUCCESS' },
  'SSO-02': { event_id: 4625, category: 'AUTH', severity: 'MEDIUM', status: 'FAILED', action_type: 'SPOKE_LOGIN_FAILED' },
  'SSO-03': { event_id: 4634, category: 'AUTH', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_LOGOUT' },
  'SSO-04': { event_id: 4625, category: 'AUTH', severity: 'HIGH', status: 'FAILED', action_type: 'SPOKE_ACCOUNT_BLOCKED' },
  'TO-01': { event_id: 4647, category: 'AUTH', severity: 'LOW', status: 'INFO', action_type: 'SPOKE_IDLE_TIMEOUT' },
  'BG-01': { event_id: 5601, category: 'SPOKE_APP', severity: 'CRITICAL', status: 'WARNING', action_type: 'SPOKE_BREAK_GLASS_TOGGLE' },
  'BG-02': { event_id: 4624, category: 'AUTH', severity: 'HIGH', status: 'SUCCESS', action_type: 'SPOKE_BREAK_GLASS_LOGIN' },
  'CFG-01': { event_id: 4719, category: 'POLICY', severity: 'MEDIUM', status: 'SUCCESS', action_type: 'SPOKE_SETTINGS_UPDATED' },
  PW_CHANGE: { event_id: 4723, category: 'IDENTITY', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_PASSWORD_CHANGED' },
  PW_RESET: { event_id: 4724, category: 'IDENTITY', severity: 'MEDIUM', status: 'SUCCESS', action_type: 'SPOKE_PASSWORD_RESET' },
  'USER-CREATE': { event_id: 4720, category: 'IDENTITY', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_USER_CREATED' },
  'USER-PROVISION': { event_id: 4720, category: 'IDENTITY', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_USER_PROVISIONED' },
  'USER-INVITE': { event_id: 4720, category: 'IDENTITY', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_USER_INVITED' },
  'USER-REGISTER': { event_id: 4720, category: 'IDENTITY', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_USER_REGISTERED' },
  'USER-ENABLE': { event_id: 4722, category: 'IDENTITY', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_USER_ENABLED' },
  'USER-DISABLE': { event_id: 4725, category: 'IDENTITY', severity: 'HIGH', status: 'WARNING', action_type: 'SPOKE_USER_DISABLED' },
  'USER-OFFBOARD': { event_id: 4725, category: 'IDENTITY', severity: 'HIGH', status: 'WARNING', action_type: 'SPOKE_USER_OFFBOARDED' },
  'ACCOUNT-EXPIRED': { event_id: 4725, category: 'IDENTITY', severity: 'HIGH', status: 'WARNING', action_type: 'SPOKE_ACCOUNT_EXPIRED' },
  'USER-DELETE': { event_id: 4726, category: 'IDENTITY', severity: 'HIGH', status: 'SUCCESS', action_type: 'SPOKE_USER_DELETED' },
  'ROLE-CHANGE': { event_id: 4728, category: 'IDENTITY', severity: 'HIGH', status: 'SUCCESS', action_type: 'SPOKE_ROLE_CHANGED' },
  'PERM-CHANGE': { event_id: 4728, category: 'IDENTITY', severity: 'HIGH', status: 'SUCCESS', action_type: 'SPOKE_PERMISSION_CHANGED' },
  'TOTP-ENROLL': { event_id: 4738, category: 'IDENTITY', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_TOTP_ENROLLED' },
  'TOTP-DISABLE': { event_id: 4738, category: 'IDENTITY', severity: 'MEDIUM', status: 'SUCCESS', action_type: 'SPOKE_TOTP_DISABLED' },
  'TOTP-RESET': { event_id: 4738, category: 'IDENTITY', severity: 'MEDIUM', status: 'SUCCESS', action_type: 'SPOKE_TOTP_RESET' },
  '2FA-PREF-UPDATE': { event_id: 4738, category: 'IDENTITY', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_2FA_PREF_UPDATED' },
  'TRUSTED-DEVICE-REVOKE': { event_id: 4738, category: 'IDENTITY', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_TRUSTED_DEVICE_REVOKED' },
  'OTP-SEND': { event_id: 4648, category: 'AUTH', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_OTP_SENT' },
  'OTP-VERIFY': { event_id: 4624, category: 'AUTH', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_OTP_VERIFIED' },
  'OTP-FAIL': { event_id: 4625, category: 'AUTH', severity: 'MEDIUM', status: 'FAILED', action_type: 'SPOKE_OTP_FAILED' },
  IP_RATE_LIMITED: { event_id: 4740, category: 'AUTH', severity: 'HIGH', status: 'FAILED', action_type: 'SPOKE_IP_RATE_LIMITED' },
  BOT_HONEYPOT_DETECTED: { event_id: 4740, category: 'AUTH', severity: 'HIGH', status: 'FAILED', action_type: 'SPOKE_BOT_HONEYPOT' },
  BOT_TIMING_VIOLATION: { event_id: 4740, category: 'AUTH', severity: 'HIGH', status: 'FAILED', action_type: 'SPOKE_BOT_TIMING' },
  'SYNC-01': { event_id: 5301, category: 'SYNC', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_DIRECTORY_SYNC' },
  SPOKE_OVERRIDE_REJECTED: { event_id: 5302, category: 'SYNC', severity: 'HIGH', status: 'WARNING', action_type: 'SPOKE_OVERRIDE_REJECTED' },
  VIEW_SYSTEM_BLUEPRINT: { event_id: 5105, category: 'POLICY', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_BLUEPRINT_VIEWED' },
  EXPORT_SYSTEM_BLUEPRINT: { event_id: 5105, category: 'POLICY', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_BLUEPRINT_EXPORTED' },
  'NOTIFY-TELEGRAM': { event_id: 5502, category: 'SYSTEM_ALERT', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_NOTIFY_TELEGRAM' },
  'NOTIFY-EMAIL': { event_id: 5502, category: 'SYSTEM_ALERT', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_NOTIFY_EMAIL' },
  'DATA-EXPORT': { event_id: 5602, category: 'SPOKE_APP', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_DATA_EXPORT' },
  'AUDIT-EXPORT': { event_id: 5602, category: 'SPOKE_APP', severity: 'LOW', status: 'SUCCESS', action_type: 'SPOKE_AUDIT_EXPORT' },
  'DATA-DELETE': { event_id: 5603, category: 'SPOKE_APP', severity: 'INFO', status: 'SUCCESS', action_type: 'SPOKE_DATA_DELETE' }
};

function resolveAuditTaxonomy(eventCode, details = {}, overrides = {}) {
  const code = String(eventCode || 'EVENT').trim();
  const base = EVENT_TAXONOMY_MAP[code] || {
    event_id: 5603,
    category: 'SPOKE_APP',
    severity: 'INFO',
    status: 'SUCCESS',
    action_type: `SPOKE_${code.replace(/[^A-Za-z0-9_]/g, '_').toUpperCase() || 'EVENT'}`
  };

  let eventId = base.event_id;
  if (code === 'SSO-01' && details && details.auth_method === 'ciam_sso') {
    eventId = 4648;
  }

  return {
    event_id: Number.isFinite(Number(overrides.event_id)) && Number(overrides.event_id) > 0
      ? Number(overrides.event_id)
      : eventId,
    category: overrides.category ? String(overrides.category).toUpperCase() : base.category,
    severity: overrides.severity ? String(overrides.severity).toUpperCase() : base.severity,
    status: overrides.status ? String(overrides.status).toUpperCase() : base.status,
    action_type: overrides.action_type ? String(overrides.action_type) : base.action_type
  };
}

function redactSensitiveDetails(value, depth = 0) {
  if (depth > 8 || value === null || value === undefined) return value;
  if (Array.isArray(value)) {
    return value.map(item => redactSensitiveDetails(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEY_PATTERN.test(k)) {
        out[k] = '***REDACTED***';
      } else {
        out[k] = redactSensitiveDetails(v, depth + 1);
      }
    }
    return out;
  }
  if (typeof value === 'string') {
    return value
      .replace(/\bsec_[A-Za-z0-9_]{6,}\b/g, '***REDACTED***')
      .replace(/Bearer\s+[A-Za-z0-9._\-]{12,}/gi, 'Bearer ***REDACTED***');
  }
  return value;
}

function csvCell(val) {
  let s = val === null || val === undefined ? '' : String(val);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function formatAuditLogsCsv(logs = []) {
  const headers = [
    'id',
    'created_at',
    'event_id',
    'event_code',
    'category',
    'severity',
    'status',
    'actor_id',
    'actor_email',
    'actor_role',
    'ip_address',
    'target_resource',
    'external_event_id',
    'details'
  ];
  const rows = [headers.join(',')];
  for (const l of logs) {
    const tax = resolveAuditTaxonomy(l.event_code, l.details, l);
    const detailsStr = JSON.stringify(redactSensitiveDetails(l.details || {}));
    rows.push(
      [
        l.id ?? '',
        l.created_at ?? '',
        tax.event_id,
        l.event_code ?? '',
        tax.category,
        tax.severity,
        tax.status,
        l.actor_id ?? '',
        l.actor_email ?? '',
        l.actor_role ?? '',
        l.ip_address ?? '',
        l.target_resource ?? '',
        l.external_event_id ?? '',
        detailsStr
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return '\uFEFF' + rows.join('\r\n');
}

function severityToCefLevel(severity) {
  switch (String(severity || 'INFO').toUpperCase()) {
    case 'CRITICAL': return 10;
    case 'HIGH': return 8;
    case 'MEDIUM': return 5;
    case 'LOW': return 3;
    case 'INFO':
    default: return 1;
  }
}

function escapeCefHeader(val) {
  return String(val ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/[\r\n]+/g, ' ');
}

function escapeCefExt(val) {
  return String(val ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/=/g, '\\=')
    .replace(/[\r\n]+/g, ' ');
}

function formatAuditLogsEcsJson(logs = [], { appCode = 'apex', frameworkVersion = '2.20.0' } = {}) {
  const events = logs.map(l => {
    const tax = resolveAuditTaxonomy(l.event_code, l.details, l);
    const cleanDetails = redactSensitiveDetails(l.details || {});
    return {
      '@timestamp': l.created_at || new Date().toISOString(),
      ecs: { version: '8.11.0' },
      event: {
        id: l.external_event_id || String(l.id ?? ''),
        code: String(tax.event_id),
        action: tax.action_type,
        category: [tax.category.toLowerCase()],
        severity: severityToCefLevel(tax.severity),
        outcome: tax.status === 'FAILED' ? 'failure' : 'success',
        original: l.event_code || ''
      },
      observer: {
        vendor: 'WindowAsia',
        product: 'APEX',
        version: frameworkVersion,
        name: appCode
      },
      user: {
        id: l.actor_id || '',
        name: l.actor_id || '',
        email: l.actor_email || '',
        roles: l.actor_role ? [l.actor_role] : []
      },
      source: {
        ip: String(l.ip_address || '127.0.0.1').split(' ')[0]
      },
      resource: l.target_resource || '',
      labels: {
        event_code: l.event_code || '',
        severity_label: tax.severity,
        category: tax.category,
        status: tax.status
      },
      apex: {
        details: cleanDetails
      }
    };
  });

  return {
    ecs_version: '8.11.0',
    source_app: appCode,
    framework_version: frameworkVersion,
    exported_at: new Date().toISOString(),
    count: events.length,
    events
  };
}

function formatAuditLogsCef(logs = [], { frameworkVersion = '2.20.0' } = {}) {
  return logs
    .map(l => {
      const tax = resolveAuditTaxonomy(l.event_code, l.details, l);
      const cleanDetails = redactSensitiveDetails(l.details || {});
      const rtMs = l.created_at ? Date.parse(l.created_at) : Date.now();
      const srcIp = String(l.ip_address || '127.0.0.1').split(' ')[0];
      const msg = `${l.event_code || ''} ${l.target_resource || ''} ${JSON.stringify(cleanDetails)}`.trim();
      const ext = [
        `rt=${Number.isFinite(rtMs) ? rtMs : Date.now()}`,
        `src=${escapeCefExt(srcIp)}`,
        `suser=${escapeCefExt(l.actor_id || '')}`,
        `cs1=${escapeCefExt(l.event_code || '')}`,
        `cs1Label=EventCode`,
        `cs2=${escapeCefExt(tax.category)}`,
        `cs2Label=Category`,
        `cs3=${escapeCefExt(l.external_event_id || String(l.id ?? ''))}`,
        `cs3Label=ExternalEventId`,
        `outcome=${escapeCefExt(tax.status)}`,
        `msg=${escapeCefExt(msg)}`
      ].join(' ');
      return `CEF:0|WindowAsia|APEX|${escapeCefHeader(frameworkVersion)}|${escapeCefHeader(tax.event_id)}|${escapeCefHeader(tax.action_type)}|${severityToCefLevel(tax.severity)}|${ext}`;
    })
    .join('\n');
}

module.exports = {
  EVENT_TAXONOMY_MAP,
  resolveAuditTaxonomy,
  redactSensitiveDetails,
  formatAuditLogsCsv,
  formatAuditLogsEcsJson,
  formatAuditLogsCef
};
