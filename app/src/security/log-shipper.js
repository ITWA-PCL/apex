/**
 * APEX (apex.windowasia.com) - Track A: Centralized Spoke Log Ingestion Shipper (CIAM v2.20.0 §17.3)
 * Non-blocking best-effort shipping to POST {ciam_issuer_url}/api/v1/logs/ingest.
 * Never throws or blocks login/business workflows when CIAM is unreachable or slow.
 */
const { validateOutboundUrl } = require('./headers');
const { resolveAuditTaxonomy, redactSensitiveDetails } = require('./audit-taxonomy');

let customFetchImpl = null;

function setShipFetchImpl(fn) {
  customFetchImpl = typeof fn === 'function' ? fn : null;
}

function buildCiamIngestEvent(logRow = {}, appCode = 'apex') {
  const cleanDetails = redactSensitiveDetails(logRow.details || {});
  const tax = resolveAuditTaxonomy(logRow.event_code, cleanDetails, logRow);
  const reason =
    cleanDetails?.reason ||
    cleanDetails?.action ||
    cleanDetails?.message ||
    `${logRow.event_code || 'EVENT'} ${logRow.target_resource || ''}`.trim();

  return {
    event_id: tax.event_id,
    action_type: tax.action_type,
    category: tax.category,
    severity: tax.severity,
    actor_username: String(logRow.actor_id || 'anonymous'),
    target_username: String(cleanDetails?.target_username || cleanDetails?.username || logRow.actor_id || ''),
    status: tax.status,
    reason: String(reason || ''),
    ip_address: String(logRow.ip_address || '127.0.0.1 (SYSTEM)'),
    external_event_id: String(logRow.external_event_id || `${appCode}-tx-${logRow.id || Date.now()}`),
    occurred_at: logRow.created_at || new Date().toISOString(),
    details: cleanDetails
  };
}

async function shipLogEventToCiam(logRow, settings) {
  try {
    if (!settings || settings.ciam_enabled !== 'true') {
      return { shipped: false, reason: 'ciam_disabled' };
    }
    if (settings.ciam_log_ingest_enabled === 'false') {
      return { shipped: false, reason: 'log_ingest_disabled' };
    }
    const apiKey = String(settings.ciam_management_api_key || '').trim();
    if (!apiKey) {
      return { shipped: false, reason: 'missing_api_key' };
    }
    const rawIssuer = String(settings.ciam_issuer_url || '').trim().replace(/\/+$/, '');
    const urlCheck = validateOutboundUrl(rawIssuer, { allowHttpLocal: false });
    if (!urlCheck.ok) {
      return { shipped: false, reason: `invalid_url:${urlCheck.reason}` };
    }

    const appCode = String(settings.app_code || 'apex').trim().toLowerCase() || 'apex';
    const event = buildCiamIngestEvent(logRow, appCode);
    const endpoint = `${rawIssuer}/api/v1/logs/ingest`;
    const fetchFn = customFetchImpl || global.fetch;
    if (typeof fetchFn !== 'function') {
      return { shipped: false, reason: 'fetch_unavailable' };
    }

    let signal;
    let timer = null;
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
      signal = AbortSignal.timeout(2500);
    } else {
      const controller = new AbortController();
      timer = setTimeout(() => controller.abort(), 2500);
      signal = controller.signal;
    }

    try {
      const resp = await fetchFn(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Spoke-App-Code': appCode,
          'X-Management-API-Key': apiKey
        },
        body: JSON.stringify({
          app_code: appCode,
          events: [event]
        }),
        redirect: 'manual',
        signal
      });
      if (timer) clearTimeout(timer);
      const status = Number(resp?.status || 0);
      return {
        shipped: status >= 200 && status < 300,
        status,
        external_event_id: event.external_event_id
      };
    } catch (err) {
      if (timer) clearTimeout(timer);
      return { shipped: false, reason: err?.message || 'network_error' };
    }
  } catch (err) {
    return { shipped: false, reason: err?.message || 'unexpected_error' };
  }
}

function enqueueLogShipToCiam(logRow, settingsProvider) {
  if (typeof settingsProvider !== 'function') return;
  setImmediate(async () => {
    try {
      const settings = await settingsProvider();
      await shipLogEventToCiam(logRow, settings);
    } catch (_) {
      // Best-effort fire-and-forget: never disrupt caller or crash process
    }
  });
}

module.exports = {
  buildCiamIngestEvent,
  shipLogEventToCiam,
  enqueueLogShipToCiam,
  setShipFetchImpl
};
