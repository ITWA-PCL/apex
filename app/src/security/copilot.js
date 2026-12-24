/**
 * APEX (apex.windowasia.com) - Track A: Group E Read-Only In-App AI Copilot
 * Enforces 100% Zero-Mutation, ZERO_TRAINING_PRIVACY_HEADERS, and DLP PII Scrubbing
 */
const express = require('express');
const db = require('../db/postgres');
const {
  extractClientIp,
  validateOutboundUrl,
  createEndpointRateLimiter,
  enforceJsonPayloadCap
} = require('./headers');

const router = express.Router();
const copilotChatLimiter = createEndpointRateLimiter({ name: 'ai-copilot', limit: 30, windowMs: 60000, skipWhitelist: true });
const aiPayloadCap = enforceJsonPayloadCap(2 * 1024 * 1024);

router.use(['/api/settings/ai', '/api/ai', '/api/v1/ai'], aiPayloadCap);

const ZERO_TRAINING_PRIVACY_HEADERS = {
  'X-OpenAI-Data-Controls': 'opt-out',
  'X-OpenAI-Data-Usage-Opt-Out': 'true',
  'X-Training-Opt-Out': 'true',
  'X-No-Model-Training': 'true',
  'X-Data-Retention': 'none',
  'X-Anthropic-No-Train': 'true',
  'X-Enterprise-Data-Sovereignty': 'Window-Asia-Internal-Only-No-Training',
  'Cache-Control': 'no-store, no-cache, must-revalidate, private',
  Pragma: 'no-cache'
};

function maskAiKey(val) {
  const raw = String(val || '').trim();
  if (!raw) return null;
  if (raw.length <= 10) return '******';
  return `${raw.slice(0, 6)}...${raw.slice(-4)}`;
}

function isCopilotAdmin(user) {
  if (!user) return false;
  const role = String(user.role || '').toLowerCase();
  return Boolean((role === 'admin' || role === 'super_admin') && user.permissions?.includes('users'));
}

/**
 * Scrubs sensitive PII (Tax IDs, Phone Numbers, Emails, Secrets) before any AI context processing
 */
function sanitizeContextForPrivacy(input) {
  const raw = typeof input === 'string' ? input : JSON.stringify(input || {});
  return raw
    .replace(/\b\d{13}\b/g, '[REDACTED_TAX_ID]')
    .replace(/\b0[689]\d[- ]?\d{3}[- ]?\d{4}\b/g, '[REDACTED_PHONE]')
    .replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, '[REDACTED_EMAIL]')
    .replace(/\bsec_[A-Za-z0-9_]{6,}\b/g, '[REDACTED_SECRET_KEY]')
    .replace(
      /("(?:hashed_password|password_hash|password|client_secret|api_key|private_key)"\s*:\s*)"[^"]*"/gi,
      '$1"[REDACTED_BY_DLP]"'
    );
}

async function buildReadOnlyCopilotSummary(user, question) {
  const allProjects = await db.getCollection('projects');
  const allOpenings = await db.getCollection('openings');
  const allNcrs = await db.getCollection('ncrs');
  const allClaims = await db.getCollection('claims');

  const allowedProjCodes = new Set(
    allProjects
      .filter(
        p =>
          user.projects === 'all' ||
          !Array.isArray(user.projects) ||
          user.projects.includes(p.code || p.id)
      )
      .map(p => p.code || p.id)
  );

  const openings = allOpenings.filter(o => allowedProjCodes.has(o.project));
  const ncrs = allNcrs.filter(n => allowedProjCodes.has(n.project));
  const openNcrs = ncrs.filter(n => n.status === 'open');
  const critA = openNcrs.filter(n => n.severity === 'A');
  const doneOpenings = openings.filter(o => (o.stage || 0) >= 7);
  const qcOpenings = openings.filter(o => (o.stage || 0) >= 6);

  const summaryLines = [
    `📊 **สรุปข้อมูลระบบ APEX (Read-Only AI Copilot · สิทธิ์ของ ${user.name} [${user.role}])**`,
    `- **โครงการที่มีสิทธิ์เข้าถึง:** ${allowedProjCodes.size} โครงการ (${Array.from(allowedProjCodes).join(', ') || '–'})`,
    `- **ช่องเปิดรวมทั้งหมด:** ${openings.length} บาน (ผ่าน QC S6 แล้ว ${qcOpenings.length} บาน · ส่งมอบ S7 แล้ว ${doneOpenings.length} บาน)`,
    `- **NCR ที่เปิดค้างอยู่:** ${openNcrs.length} รายการ (ระดับวิกฤต A: ${critA.length} รายการ)`
  ];

  if (user.canFin) {
    const claims = allClaims.filter(c => allowedProjCodes.has(c.project));
    const paidTotal = claims
      .filter(c => c.status === 'paid')
      .reduce((acc, c) => acc + Number(c.paid?.amount || c.inv?.net || 0), 0);
    summaryLines.push(
      `- **ข้อมูลการเงิน (สิทธิ์ fin):** ใบเบิกงวดผู้รับเหมาทั้งหมด ${claims.length} ใบ (จ่ายสุทธิแล้ว ${paidTotal.toLocaleString('th-TH')} บาท)`
    );
  } else {
    summaryLines.push(`- *(ข้อมูลการเงินและต้นทุนถูกซ่อนตามสิทธิ์ RBAC ของคุณ)*`);
  }

  return { summaryText: summaryLines.join('\n'), question };
}

router.get('/api/v1/ai/copilot/status', async (req, res) => {
  const s = await db.getSystemSettings();
  res.json({
    enabled: s.ai_copilot_enabled === 'true',
    mode: 'READ_ONLY_ZERO_MUTATION',
    zero_training_enforced: true,
    provider: s.ai_provider || 'openai',
    model: s.ai_model_name || 'apex-local-analyst'
  });
});

router.get('/api/settings/ai', async (req, res) => {
  if (!isCopilotAdmin(req.apexUser)) {
    return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบเท่านั้น' });
  }
  const s = await db.getSystemSettings();
  res.json({
    enabled: s.ai_copilot_enabled === 'true',
    provider: s.ai_provider || 'openai',
    model: s.ai_model_name || 'gpt-4o-mini',
    base_url: s.ai_provider_url || '',
    has_api_key: Boolean(s.ai_api_key),
    api_key_masked: maskAiKey(s.ai_api_key),
    system_prompt: s.ai_system_prompt || '',
    allow_mcp_tools: s.ai_allow_mcp_tools !== 'false'
  });
});

router.put('/api/settings/ai', async (req, res) => {
  try {
    if (!isCopilotAdmin(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบเท่านั้น' });
    }
    const b = req.body || {};
    const updates = {};
    if (b.enabled !== undefined) updates.ai_copilot_enabled = String(Boolean(b.enabled));
    if (b.ai_copilot_enabled !== undefined) updates.ai_copilot_enabled = String(Boolean(b.ai_copilot_enabled));
    if (b.provider !== undefined) updates.ai_provider = String(b.provider).trim();
    if (b.ai_provider !== undefined) updates.ai_provider = String(b.ai_provider).trim();
    if (b.model !== undefined) updates.ai_model_name = String(b.model).trim();
    if (b.ai_model_name !== undefined) updates.ai_model_name = String(b.ai_model_name).trim();
    if (b.base_url !== undefined) updates.ai_provider_url = String(b.base_url).trim();
    if (b.ai_provider_url !== undefined) updates.ai_provider_url = String(b.ai_provider_url).trim();
    if (b.system_prompt !== undefined) updates.ai_system_prompt = String(b.system_prompt).trim();
    if (b.ai_system_prompt !== undefined) updates.ai_system_prompt = String(b.ai_system_prompt).trim();
    if (b.allow_mcp_tools !== undefined) updates.ai_allow_mcp_tools = String(Boolean(b.allow_mcp_tools));
    if (b.ai_allow_mcp_tools !== undefined) updates.ai_allow_mcp_tools = String(Boolean(b.ai_allow_mcp_tools));
    const keyVal = b.api_key ?? b.ai_api_key;
    if (keyVal && !String(keyVal).includes('••••') && !String(keyVal).includes('...')) {
      updates.ai_api_key = String(keyVal).trim();
    }
    if (updates.ai_provider_url) {
      const urlCheck = validateOutboundUrl(updates.ai_provider_url, { allowHttpLocal: false });
      if (!urlCheck.ok) {
        return res.status(400).json({ error: 'invalid_url', message: urlCheck.message });
      }
    }

    await db.updateSystemSettings(updates, req.apexUser.id);
    await db.insertAuditLog({
      eventCode: 'CFG-01',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email || '',
      actorRole: req.apexUser.role || 'admin',
      ipAddress: extractClientIp(req),
      targetResource: 'system_settings/ai_copilot',
      details: { updated_keys: Object.keys(updates) }
    });
    res.json({ status: 'ok', message: 'บันทึกการตั้งค่า AI Copilot เรียบร้อยแล้ว' });
  } catch (err) {
    res.status(500).json({ error: 'ai_settings_error', message: err.message });
  }
});

router.post('/api/settings/ai/test', async (req, res) => {
  try {
    if (!isCopilotAdmin(req.apexUser)) {
      return res.status(403).json({ error: 'forbidden', message: 'เฉพาะผู้ดูแลระบบเท่านั้น' });
    }
    const s = await db.getSystemSettings();
    const apiKey = String(req.body?.api_key || s.ai_api_key || '').trim();
    const providerUrl = String(req.body?.base_url || s.ai_provider_url || '').trim();
    if (!apiKey) {
      return res.json({
        status: 'local_fallback',
        connected: true,
        latency_ms: 0,
        mode: 'INTERNAL_READ_ONLY_ANALYST',
        message: 'ยังไม่ได้ระบุ AI API Key — ระบบพร้อมใช้งานในโหมด Internal Read-Only (Zero-Cost / Zero-Data-Exit)'
      });
    }
    const urlCheck = validateOutboundUrl(providerUrl, { allowHttpLocal: false });
    if (!urlCheck.ok) {
      return res.status(400).json({
        status: 'invalid_url',
        error: 'invalid_url',
        connected: false,
        message: urlCheck.message
      });
    }
    const startedAt = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const resp = await fetch(providerUrl, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`,
          ...ZERO_TRAINING_PRIVACY_HEADERS
        },
        body: JSON.stringify({
          model: s.ai_model_name || 'gpt-4o-mini',
          messages: [{ role: 'user', content: 'ping' }],
          max_tokens: 1,
          store: false
        }),
        signal: controller.signal
      });
      clearTimeout(timer);
      const latencyMs = Date.now() - startedAt;
      return res.json({
        status: resp.ok ? 'connected' : 'warning',
        connected: resp.ok,
        http_status: resp.status,
        latency_ms: latencyMs,
        message: resp.ok
          ? `เชื่อมต่อ AI Provider สำเร็จ (${latencyMs} ms)`
          : `ติดต่อ Endpoint ได้แต่ได้รับ HTTP ${resp.status}`
      });
    } catch (netErr) {
      clearTimeout(timer);
      return res.json({
        status: 'unreachable',
        connected: false,
        latency_ms: Date.now() - startedAt,
        message: `ไม่สามารถติดต่อ AI Provider (${netErr.message}) — จะใช้โหมด Internal Read-Only Fallback`
      });
    }
  } catch (err) {
    res.status(500).json({ error: 'ai_test_error', message: err.message });
  }
});

async function handleCopilotChat(req, res) {
  try {
    const s = await db.getSystemSettings();
    if (s.ai_copilot_enabled !== 'true') {
      return res.status(403).json({
        error: 'copilot_disabled',
        message: 'ระบบ AI Copilot ถูกปิดใช้งานโดยผู้ดูแลระบบ'
      });
    }

    for (const [h, v] of Object.entries(ZERO_TRAINING_PRIVACY_HEADERS)) {
      res.setHeader(h, v);
    }

    const msgs = Array.isArray(req.body?.messages) ? req.body.messages : [];
    const lastMsgContent = msgs.length ? msgs[msgs.length - 1]?.content : '';
    const rawQuestion = String(req.body?.question || lastMsgContent || '').trim();
    const question = sanitizeContextForPrivacy(rawQuestion);
    if (!question) {
      return res.status(400).json({ error: 'empty_question', message: 'กรุณาพิมพ์คำถาม' });
    }

    const { summaryText } = await buildReadOnlyCopilotSummary(req.apexUser, question);
    let finalAnswer = summaryText;

    // Optional External LLM refinement only if API key & validated non-SSRF HTTPS provider URL are explicitly configured
    const llmUrlCheck = s.ai_provider_url ? validateOutboundUrl(s.ai_provider_url, { allowHttpLocal: false }) : { ok: false };
    if (s.ai_api_key && llmUrlCheck.ok) {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 8000);
        const systemPrompt = sanitizeContextForPrivacy(
          s.ai_system_prompt ||
            'คุณคือผู้ช่วย AI Read-Only ประจำระบบ APEX ห้ามแก้ไขข้อมูล ตอบจากบริบทที่ให้เท่านั้น'
        );
        const safeContext = sanitizeContextForPrivacy(summaryText);
        const llmResp = await fetch(s.ai_provider_url, {
          method: 'POST',
          redirect: 'manual',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${s.ai_api_key}`,
            ...ZERO_TRAINING_PRIVACY_HEADERS
          },
          body: JSON.stringify({
            model: s.ai_model_name || 'gpt-4o-mini',
            store: false,
            messages: [
              { role: 'system', content: `${systemPrompt}\n\n${safeContext}` },
              { role: 'user', content: question }
            ]
          }),
          signal: controller.signal
        });
        clearTimeout(timer);
        if (llmResp.ok) {
          const llmJson = await llmResp.json().catch(() => null);
          const llmText = llmJson?.choices?.[0]?.message?.content;
          if (llmText) finalAnswer = String(llmText);
        }
      } catch (_) {}
    }

    res.json({
      status: 'ok',
      read_only: true,
      zero_training_headers: ZERO_TRAINING_PRIVACY_HEADERS,
      sanitized_question: question,
      answer: finalAnswer,
      message: { role: 'assistant', content: finalAnswer }
    });
  } catch (err) {
    res.status(500).json({ error: 'copilot_error', message: err.message });
  }
}

router.post('/api/v1/ai/copilot/query', copilotChatLimiter, handleCopilotChat);
router.post('/api/ai/chat', copilotChatLimiter, handleCopilotChat);

module.exports = {
  router,
  ZERO_TRAINING_PRIVACY_HEADERS,
  sanitizeContextForPrivacy
};
