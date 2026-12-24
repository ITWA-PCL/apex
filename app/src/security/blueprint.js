/**
 * APEX (apex.windowasia.com) - Track A: Mandatory In-App System Blueprint API (CIAM Spec v2.16.0 หมวด I)
 * Admin/Auditor-Only Docs-as-Code reader & Markdown exporter with ISO/IEC 27001:2022 Audit Logging.
 */
const express = require('express');
const fs = require('fs');
const path = require('path');
const db = require('../db/postgres');
const { extractClientIp } = require('./headers');
const { CIAM_FRAMEWORK_VERSION } = require('./ciam');

const FRAMEWORK_VERSION = CIAM_FRAMEWORK_VERSION || '2.20.0';

const router = express.Router();

function resolveBlueprintDir() {
  const candidates = [
    path.resolve(__dirname, '..', '..', 'docs', 'blueprint'),
    path.resolve(__dirname, '..', '..', 'Docs', 'blueprint'),
    path.resolve(__dirname, '..', '..', '..', 'docs', 'blueprint'),
    path.resolve(__dirname, '..', '..', '..', 'Docs', 'blueprint')
  ];
  for (const dir of candidates) {
    if (fs.existsSync(dir) && fs.statSync(dir).isDirectory()) {
      return dir;
    }
  }
  return candidates[3];
}

function isBlueprintAdmin(user) {
  if (!user) return false;
  const role = String(user.role || '').toLowerCase();
  const hasUsersPerm = Array.isArray(user.permissions) && user.permissions.includes('users');
  if ((role === 'admin' || role === 'super_admin') && hasUsersPerm) return true;
  if (role === 'auditor') return true;
  return false;
}

function loadBlueprintSections() {
  const dir = resolveBlueprintDir();
  if (!fs.existsSync(dir)) return { dir, sections: [], lastUpdatedAt: null };
  const files = fs
    .readdirSync(dir)
    .filter(f => f.toLowerCase().endsWith('.md'))
    .sort((a, b) => a.localeCompare(b));

  let latestMs = 0;
  const sections = files.map(filename => {
    const fullPath = path.join(dir, filename);
    const stat = fs.statSync(fullPath);
    const content = fs.readFileSync(fullPath, 'utf8');
    const lines = content.split(/\r?\n/);
    const headingLine = lines.find(l => l.trim().startsWith('# '));
    const title = headingLine ? headingLine.replace(/^#\s+/, '').trim() : filename.replace(/\.md$/i, '');
    const updatedMs = stat.mtimeMs || Date.now();
    if (updatedMs > latestMs) latestMs = updatedMs;
    return {
      id: filename.replace(/\.md$/i, ''),
      filename,
      title,
      content,
      updated_at: new Date(updatedMs).toISOString(),
      has_mermaid: /```mermaid/i.test(content),
      line_count: lines.length
    };
  });

  return {
    dir,
    sections,
    lastUpdatedAt: latestMs ? new Date(latestMs).toISOString() : null
  };
}

async function handleGetBlueprint(req, res) {
  try {
    if (!isBlueprintAdmin(req.apexUser)) {
      return res.status(403).json({
        error: 'forbidden',
        message: 'เฉพาะผู้ดูแลระบบ (Admin / Auditor) เท่านั้นที่สามารถดู System Blueprint ได้'
      });
    }
    const { sections, lastUpdatedAt } = loadBlueprintSections();
    await db.insertAuditLog({
      eventCode: 'VIEW_SYSTEM_BLUEPRINT',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email || '',
      actorRole: req.apexUser.role || 'admin',
      ipAddress: extractClientIp(req),
      targetResource: 'docs/blueprint',
      details: { sections_count: sections.length }
    });
    res.json({
      status: 'ok',
      app_code: 'apex',
      framework_version: FRAMEWORK_VERSION,
      last_updated_at: lastUpdatedAt,
      sections
    });
  } catch (err) {
    res.status(500).json({ error: 'blueprint_read_error', message: err.message });
  }
}

async function handleExportBlueprint(req, res) {
  try {
    if (!isBlueprintAdmin(req.apexUser)) {
      return res.status(403).json({
        error: 'forbidden',
        message: 'เฉพาะผู้ดูแลระบบ (Admin / Auditor) เท่านั้นที่สามารถส่งออก System Blueprint ได้'
      });
    }
    const { sections, lastUpdatedAt } = loadBlueprintSections();
    const todayStamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    const filename = `APEX_SYSTEM_BLUEPRINT_${todayStamp}.md`;

    const tocLines = sections.map((s, idx) => `${idx + 1}. ${s.title} (\`${s.filename}\`)`);
    const body = [
      `# APEX System Blueprint (ISO/IEC 27001:2022 & CIAM v${FRAMEWORK_VERSION})`,
      ``,
      `- **Generated At:** ${new Date().toISOString()}`,
      `- **Last Doc Update:** ${lastUpdatedAt || 'N/A'}`,
      `- **Exported By:** ${req.apexUser.username || req.apexUser.id}`,
      ``,
      `## Table of Contents`,
      ...tocLines,
      ``,
      `---`,
      ...sections.map(s => `\n${s.content.trim()}\n\n---`)
    ].join('\n');

    await db.insertAuditLog({
      eventCode: 'EXPORT_SYSTEM_BLUEPRINT',
      actorId: req.apexUser.id,
      actorEmail: req.apexUser.email || '',
      actorRole: req.apexUser.role || 'admin',
      ipAddress: extractClientIp(req),
      targetResource: filename,
      details: { sections_count: sections.length }
    });

    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(body);
  } catch (err) {
    res.status(500).json({ error: 'blueprint_export_error', message: err.message });
  }
}

router.get('/api/v1/system/blueprint', handleGetBlueprint);
router.get('/api/system/blueprint', handleGetBlueprint);
router.get('/api/v1/system/blueprint/export', handleExportBlueprint);
router.get('/api/system/blueprint/export', handleExportBlueprint);

router.resolveBlueprintDir = resolveBlueprintDir;
router.loadBlueprintSections = loadBlueprintSections;

module.exports = router;
