/**
 * APEX (apex.windowasia.com) - Track A: Enterprise Login Gate, Top Session Bar,
 * Dedicated System Settings View (#v-settings), Central IAM v2.9.0 Admin UI,
 * ISO/IEC 27001:2022 Audit Log Viewer & Read-Only AI Copilot
 */
(function initApexSecurityAndCopilotUI() {
  let ciamSettings = null;
  let sessionInfo = null;
  let ssoConfig = null;
  let auditLogs = [];
  let copilotOpen = false;
  let handling401 = false;

  const esc = v =>
    String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function isPrimaryAdmin(u) {
    if (!u) return false;
    const k = String(typeof u === 'string' ? u : (u.id || u.username || '')).trim().toLowerCase();
    return k === 'admin';
  }

  const ROLE_TH = {
    admin: 'ผู้ดูแลระบบ',
    exec: 'ผู้บริหาร',
    pm: 'ผู้จัดการโครงการ',
    qc: 'วิศวกร / QC',
    foreman: 'โฟร์แมน',
    sales: 'ฝ่ายขาย / ประมาณราคา',
    acct: 'บัญชี / การเงิน',
    contractor: 'ผู้รับเหมา (ทีมช่าง)',
    customer: 'ลูกค้า / ผู้ควบคุมงาน',
    viewer: 'ดูอย่างเดียว'
  };

  function injectSecurityStyles() {
    if (document.getElementById('apex-security-styles')) return;
    const style = document.createElement('style');
    style.id = 'apex-security-styles';
    style.textContent = `
      /* Fix sidebar scrolling so bottom items and Settings menu are always reachable */
      aside.side {
        overflow-y: auto !important;
        max-height: 100vh !important;
      }
      /* Top Security & Session Bar */
      .apex-topbar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        flex-wrap: wrap;
        padding: 10px 16px;
        margin-bottom: 14px;
        background: var(--surface);
        border: 1px solid var(--line);
        border-radius: 12px;
        box-shadow: 0 2px 8px rgba(0,0,0,.06);
      }
      .apex-topbar-left {
        display: flex;
        align-items: center;
        gap: 10px;
        flex-wrap: wrap;
        font-size: 13px;
      }
      .apex-topbar-right {
        display: flex;
        align-items: center;
        gap: 8px;
        flex-wrap: wrap;
      }
      /* Full-screen Login Gate */
      #apex-login-overlay {
        position: fixed;
        inset: 0;
        z-index: 9999;
        background: radial-gradient(circle at top right, #132a4a 0%, #0b1320 55%, #070b12 100%);
        color: #f0f6fc;
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 20px;
        overflow-y: auto;
      }
      #apex-login-overlay[hidden] {
        display: none !important;
      }
      .apex-login-card {
        width: min(460px, 100%);
        background: #111927;
        border: 1px solid #26354d;
        border-radius: 16px;
        padding: 28px 26px;
        box-shadow: 0 24px 64px rgba(0,0,0,.55);
      }
      .apex-login-badge {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        font-size: 11.5px;
        font-weight: 600;
        letter-spacing: .04em;
        text-transform: uppercase;
        color: #58a6ff;
        background: rgba(56,139,253,.14);
        border: 1px solid rgba(56,139,253,.35);
        padding: 4px 10px;
        border-radius: 999px;
        margin-bottom: 10px;
      }
      .apex-login-card h1 {
        margin: 0 0 4px;
        font-size: 22px;
        color: #ffffff;
      }
      .apex-login-card .sub {
        color: #9fb1c6;
        font-size: 13px;
        margin-bottom: 18px;
        display: block;
      }
      .apex-sso-btn {
        width: 100%;
        padding: 8px 12px;
        border-radius: 9px;
        border: 1px solid rgba(56,139,253,.42);
        background: rgba(31,111,235,.14);
        color: #a5d6ff;
        font-weight: 500;
        font-size: 12.5px;
        cursor: pointer;
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 6px;
        box-shadow: none;
        transition: background .15s ease, color .15s ease, border-color .15s ease;
      }
      .apex-sso-btn:hover {
        background: rgba(31,111,235,.24);
        border-color: rgba(88,166,255,.65);
        color: #ffffff;
      }
      .apex-login-divider {
        display: flex;
        align-items: center;
        gap: 10px;
        color: #6e829a;
        font-size: 12px;
        margin: 18px 0;
      }
      .apex-login-divider::before,
      .apex-login-divider::after {
        content: "";
        flex: 1;
        height: 1px;
        background: #233146;
      }
      .apex-login-field {
        display: flex;
        flex-direction: column;
        gap: 5px;
        margin-bottom: 12px;
        font-size: 13px;
        color: #c9d6e3;
      }
      .apex-login-field input,
      .apex-login-field select {
        width: 100%;
        padding: 10px 12px;
        border-radius: 8px;
        border: 1px solid #2b3b54;
        background: #0b111b;
        color: #f0f6fc;
        font-size: 13.5px;
        box-sizing: border-box;
      }
      .apex-login-submit {
        width: 100%;
        padding: 11px 16px;
        border-radius: 10px;
        border: 1px solid #388bfd;
        background: linear-gradient(180deg, #2f81f7 0%, #1f6feb 100%);
        color: #ffffff;
        font-weight: 600;
        font-size: 14px;
        cursor: pointer;
        margin-top: 4px;
        box-shadow: 0 4px 14px rgba(31,111,235,.35);
      }
      .apex-login-submit:hover {
        filter: brightness(1.08);
      }
      .apex-login-error {
        background: rgba(248,81,73,.15);
        border: 1px solid rgba(248,81,73,.45);
        color: #ff7b72;
        padding: 9px 12px;
        border-radius: 8px;
        font-size: 12.5px;
        margin-bottom: 12px;
      }
      .apex-login-foot {
        margin-top: 16px;
        padding-top: 12px;
        border-top: 1px solid #1e2b3e;
        font-size: 11.5px;
        color: #7d90a7;
        display: flex;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 6px;
      }
      .apex-pwd-modal-overlay {
        position: fixed;
        inset: 0;
        background: rgba(4, 9, 16, 0.88);
        backdrop-filter: blur(8px);
        z-index: 100000;
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 16px;
      }
      .apex-pwd-modal-card {
        background: #0d1522;
        border: 1px solid #23354d;
        border-radius: 18px;
        padding: 26px;
        max-width: 440px;
        width: 100%;
        color: #f0f6fc;
        box-shadow: 0 25px 60px rgba(0,0,0,0.65);
        font-family: inherit;
      }
      .apex-pwd-checklist {
        background: #070d16;
        border: 1px solid #1c2a3d;
        border-radius: 10px;
        padding: 12px 14px;
        margin: 12px 0 16px;
        font-size: 11.5px;
        line-height: 1.6;
      }
      .apex-pwd-check-item {
        display: flex;
        align-items: center;
        gap: 6px;
        color: #8b9bb0;
      }
      .apex-pwd-check-item.valid {
        color: #3fb950;
        font-weight: 600;
      }
      .apex-settings-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 14px;
        align-items: start;
        margin-top: 12px;
      }
      @media (max-width: 960px) {
        .apex-settings-grid {
          grid-template-columns: 1fr;
        }
      }
      #ciamConfigForm .apex-sgrid {
        display: grid;
        gap: 12px 16px;
        align-items: end;
        margin-top: 12px;
      }
      #ciamConfigForm .apex-sgrid-2 {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
      #ciamConfigForm .apex-sgrid-3 {
        grid-template-columns: repeat(3, minmax(0, 1fr));
      }
      #ciamConfigForm .apex-span-full {
        grid-column: 1 / -1;
      }
      #ciamConfigForm .apex-sstack {
        display: flex;
        flex-direction: column;
        gap: 14px;
        margin-top: 12px;
      }
      #ciamConfigForm .apex-sstack .apex-sgrid {
        margin-top: 0;
      }
      #ciamConfigForm label:not(.apex-chk) {
        display: flex;
        flex-direction: column;
        justify-content: flex-end;
        gap: 6px;
        min-width: 0;
        margin: 0;
        font-size: 12.5px;
        color: var(--ink-2);
        line-height: 1.35;
      }
      #ciamConfigForm label:not(.apex-chk) > span {
        display: inline;
      }
      #ciamConfigForm input:not([type=checkbox]):not([type=radio]),
      #ciamConfigForm select {
        width: 100%;
        height: 38px;
        min-width: 0;
        box-sizing: border-box;
      }
      #ciamConfigForm label.apex-chk {
        display: inline-flex;
        flex-direction: row;
        align-items: center;
        justify-content: flex-start;
        gap: 8px;
        cursor: pointer;
        font-size: 13px;
        color: var(--ink-2);
        line-height: 1.4;
        width: fit-content;
        max-width: 100%;
        margin: 0;
        text-align: left;
      }
      #ciamConfigForm label.apex-chk input[type=checkbox] {
        width: 16px;
        height: 16px;
        margin: 0;
        flex: 0 0 auto;
        accent-color: var(--accent);
      }
      #ciamConfigForm .apex-chk-group {
        display: flex;
        flex-direction: column;
        gap: 8px;
        align-items: flex-start;
      }
      #ciamConfigForm .apex-inline-between {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 10px;
      }
      #ciamConfigForm .apex-sdiv {
        border: 0;
        border-top: 1px solid var(--line);
        margin: 4px 0;
        width: 100%;
      }
      #ciamConfigForm .apex-td-row {
        display: grid;
        grid-template-columns: minmax(0, 1fr) minmax(210px, 260px);
        gap: 12px 16px;
        align-items: end;
      }
      #ciamConfigForm .apex-td-row label.apex-chk {
        min-height: 38px;
      }
      @media (max-width: 960px) {
        #ciamConfigForm .apex-sgrid-3 {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
      }
      @media (max-width: 640px) {
        #ciamConfigForm .apex-sgrid-2,
        #ciamConfigForm .apex-sgrid-3,
        #ciamConfigForm .apex-td-row {
          grid-template-columns: 1fr;
        }
        #ciamConfigForm .apex-td-row label.apex-chk {
          min-height: auto;
        }
      }
      .apex-breakglass-banner {
        background: rgba(245, 158, 11, 0.14);
        border: 1px solid rgba(245, 158, 11, 0.45);
        color: #fcd34d;
        padding: 10px 12px;
        border-radius: 8px;
        font-size: 12px;
        margin-bottom: 14px;
        line-height: 1.5;
      }
      .apex-sso-desktop {
        display: block;
      }
      .apex-sso-mobile {
        display: none;
      }
      @media (max-width: 767px) {
        .apex-sso-desktop {
          display: none;
        }
        .apex-sso-mobile {
          display: block;
          margin-top: 12px;
        }
      }
      .apex-pwd-wrap {
        position: relative;
        display: flex;
        align-items: center;
      }
      .apex-pwd-wrap input {
        padding-right: 40px !important;
      }
      .apex-pwd-toggle {
        position: absolute;
        right: 8px;
        background: transparent;
        border: none;
        color: #8b9bb0;
        cursor: pointer;
        font-size: 15px;
        padding: 4px 6px;
        line-height: 1;
      }
      .apex-pwd-toggle:hover {
        color: #f0f6fc;
      }
      .apex-modal-head {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 10px;
      }
      .apex-modal-close {
        background: transparent;
        border: 1px solid #28364a;
        color: #8b9bb0;
        border-radius: 8px;
        cursor: pointer;
        padding: 4px 10px;
        font-size: 13px;
      }
      .apex-modal-close:hover {
        color: #f0f6fc;
        border-color: #4f6482;
      }
    `;
    document.head.appendChild(style);
  }

  function bindPasswordToggles(rootEl) {
    if (!rootEl) return;
    rootEl.querySelectorAll('.apex-pwd-toggle').forEach(btn => {
      btn.addEventListener('click', () => {
        const targetId = btn.getAttribute('data-pwd-target');
        const input = targetId ? rootEl.querySelector(`#${targetId}`) : btn.previousElementSibling;
        if (!input) return;
        const nextType = input.type === 'password' ? 'text' : 'password';
        input.type = nextType;
        btn.setAttribute('aria-label', nextType === 'text' ? 'ซ่อนรหัสผ่าน' : 'แสดงรหัสผ่าน');
        btn.textContent = nextType === 'text' ? '🙈' : '👁️';
      });
    });
  }

  async function fetchSessionInfo() {
    try {
      const [sessRes, cfgRes] = await Promise.all([
        fetch('/api/auth/session'),
        fetch('/api/auth/sso/config').catch(() => null)
      ]);
      if (cfgRes && cfgRes.ok) {
        ssoConfig = await cfgRes.json();
      }
      if (sessRes.ok) {
        sessionInfo = await sessRes.json();
        return sessionInfo;
      }
    } catch (_) {}
    return null;
  }

  function isSafeRedirectUri(uri) {
    return (
      typeof uri === 'string' &&
      (uri.startsWith('http://') ||
        uri.startsWith('https://') ||
        (uri.startsWith('/') && !uri.startsWith('//')))
    );
  }

  async function handleUnauthorizedRedirect(reason = '') {
    if (handling401) return;
    handling401 = true;
    const cleanReason = String(reason || '').trim().toLowerCase();
    const base =
      ssoConfig?.ciam_base_url ||
      ciamSettings?.ciam_issuer_url ||
      sessionInfo?.ciam_issuer_url ||
      'https://ciam.windowasia.com';
    const appDomain = String(sessionInfo?.app_domain || window.location.origin).replace(/\/+$/, '');
    const ssoActive = Boolean(ssoConfig?.sso_enabled ?? sessionInfo?.ciam_enabled);
    const bgActive = Boolean(ssoConfig?.break_glass_active ?? sessionInfo?.break_glass_enabled);

    if (cleanReason === 'account_expired') {
      window.location.href = '/?reason=account_expired';
      return;
    }

    if (cleanReason === 'idle_timeout') {
      if (sessionInfo?.user?.auth_method === 'ciam_sso' && ssoActive && !bgActive) {
        const spokeLoginUrl = `${appDomain}/?reason=idle_timeout`;
        window.location.href = `${String(base).replace(/\/+$/, '')}/api/v1/oauth/logout?full_logout=1&reason=idle_timeout&post_logout_redirect_uri=${encodeURIComponent(spokeLoginUrl)}`;
        return;
      }
      window.location.href = '/?reason=idle_timeout';
      return;
    }

    await fetchSessionInfo();
    if (sessionInfo) sessionInfo.authenticated = false;
    renderLoginOverlay();
    setTimeout(() => {
      handling401 = false;
    }, 1500);
  }
  window.__APEX_ON_401__ = handleUnauthorizedRedirect;

  async function fetchCiamSettings(filters) {
    if (!isStrictAdminUser(sessionInfo?.user)) return;
    try {
      const res = await fetch('/api/settings/ciam-sso');
      if (res.ok) ciamSettings = await res.json();
    } catch (_) {}
    try {
      const f = filters || auditFilters || {};
      const qs = new URLSearchParams({ limit: '100' });
      if (f.event_id) qs.set('event_id', f.event_id);
      if (f.category) qs.set('category', f.category);
      if (f.severity) qs.set('severity', f.severity);
      if (f.status) qs.set('status', f.status);
      if (f.search) qs.set('search', f.search);
      const logRes = await fetch(`/api/v1/audit-logs?${qs.toString()}`);
      if (logRes.ok) {
        const d = await logRes.json();
        auditLogs = d.logs || [];
      }
    } catch (_) {}
  }

  let auditFilters = { event_id: '', category: '', severity: '', status: '', search: '' };

  function isStrictAdminUser(user) {
    if (!user) return false;
    const r = String(user.role || '').toLowerCase();
    if (r !== 'admin' && r !== 'super_admin') return false;
    if (Array.isArray(user.permissions) && !user.permissions.includes('users')) return false;
    return true;
  }

  function buildAuditExportQuery() {
    const qs = new URLSearchParams({ limit: '500' });
    if (auditFilters.event_id) qs.set('event_id', auditFilters.event_id);
    if (auditFilters.category) qs.set('category', auditFilters.category);
    if (auditFilters.severity) qs.set('severity', auditFilters.severity);
    if (auditFilters.status) qs.set('status', auditFilters.status);
    if (auditFilters.search) qs.set('search', auditFilters.search);
    return qs.toString();
  }

  // ==========================================================================
  // 1. FULL-SCREEN ENTERPRISE LOGIN GATE (CIAM Spec §5.2 Responsive + State-Driven)
  // ==========================================================================
  function renderLoginOverlay() {
    let overlay = document.getElementById('apex-login-overlay');
    if (!overlay) {
      overlay = document.createElement('div');
      overlay.id = 'apex-login-overlay';
      overlay.className = 'noprint';
      document.body.appendChild(overlay);
    }

    const isAuthed = Boolean(sessionInfo?.authenticated);
    if (isAuthed) {
      overlay.hidden = true;
      return;
    }

    overlay.hidden = false;
    const mountPerf = typeof performance !== 'undefined' ? performance.now() : 0;
    let loginChallengeToken = null;
    async function refreshLoginChallenge() {
      try {
        const res = await fetch('/api/v1/auth/login-challenge', { cache: 'no-store' });
        if (res.ok) {
          const data = await res.json();
          loginChallengeToken = data.challenge_token || null;
        }
      } catch (_) {}
    }
    refreshLoginChallenge();

    const urlParams = new URLSearchParams(window.location.search || '');
    const isIdleExpired = urlParams.get('reason') === 'idle_timeout';
    const isAccountExpiredParam = urlParams.get('reason') === 'account_expired';
    const ssoEnabled = Boolean(ssoConfig?.sso_enabled ?? sessionInfo?.ciam_enabled);
    const breakGlassActive = Boolean(ssoConfig?.break_glass_active ?? sessionInfo?.break_glass_enabled);
    const ssoBtnLabel = esc(
      ssoConfig?.login_button_label || 'เข้าสู่ระบบด้วย Window Asia Central IAM (SSO)'
    );
    const showSso = ssoEnabled && !breakGlassActive;

    overlay.innerHTML = `
      <div class="apex-login-card">
        <div class="apex-login-badge">🛡️ Window Asia Public Co., Ltd. · ISO/IEC 27001:2022</div>
        <h1>เข้าสู่ระบบ APEX</h1>
        <span class="sub">ระบบควบคุมงานติดตั้งประตู-หน้าต่าง (S1–S8) · <code>apex.windowasia.com</code></span>

        ${
          isAccountExpiredParam
            ? `<div class="apex-breakglass-banner">
                 ⌛ <strong>บัญชีผู้ใช้งานหมดอายุการใช้งาน (Account Expired)</strong><br>
                 บัญชีของคุณครบกำหนดอายุการใช้งานตามสัญญาแล้ว กรุณาติดต่อผู้ดูแลโครงการหรือผู้ดูแลระบบ
               </div>`
            : ''
        }

        ${
          isIdleExpired
            ? `<div class="apex-breakglass-banner">
                 ⏱️ <strong>เซสชันหมดอายุ (Idle Timeout)</strong><br>
                 เซสชันของคุณหมดอายุเนื่องจากไม่มีการใช้งานเกินระยะเวลาที่กำหนด กรุณาเข้าสู่ระบบใหม่อีกครั้ง
               </div>`
            : ''
        }

        ${
          breakGlassActive
            ? `<div class="apex-breakglass-banner">
                 ⚠️ <strong>โหมดฉุกเฉิน (Break-Glass Mode) กำลังทำงาน</strong><br>
                 การล็อกอินผ่าน Central IAM SSO ถูกระงับชั่วคราว กรุณาเข้าสู่ระบบด้วย Local Account หรือรหัสพนักงาน (AD Gateway)
               </div>`
            : ''
        }

        <div id="apexLoginError" class="apex-login-error" hidden></div>

        ${
          showSso
            ? `<div class="apex-sso-desktop">
                 <button type="button" class="apex-sso-btn" id="btnLoginCiamSso">
                   🔐 ${ssoBtnLabel}
                 </button>
                 <div class="apex-login-divider">หรือเข้าสู่ระบบด้วยชื่อผู้ใช้งาน</div>
               </div>`
            : ''
        }

        <form id="apexLocalLoginForm">
          <!-- Layer 2: In-App Decoy Honeypot Trap (Spec v2.16.0 หมวด F.3) -->
          <div style="position:absolute;left:-9999px;opacity:0;height:0;width:0;overflow:hidden;pointer-events:none;" aria-hidden="true" tabindex="-1">
            <input type="text" name="corporate_fax" id="apexLoginCorporateFax" tabindex="-1" autocomplete="off">
            <input type="text" name="security_honey" id="apexLoginSecurityHoney" tabindex="-1" autocomplete="off">
          </div>

          <label class="apex-login-field" for="username">
            <span>ชื่อผู้ใช้งาน (Username)</span>
            <input type="text" name="username" id="username" placeholder="กรอก Username ของคุณ" required autocomplete="username">
          </label>
          <label class="apex-login-field" for="password">
            <span>รหัสผ่าน (Password)</span>
            <div class="apex-pwd-wrap">
              <input type="password" name="password" id="password" value="" placeholder="กรอกรหัสผ่าน" required autocomplete="current-password">
              <button type="button" class="apex-pwd-toggle" data-pwd-target="password" aria-label="แสดงรหัสผ่าน">👁️</button>
            </div>
          </label>
          <button type="submit" class="apex-login-submit" id="btnApexLoginSubmit">
            เข้าสู่ระบบ (Sign In) →
          </button>
        </form>

        ${
          showSso
            ? `<div class="apex-sso-mobile">
                 <div class="apex-login-divider">หรือเข้าสู่ระบบผ่านระบบกลางองค์กร</div>
                 <button type="button" class="apex-sso-btn" id="btnLoginCiamSsoMobile">
                   🔐 ${ssoBtnLabel}
                 </button>
               </div>`
            : ''
        }

        <div class="apex-login-foot">
          <span>Window Asia Public Co., Ltd. · APEX</span>
        </div>
      </div>
    `;

    bindPasswordToggles(overlay);

    overlay.querySelectorAll('.apex-sso-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        window.location.href = isIdleExpired
          ? '/api/auth/sso/login?prompt=login&reason=idle_timeout'
          : '/api/auth/sso/login';
      });
    });

    overlay.querySelector('#apexLocalLoginForm')?.addEventListener('submit', async e => {
      e.preventDefault();
      const errBox = overlay.querySelector('#apexLoginError');
      const submitBtn = overlay.querySelector('#btnApexLoginSubmit');
      if (errBox) errBox.hidden = true;
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = 'กำลังตรวจสอบสิทธิ์...';
      }

      try {
        const usernameVal = overlay.querySelector('#username')?.value || '';
        const password = overlay.querySelector('#password')?.value || '';
        const corporate_fax = overlay.querySelector('#apexLoginCorporateFax')?.value || undefined;
        const security_honey = overlay.querySelector('#apexLoginSecurityHoney')?.value || undefined;
        const clientElapsedMs = mountPerf && typeof performance !== 'undefined'
          ? Math.max(0, Math.round(performance.now() - mountPerf))
          : undefined;

        const res = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: usernameVal,
            identifier: usernameVal,
            password,
            corporate_fax,
            security_honey,
            login_challenge: loginChallengeToken || undefined,
            client_elapsed_ms: loginChallengeToken ? undefined : clientElapsedMs
          })
        });
        const out = await res.json();
        if (!res.ok) {
          if (res.headers.get('X-Challenge-Expired') === '1') {
            await refreshLoginChallenge();
          }
          if (res.status === 403 && out.error === 'registration_required') {
            if (submitBtn) {
              submitBtn.disabled = false;
              submitBtn.textContent = 'เข้าสู่ระบบ (Sign In) →';
            }
            renderFirstTimeRegistrationModal({
              username: out.username || usernameVal,
              token: /^\d{6}$/.test(password.trim()) ? password.trim() : '',
              notice: 'บัญชีนี้เข้าใช้งานครั้งแรก กรุณากรอกรหัส OTP ที่ได้รับและตั้งรหัสผ่านใหม่เพื่อเข้าสู่ระบบ'
            });
            return;
          }
          if (errBox) {
            errBox.textContent = out.message || 'ไม่สามารถเข้าสู่ระบบได้';
            errBox.hidden = false;
          }
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = 'เข้าสู่ระบบ (Sign In) →';
          }
          return;
        }

        if (out.totp_enrollment_required) {
          overlay.hidden = true;
          renderFirstLoginTotpEnrollModal(
            {
              ...out,
              identifier: out.identifier || usernameVal
            },
            () => {
              window.location.reload();
            }
          );
          return;
        }

        if (out.otp_required) {
          overlay.hidden = true;
          renderLoginOtpModal(
            {
              ...out,
              identifier: out.identifier || usernameVal
            },
            () => {
              window.location.reload();
            }
          );
          return;
        }

        // Check if 90-day password rotation applies (Spec v2.12.0 หมวด G - Local Account Only)
        if (out.must_change_password) {
          overlay.hidden = true;
          renderForcedPasswordChangeModal(
            out.user,
            out.password_days_left,
            () => {
              window.location.reload();
            },
            { forced: true }
          );
          return;
        }

        // Clear any old impersonation state and reload with active session cookie
        try {
          sessionStorage.removeItem('actAs');
        } catch (_) {}
        window.location.reload();
      } catch (err) {
        if (errBox) {
          errBox.textContent = 'เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์';
          errBox.hidden = false;
        }
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = 'เข้าสู่ระบบ (Sign In) →';
        }
      }
    });
  }

  function renderComplexityChecklistHtml() {
    return `
      <div class="apex-pwd-checklist">
        <div style="font-weight:600;color:#c9d6e3;margin-bottom:4px">ข้อกำหนดความปลอดภัยของรหัสผ่าน (Complexity):</div>
        <div data-chk="len" class="apex-pwd-check-item"><span>•</span> ความยาว 8 ถึง 16 ตัวอักษร</div>
        <div data-chk="upper" class="apex-pwd-check-item"><span>•</span> ตัวอักษรพิมพ์ใหญ่ (A-Z) อย่างน้อย 1 ตัว</div>
        <div data-chk="lower" class="apex-pwd-check-item"><span>•</span> ตัวอักษรพิมพ์เล็ก (a-z) อย่างน้อย 1 ตัว</div>
        <div data-chk="digit" class="apex-pwd-check-item"><span>•</span> ตัวเลข (0-9) อย่างน้อย 1 ตัว</div>
        <div data-chk="special" class="apex-pwd-check-item"><span>•</span> อักขระพิเศษ (!@#$%^&*...) อย่างน้อย 1 ตัว</div>
        <div data-chk="nouser" class="apex-pwd-check-item"><span>•</span> ไม่มีชื่อผู้ใช้ (Username) ในรหัสผ่าน</div>
      </div>
    `;
  }

  function evaluateComplexityChecklist(modal, pwd, confirmPwd, usernameRaw, extraReady) {
    const p = pwd || '';
    const c = confirmPwd || '';
    const u = String(usernameRaw || '').trim();
    const checks = {
      len: p.length >= 8 && p.length <= 16,
      upper: /[A-Z]/.test(p),
      lower: /[a-z]/.test(p),
      digit: /[0-9]/.test(p),
      special: /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`]/.test(p),
      nouser: !u || u.length < 3 || !p.toLowerCase().includes(u.toLowerCase())
    };
    Object.entries(checks).forEach(([k, valid]) => {
      const el = modal.querySelector(`[data-chk="${k}"]`);
      if (el) el.className = 'apex-pwd-check-item' + (valid ? ' valid' : '');
    });
    return Boolean(
      checks.len &&
        checks.upper &&
        checks.lower &&
        checks.digit &&
        checks.special &&
        checks.nouser &&
        p &&
        p === c &&
        extraReady
    );
  }

  function renderFirstTimeRegistrationModal(prefill = {}) {
    let modal = document.getElementById('apex-first-register-modal');
    if (modal) modal.remove();

    modal = document.createElement('div');
    modal.id = 'apex-first-register-modal';
    modal.className = 'apex-pwd-modal-overlay noprint';
    const modalRenderTs = Date.now();

    modal.innerHTML = `
      <div class="apex-pwd-modal-card">
        <div class="apex-modal-head" style="margin-bottom:8px">
          <div style="display:flex;align-items:center;gap:8px">
            <span style="font-size:22px">📝</span>
            <h2 style="font-size:16px;font-weight:700;margin:0;color:#f0f6fc">ตั้งรหัสผ่านเข้าใช้งานครั้งแรก</h2>
          </div>
          <button type="button" class="apex-modal-close" id="btnCloseRegModal" aria-label="ปิด">✕ ปิด</button>
        </div>
        <p style="font-size:12px;color:#8b9bb0;margin:0 0 12px;line-height:1.5">
          สำหรับผู้รับเหมาช่วง ลูกค้า หรือพนักงานที่ไม่มีบัญชี AD — กรอก Username หรืออีเมล พร้อมรหัสเชิญ/OTP 6 หลัก เพื่อตั้งรหัสผ่านเข้าใช้งานครั้งแรก
        </p>

        <div id="apexRegError" class="apex-login-error" ${prefill.notice ? '' : 'hidden'}>${esc(prefill.notice || '')}</div>
        <div id="apexRegSuccess" style="background:rgba(63,185,80,0.12);border:1px solid rgba(63,185,80,0.45);color:#7ee787;padding:8px 10px;border-radius:8px;font-size:12px;margin-bottom:10px" hidden></div>

        ${renderComplexityChecklistHtml()}

        <form id="apexFirstRegForm">
          <label class="apex-login-field">
            <span>Username หรือ อีเมล *</span>
            <input type="text" id="apexRegIdentifier" required value="${esc(prefill.username || '')}" placeholder="เช่น contractor01 หรืออีเมลที่ลงทะเบียน">
          </label>
          <div class="apex-login-field">
            <span>รหัสเชิญ หรือ รหัส OTP 6 หลัก *</span>
            <div style="display:flex;gap:8px;align-items:center">
              <input type="text" id="apexRegTokenOrOtp" required value="${esc(prefill.token || '')}" placeholder="รหัส OTP 6 หลัก หรือ Invite Token" style="flex:1">
              <button type="button" class="btn sm" id="btnRegRequestOtp" style="white-space:nowrap">📨 ขอรหัส OTP</button>
            </div>
          </div>
          <label class="apex-login-field">
            <span>กำหนดรหัสผ่านใหม่ (New Password) *</span>
            <div class="apex-pwd-wrap">
              <input type="password" id="apexRegNewPwd" maxlength="16" required placeholder="8-16 ตัวอักษร" autocomplete="new-password">
              <button type="button" class="apex-pwd-toggle" data-pwd-target="apexRegNewPwd" aria-label="แสดงรหัสผ่าน">👁️</button>
            </div>
          </label>
          <label class="apex-login-field">
            <span>ยืนยันรหัสผ่านใหม่ (Confirm Password) *</span>
            <div class="apex-pwd-wrap">
              <input type="password" id="apexRegConfirmPwd" maxlength="16" required placeholder="กรอกรหัสผ่านใหม่อีกครั้ง" autocomplete="new-password">
              <button type="button" class="apex-pwd-toggle" data-pwd-target="apexRegConfirmPwd" aria-label="แสดงรหัสผ่าน">👁️</button>
            </div>
          </label>
          <button type="submit" class="apex-login-submit" id="btnSubmitFirstReg" disabled style="opacity:0.55">
            ยืนยันลงทะเบียนและเข้าสู่ระบบ →
          </button>
        </form>
      </div>
    `;

    document.body.appendChild(modal);
    bindPasswordToggles(modal);

    modal.querySelector('#btnCloseRegModal')?.addEventListener('click', () => modal.remove());

    const idInput = modal.querySelector('#apexRegIdentifier');
    const tokInput = modal.querySelector('#apexRegTokenOrOtp');
    const pwdInput = modal.querySelector('#apexRegNewPwd');
    const confirmInput = modal.querySelector('#apexRegConfirmPwd');
    const submitBtn = modal.querySelector('#btnSubmitFirstReg');
    const errBox = modal.querySelector('#apexRegError');
    const okBox = modal.querySelector('#apexRegSuccess');

    function syncRegChecklist() {
      const ok = evaluateComplexityChecklist(
        modal,
        pwdInput.value,
        confirmInput.value,
        idInput.value,
        Boolean(idInput.value.trim() && tokInput.value.trim())
      );
      submitBtn.disabled = !ok;
      submitBtn.style.opacity = ok ? '1' : '0.55';
    }
    [idInput, tokInput, pwdInput, confirmInput].forEach(el =>
      el.addEventListener('input', syncRegChecklist)
    );
    syncRegChecklist();

    modal.querySelector('#btnRegRequestOtp')?.addEventListener('click', async () => {
      errBox.hidden = true;
      okBox.hidden = true;
      const identifier = idInput.value.trim();
      if (!identifier) {
        errBox.textContent = 'กรุณากรอก Username หรืออีเมลก่อนขอรหัส OTP';
        errBox.hidden = false;
        return;
      }
      const reqBtn = modal.querySelector('#btnRegRequestOtp');
      reqBtn.disabled = true;
      reqBtn.textContent = 'กำลังส่ง...';
      try {
        const res = await fetch('/api/auth/otp/request', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identifier, purpose: 'register' })
        });
        const out = await res.json();
        if (!res.ok) {
          errBox.textContent = out.message || 'ไม่สามารถส่งรหัส OTP ได้';
          errBox.hidden = false;
        } else {
          okBox.textContent = out.message || 'ส่งรหัส OTP 6 หลักแล้ว';
          okBox.hidden = false;
        }
      } catch (_) {
        errBox.textContent = 'เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์';
        errBox.hidden = false;
      } finally {
        reqBtn.disabled = false;
        reqBtn.textContent = '📨 ขอรหัส OTP';
      }
    });

    modal.querySelector('#apexFirstRegForm').addEventListener('submit', async e => {
      e.preventDefault();
      errBox.hidden = true;
      okBox.hidden = true;
      submitBtn.disabled = true;
      submitBtn.textContent = 'กำลังลงทะเบียนและตรวจสอบรหัส...';

      try {
        const res = await fetch('/api/auth/register-first-time', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            identifier: idInput.value.trim(),
            token_or_otp: tokInput.value.trim(),
            new_password: pwdInput.value,
            form_render_ts: modalRenderTs
          })
        });
        const out = await res.json();
        if (!res.ok) {
          errBox.textContent = out.message || 'ลงทะเบียนไม่สำเร็จ';
          errBox.hidden = false;
          submitBtn.disabled = false;
          submitBtn.textContent = 'ยืนยันลงทะเบียนและเข้าสู่ระบบ →';
          return;
        }
        try {
          if (window.location.search.includes('register_token')) {
            window.history.replaceState({}, '', window.location.pathname);
          }
        } catch (_) {}
        modal.remove();
        if (out.totp_enrollment_required) {
          const loginOv = document.getElementById('apex-login-overlay');
          if (loginOv) loginOv.hidden = true;
          renderFirstLoginTotpEnrollModal(
            {
              ...out,
              identifier: out.identifier || idInput.value.trim()
            },
            () => {
              window.location.reload();
            }
          );
          return;
        }
        window.location.reload();
      } catch (_) {
        errBox.textContent = 'เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์';
        errBox.hidden = false;
        submitBtn.disabled = false;
        submitBtn.textContent = 'ยืนยันลงทะเบียนและเข้าสู่ระบบ →';
      }
    });
  }

  function renderFirstLoginTotpEnrollModal(info, onDone) {
    const identifier = info?.identifier || '';
    const preAuthToken = info?.pre_auth_token || '';
    const manualSecret = info?.manual_secret || '';
    const qrSvg = info?.qr_svg || '';
    const tdEnabled = info?.trusted_device_enabled === true;
    const tdDefaultDays = Math.min(14, Math.max(7, Number(info?.trusted_device_default_days) || 14));

    let modal = document.getElementById('apex-first-login-totp-modal');
    if (modal) modal.remove();

    modal = document.createElement('div');
    modal.id = 'apex-first-login-totp-modal';
    modal.className = 'apex-pwd-modal-overlay noprint';

    modal.innerHTML = `
      <div class="apex-pwd-modal-card" style="max-width:480px;max-height:92vh;overflow-y:auto">
        <div class="apex-modal-head" style="margin-bottom:8px">
          <div style="display:flex;align-items:center;gap:8px">
            <span style="font-size:22px">📱</span>
            <h2 style="font-size:16px;font-weight:700;margin:0;color:#f0f6fc">ผูก Google Authenticator ครั้งแรก (บังคับ)</h2>
          </div>
          <button type="button" class="apex-modal-close" id="btnCancelFirstTotp">← กลับ</button>
        </div>
        <p style="font-size:12px;color:#8b9bb0;margin:0 0 12px;line-height:1.5">
          ${info?.registration_completed ? '✅ ตั้งรหัสผ่านครั้งแรกเรียบร้อยแล้ว — ' : info?.email_otp_verified ? '✅ ยืนยัน Email OTP เดิมเรียบร้อยแล้ว — ' : ''}บัญชี <code>${esc(identifier)}</code> ต้องผูกแอป <strong>Google Authenticator</strong> หรือ <strong>Microsoft Authenticator</strong> เพื่อความปลอดภัยก่อนเข้าสู่ระบบ
        </p>
        <div id="apexFirstTotpError" class="apex-login-error" hidden></div>
        <div id="apexFirstTotpNotice" style="background:rgba(63,185,80,0.12);border:1px solid rgba(63,185,80,0.45);color:#7ee787;padding:8px 10px;border-radius:8px;font-size:12px;margin-bottom:10px" hidden></div>

        <div style="background:#070d16;border:1px solid #1c2a3d;border-radius:10px;padding:12px;margin-bottom:10px">
          <div style="font-size:12px;font-weight:600;color:#f0f6fc;margin-bottom:8px">ขั้นที่ 1: เปิดแอป Google Authenticator แล้วกด + → สแกน QR Code</div>
          <div style="display:flex;justify-content:center;background:#ffffff;padding:12px;border-radius:10px">
            ${qrSvg}
          </div>
        </div>

        <form id="apexFirstTotpForm">
          <label class="apex-login-field">
            <span>ขั้นที่ 2: กรอกรหัส 6 หลักจากแอป Authenticator *</span>
            <input type="text" id="apexFirstTotpCode" maxlength="6" inputmode="numeric" autocomplete="one-time-code" required placeholder="000000" style="text-align:center;font-size:20px;letter-spacing:6px">
          </label>
          ${
            tdEnabled
              ? `<div style="background:#070d16;border:1px solid #1c2a3d;border-radius:10px;padding:10px 12px;margin:10px 0 14px;font-size:12px;color:#cbd5e1">
                   <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                     <input type="checkbox" id="apexFirstTotpRememberDevice" style="width:16px;height:16px">
                     <span>🛡️ จดจำอุปกรณ์นี้ไว้ (ไม่ต้องกรอก 2FA ซ้ำบนเครื่องนี้)</span>
                   </label>
                   <div id="apexFirstTotpTrustDaysRow" style="margin-top:8px;display:none;align-items:center;gap:8px;color:#9fb1c6">
                     <span>ระยะเวลาจดจำ:</span>
                     <select id="apexFirstTotpTrustDays" style="padding:4px 8px;border-radius:6px;border:1px solid #2b3b54;background:#0b111b;color:#f0f6fc">
                       <option value="7" ${tdDefaultDays === 7 ? 'selected' : ''}>7 วัน</option>
                       <option value="10" ${tdDefaultDays === 10 ? 'selected' : ''}>10 วัน</option>
                       <option value="14" ${tdDefaultDays === 14 ? 'selected' : ''}>14 วัน</option>
                     </select>
                   </div>
                 </div>`
              : ''
          }
          <button type="submit" class="apex-login-submit" id="btnVerifyFirstTotp">ยืนยันผูก Google Authenticator และเข้าสู่ระบบ →</button>
        </form>
      </div>
    `;

    document.body.appendChild(modal);
    const errBox = modal.querySelector('#apexFirstTotpError');
    const noticeBox = modal.querySelector('#apexFirstTotpNotice');
    const codeInput = modal.querySelector('#apexFirstTotpCode');
    const submitBtn = modal.querySelector('#btnVerifyFirstTotp');
    const remChk = modal.querySelector('#apexFirstTotpRememberDevice');
    const daysRow = modal.querySelector('#apexFirstTotpTrustDaysRow');
    const daysSel = modal.querySelector('#apexFirstTotpTrustDays');

    codeInput?.focus();

    remChk?.addEventListener('change', () => {
      if (daysRow) daysRow.style.display = remChk.checked ? 'flex' : 'none';
    });

    modal.querySelector('#btnCancelFirstTotp')?.addEventListener('click', () => {
      modal.remove();
      renderLoginOverlay();
    });

    modal.querySelector('#apexFirstTotpForm')?.addEventListener('submit', async e => {
      e.preventDefault();
      errBox.hidden = true;
      noticeBox.hidden = true;
      submitBtn.disabled = true;
      submitBtn.textContent = 'กำลังยืนยันและผูกแอป...';

      try {
        const res = await fetch('/api/auth/totp/enroll-first-login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            identifier,
            totp_code: codeInput.value.trim(),
            pre_auth_token: preAuthToken,
            remember_device: Boolean(remChk?.checked),
            trust_days: daysSel ? Number(daysSel.value) : tdDefaultDays
          })
        });
        const out = await res.json();
        if (!res.ok) {
          errBox.textContent = out.message || 'รหัส Google Authenticator ไม่ถูกต้อง';
          errBox.hidden = false;
          submitBtn.disabled = false;
          submitBtn.textContent = 'ยืนยันผูก Google Authenticator และเข้าสู่ระบบ →';
          return;
        }
        modal.remove();
        if (out.must_change_password) {
          renderForcedPasswordChangeModal(out.user, out.password_days_left, onDone, { forced: true });
          return;
        }
        if (typeof onDone === 'function') onDone();
      } catch (_) {
        errBox.textContent = 'เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์';
        errBox.hidden = false;
        submitBtn.disabled = false;
        submitBtn.textContent = 'ยืนยันผูก Google Authenticator และเข้าสู่ระบบ →';
      }
    });
  }

  function renderLoginOtpModal(challengeOrId, maybeMaskedOrOnDone, maybeOnDone, maybePreAuthToken) {
    let info;
    let onDone;
    if (challengeOrId && typeof challengeOrId === 'object') {
      info = challengeOrId;
      onDone = maybeMaskedOrOnDone;
    } else {
      info = {
        identifier: challengeOrId,
        masked_email: maybeMaskedOrOnDone || '',
        pre_auth_token: maybePreAuthToken || '',
        method: 'email',
        available_methods: ['email'],
        trusted_device_enabled: false,
        trusted_device_default_days: 14
      };
      onDone = maybeOnDone;
    }

    const identifier = info.identifier || '';
    const maskedEmail = info.masked_email || '';
    const preAuthToken = info.pre_auth_token || '';
    const availableMethods =
      Array.isArray(info.available_methods) && info.available_methods.length
        ? info.available_methods
        : info.totp_enabled
          ? ['totp', 'email']
          : ['email'];
    let activeMethod = availableMethods.includes(info.method) ? info.method : availableMethods[0];
    let emailSentThisChallenge = activeMethod === 'email';
    const enrollAfterOtp = info.totp_enrollment_after_otp === true;
    const tdEnabled = info.trusted_device_enabled === true;
    const tdDefaultDays = Math.min(14, Math.max(7, Number(info.trusted_device_default_days) || 14));

    let modal = document.getElementById('apex-login-otp-modal');
    if (modal) modal.remove();

    modal = document.createElement('div');
    modal.id = 'apex-login-otp-modal';
    modal.className = 'apex-pwd-modal-overlay noprint';

    modal.innerHTML = `
      <div class="apex-pwd-modal-card">
        <div class="apex-modal-head" style="margin-bottom:8px">
          <div style="display:flex;align-items:center;gap:8px">
            <span style="font-size:22px">🔐</span>
            <h2 style="font-size:16px;font-weight:700;margin:0;color:#f0f6fc">ยืนยันตัวตน 2 ชั้น (2FA)</h2>
          </div>
          <button type="button" class="apex-modal-close" id="btnCancelLoginOtp">← กลับ</button>
        </div>
        ${
          availableMethods.length > 1
            ? `<div style="display:flex;gap:8px;margin-bottom:12px">
                 <button type="button" class="btn sm" id="btnTab2faTotp" style="flex:1;justify-content:center">📱 Authenticator App</button>
                 <button type="button" class="btn sm" id="btnTab2faEmail" style="flex:1;justify-content:center">✉️ Email OTP</button>
               </div>`
            : ''
        }
        <p id="apex2faMethodDesc" style="font-size:12px;color:#8b9bb0;margin:0 0 12px;line-height:1.5"></p>
        <div id="apexLoginOtpError" class="apex-login-error" hidden></div>
        <div id="apexLoginOtpNotice" style="background:rgba(63,185,80,0.12);border:1px solid rgba(63,185,80,0.45);color:#7ee787;padding:8px 10px;border-radius:8px;font-size:12px;margin-bottom:10px" hidden></div>
        <form id="apexLoginOtpForm">
          <label class="apex-login-field">
            <span id="apex2faCodeLabel">รหัส 6 หลัก *</span>
            <input type="text" id="apexLoginOtpCode" maxlength="6" inputmode="numeric" autocomplete="one-time-code" required placeholder="000000" style="text-align:center;font-size:20px;letter-spacing:6px">
          </label>
          ${
            tdEnabled && !enrollAfterOtp
              ? `<div style="background:#070d16;border:1px solid #1c2a3d;border-radius:10px;padding:10px 12px;margin:10px 0 14px;font-size:12px;color:#cbd5e1">
                   <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                     <input type="checkbox" id="apexOtpRememberDevice" style="width:16px;height:16px">
                     <span>🛡️ จดจำอุปกรณ์นี้ไว้ (ไม่ต้องกรอก 2FA ซ้ำบนเครื่องนี้)</span>
                   </label>
                   <div id="apexOtpTrustDaysRow" style="margin-top:8px;display:none;align-items:center;gap:8px;color:#9fb1c6">
                     <span>ระยะเวลาจดจำ:</span>
                     <select id="apexOtpTrustDays" style="padding:4px 8px;border-radius:6px;border:1px solid #2b3b54;background:#0b111b;color:#f0f6fc">
                       <option value="7" ${tdDefaultDays === 7 ? 'selected' : ''}>7 วัน</option>
                       <option value="10" ${tdDefaultDays === 10 ? 'selected' : ''}>10 วัน</option>
                       <option value="14" ${tdDefaultDays === 14 ? 'selected' : ''}>14 วัน</option>
                     </select>
                   </div>
                 </div>`
              : ''
          }
          <button type="submit" class="apex-login-submit" id="btnVerifyLoginOtp">ยืนยันรหัส 2FA →</button>
        </form>
        <button type="button" class="btn sm" id="btnResendLoginOtp" style="width:100%;margin-top:10px;justify-content:center;background:#162235;color:#cbd5e1;border:1px solid #2b3e57">
          🔄 ขอรหัส Email OTP ใหม่
        </button>
      </div>
    `;

    document.body.appendChild(modal);
    const errBox = modal.querySelector('#apexLoginOtpError');
    const noticeBox = modal.querySelector('#apexLoginOtpNotice');
    const descEl = modal.querySelector('#apex2faMethodDesc');
    const codeLabel = modal.querySelector('#apex2faCodeLabel');
    const codeInput = modal.querySelector('#apexLoginOtpCode');
    const verifyBtn = modal.querySelector('#btnVerifyLoginOtp');
    const resendBtn = modal.querySelector('#btnResendLoginOtp');
    const tabTotp = modal.querySelector('#btnTab2faTotp');
    const tabEmail = modal.querySelector('#btnTab2faEmail');
    const remChk = modal.querySelector('#apexOtpRememberDevice');
    const daysRow = modal.querySelector('#apexOtpTrustDaysRow');
    const daysSel = modal.querySelector('#apexOtpTrustDays');

    remChk?.addEventListener('change', () => {
      if (daysRow) daysRow.style.display = remChk.checked ? 'flex' : 'none';
    });

    function syncMethodUi() {
      if (tabTotp && tabEmail) {
        tabTotp.style.background = activeMethod === 'totp' ? '#1f6feb' : '#162235';
        tabTotp.style.color = '#ffffff';
        tabTotp.style.border = activeMethod === 'totp' ? '1px solid #388bfd' : '1px solid #2b3e57';
        tabEmail.style.background = activeMethod === 'email' ? '#1f6feb' : '#162235';
        tabEmail.style.color = '#ffffff';
        tabEmail.style.border = activeMethod === 'email' ? '1px solid #388bfd' : '1px solid #2b3e57';
      }
      if (activeMethod === 'totp') {
        if (descEl) {
          descEl.innerHTML = `กรอกรหัส 6 หลักจากแอป <strong>Google Authenticator / Microsoft Authenticator</strong> สำหรับบัญชี <code>${esc(identifier)}</code> (ใช้ได้แม้ไม่มีสัญญาณ/อีเมล)`;
        }
        if (codeLabel) codeLabel.textContent = 'รหัส Authenticator (TOTP 6 หลัก) *';
        if (resendBtn) resendBtn.hidden = true;
      } else {
        if (descEl) {
          descEl.innerHTML = `ระบบส่งรหัส OTP 6 หลักสำหรับบัญชี <code>${esc(identifier)}</code> ไปยัง ${maskedEmail ? `<code>${esc(maskedEmail)}</code> และ ` : ''}Telegram แล้ว (มีอายุ 5 นาที)${enrollAfterOtp ? '<br>หลังยืนยันรหัส OTP เดิมแล้ว ระบบจะแสดง QR Code เพื่อผูก Google Authenticator' : ''}`;
        }
        if (codeLabel) codeLabel.textContent = 'รหัส Email / Telegram OTP 6 หลัก *';
        if (resendBtn) resendBtn.hidden = false;
      }
    }

    async function requestEmailOtp() {
      errBox.hidden = true;
      noticeBox.hidden = true;
      try {
        const res = await fetch('/api/auth/otp/request', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identifier, purpose: 'login_2fa', pre_auth_token: preAuthToken })
        });
        const out = await res.json();
        if (!res.ok) {
          errBox.textContent = out.message || 'ไม่สามารถขอรหัส OTP ใหม่ได้';
          errBox.hidden = false;
        } else {
          emailSentThisChallenge = true;
          noticeBox.textContent = out.message || 'ส่งรหัส OTP 6 หลักไปยังอีเมลแล้ว';
          noticeBox.hidden = false;
        }
      } catch (_) {
        errBox.textContent = 'เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์';
        errBox.hidden = false;
      }
    }

    tabTotp?.addEventListener('click', () => {
      activeMethod = 'totp';
      errBox.hidden = true;
      noticeBox.hidden = true;
      syncMethodUi();
      codeInput?.focus();
    });

    tabEmail?.addEventListener('click', async () => {
      activeMethod = 'email';
      errBox.hidden = true;
      syncMethodUi();
      if (!emailSentThisChallenge) {
        await requestEmailOtp();
      }
      codeInput?.focus();
    });

    syncMethodUi();

    modal.querySelector('#btnCancelLoginOtp')?.addEventListener('click', () => {
      modal.remove();
      renderLoginOverlay();
    });

    resendBtn?.addEventListener('click', requestEmailOtp);

    modal.querySelector('#apexLoginOtpForm')?.addEventListener('submit', async e => {
      e.preventDefault();
      errBox.hidden = true;
      noticeBox.hidden = true;
      verifyBtn.disabled = true;
      verifyBtn.textContent = 'กำลังตรวจสอบรหัส...';

      try {
        const res = await fetch('/api/auth/otp/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            identifier,
            otp_code: codeInput.value.trim(),
            method: activeMethod,
            pre_auth_token: preAuthToken,
            remember_device: Boolean(remChk?.checked),
            trust_days: daysSel ? Number(daysSel.value) : tdDefaultDays
          })
        });
        const out = await res.json();
        if (!res.ok) {
          errBox.textContent = out.message || 'รหัส 2FA ไม่ถูกต้อง';
          errBox.hidden = false;
          verifyBtn.disabled = false;
          verifyBtn.textContent = 'ยืนยันรหัส 2FA →';
          return;
        }
        modal.remove();
        if (out.totp_enrollment_required) {
          renderFirstLoginTotpEnrollModal(
            {
              ...out,
              identifier: out.identifier || identifier
            },
            onDone
          );
          return;
        }
        if (out.must_change_password) {
          renderForcedPasswordChangeModal(out.user, out.password_days_left, onDone, { forced: true });
          return;
        }
        if (typeof onDone === 'function') onDone();
      } catch (_) {
        errBox.textContent = 'เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์';
        errBox.hidden = false;
        verifyBtn.disabled = false;
        verifyBtn.textContent = 'ยืนยันรหัส 2FA →';
      }
    });
  }

  async function renderUserSecurityModal() {
    let modal = document.getElementById('apex-user-2fa-modal');
    if (modal) modal.remove();

    modal = document.createElement('div');
    modal.id = 'apex-user-2fa-modal';
    modal.className = 'apex-pwd-modal-overlay noprint';
    modal.innerHTML = `
      <div class="apex-pwd-modal-card" style="max-width:520px;max-height:92vh;overflow-y:auto">
        <div class="apex-modal-head" style="margin-bottom:8px">
          <div style="display:flex;align-items:center;gap:8px">
            <span style="font-size:22px">🛡️</span>
            <h2 style="font-size:16px;font-weight:700;margin:0;color:#f0f6fc">ตั้งค่า 2FA (Authenticator &amp; Email) และอุปกรณ์ที่เชื่อถือได้</h2>
          </div>
          <button type="button" class="apex-modal-close" id="btnClose2faModal">✕ ปิด</button>
        </div>
        <div id="apex2faModalBody" style="font-size:13px;color:#cbd5e1">กำลังโหลดข้อมูลความปลอดภัย...</div>
      </div>
    `;
    document.body.appendChild(modal);
    modal.querySelector('#btnClose2faModal')?.addEventListener('click', () => modal.remove());
    const bodyEl = modal.querySelector('#apex2faModalBody');

    async function refresh() {
      const res = await fetch('/api/auth/2fa/status');
      if (!res.ok) {
        bodyEl.innerHTML = '<div class="apex-login-error">ไม่สามารถโหลดข้อมูล 2FA ได้</div>';
        return;
      }
      const st = await res.json();
      const devices = Array.isArray(st.trusted_devices) ? st.trusted_devices : [];

      bodyEl.innerHTML = `
        <div id="apex2faStatusMsg" style="background:rgba(63,185,80,0.12);border:1px solid rgba(63,185,80,0.45);color:#7ee787;padding:8px 10px;border-radius:8px;font-size:12px;margin-bottom:10px" hidden></div>
        <div id="apex2faStatusErr" class="apex-login-error" hidden></div>

        <div style="font-size:12px;color:#9fb1c6;background:#070d16;border:1px solid #1c2a3d;border-radius:8px;padding:8px 10px;margin-bottom:12px">
          บัญชีที่กำลังตั้งค่า: <strong style="color:#f0f6fc">${esc(st.name || '')}</strong> (<code>@${esc(st.username || '')}</code>)
        </div>

        ${
          devices.some(d => d.is_current)
            ? `<div class="apex-breakglass-banner" style="margin-bottom:12px">
                 ℹ️ <strong>เบราว์เซอร์นี้ถูกจดจำไว้เป็นอุปกรณ์ที่เชื่อถือได้ (Trusted Device)</strong><br>
                 จึงข้ามการถาม 2FA ชั่วคราวเมื่อเข้าสู่ระบบครั้งถัดไป — หากต้องการให้ถามรหัส 2FA ทุกครั้งบนเครื่องนี้ กดปุ่ม <strong>"ยกเลิก"</strong> ในหัวข้อที่ 3 ด้านล่าง
               </div>`
            : ''
        }

        ${
          st.account_expires_at
            ? `<div class="apex-breakglass-banner" style="margin-bottom:12px">
                 ⏳ <strong>วันหมดอายุบัญชี:</strong> ${new Date(st.account_expires_at).toLocaleString('th-TH')}
               </div>`
            : ''
        }

        <div style="background:#070d16;border:1px solid #1c2a3d;border-radius:10px;padding:12px;margin-bottom:12px">
          <div style="font-weight:600;color:#f0f6fc;margin-bottom:6px">1. เลือกช่องทาง 2FA หลัก (เวลาเข้าสู่ระบบ)</div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
            <select id="selPref2fa" style="flex:1;padding:8px 10px;border-radius:8px;border:1px solid #2b3b54;background:#0b111b;color:#f0f6fc">
              <option value="email" ${st.preferred_2fa_method === 'email' ? 'selected' : ''}>✉️ Email OTP (ส่งรหัสทางอีเมล / Telegram)</option>
              <option value="totp" ${st.preferred_2fa_method === 'totp' ? 'selected' : ''} ${st.totp_enabled ? '' : 'disabled'}>📱 Authenticator App (TOTP — Google / Microsoft Auth)${st.totp_enabled ? '' : ' [ยังไม่ผูก]'}</option>
            </select>
            <button type="button" class="btn sm primary" id="btnSavePref2fa">บันทึกช่องทาง</button>
          </div>
          <div style="font-size:11.5px;color:#8b9bb0;margin-top:6px">
            * เมื่อผูก Authenticator App แล้ว คุณสามารถสลับเลือกใช้ได้ทั้ง <strong>Authenticator</strong> และ <strong>Email OTP</strong> ในหน้ากรอกรหัส 2FA
          </div>
        </div>

        <div style="background:#070d16;border:1px solid #1c2a3d;border-radius:10px;padding:12px;margin-bottom:12px">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px">
            <div style="font-weight:600;color:#f0f6fc">2. แอป Authenticator (Google / Microsoft Authenticator)</div>
            <span class="pill ${st.totp_enabled ? 'good' : 'warn'}">${st.totp_enabled ? '✅ ผูกสำเร็จแล้ว' : 'ยังไม่ผูก'}</span>
          </div>
          ${
            st.totp_enabled
              ? `<p style="font-size:12px;color:#8b9bb0;margin:0 0 8px">เปิดใช้งานเมื่อ: ${st.totp_enrolled_at ? new Date(st.totp_enrolled_at).toLocaleString('th-TH') : '–'}</p>
                 <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
                   <input type="password" id="inpDisableTotpPwd" placeholder="กรอกรหัสผ่านปัจจุบันเพื่อยกเลิก Authenticator" style="flex:1;padding:7px 10px;border-radius:8px;border:1px solid #2b3b54;background:#0b111b;color:#f0f6fc">
                   <button type="button" class="btn sm danger" id="btnDisableTotp">ยกเลิก Authenticator</button>
                 </div>`
              : `<button type="button" class="btn sm primary" id="btnStartTotpSetup">📷 สร้าง QR Code เพื่อผูกแอป Authenticator</button>
                 <div id="totpSetupBox" style="margin-top:10px" hidden></div>`
          }
        </div>

        <div style="background:#070d16;border:1px solid #1c2a3d;border-radius:10px;padding:12px">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px">
            <div style="font-weight:600;color:#f0f6fc">3. อุปกรณ์ที่จดจำไว้ (Trusted Devices · 7–14 วัน)</div>
            ${devices.length ? '<button type="button" class="btn sm danger" id="btnRevokeAllTd">ล้างอุปกรณ์ทั้งหมด</button>' : ''}
          </div>
          ${
            devices.length
              ? devices
                  .map(
                    d => `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:8px 0;border-top:1px solid #162235;font-size:12px">
                      <div>
                        <div><strong>${esc(d.device_label)}</strong> ${d.is_current ? '<span class="pill good">อุปกรณ์นี้</span>' : ''}</div>
                        <div style="color:#8b9bb0">IP: <code>${esc(d.ip_address)}</code> · หมดอายุ: ${new Date(d.expires_at).toLocaleString('th-TH')} (${d.trust_days} วัน)</div>
                      </div>
                      <button type="button" class="btn sm" data-revoke-td="${esc(d.device_id)}">ยกเลิก</button>
                    </div>`
                  )
                  .join('')
              : '<div style="font-size:12px;color:#8b9bb0">ยังไม่มีอุปกรณ์ที่จดจำไว้ (สามารถติ๊ก "จดจำอุปกรณ์นี้ไว้" ได้ในหน้ากรอกรหัส 2FA)</div>'
          }
        </div>
      `;

      const msgEl = bodyEl.querySelector('#apex2faStatusMsg');
      const errEl = bodyEl.querySelector('#apex2faStatusErr');
      const showOk = m => {
        errEl.hidden = true;
        msgEl.textContent = m;
        msgEl.hidden = false;
      };
      const showErr = m => {
        msgEl.hidden = true;
        errEl.textContent = m;
        errEl.hidden = false;
      };

      bodyEl.querySelector('#btnSavePref2fa')?.addEventListener('click', async () => {
        const method = bodyEl.querySelector('#selPref2fa')?.value || 'email';
        const r = await fetch('/api/auth/2fa/preference', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ method })
        });
        const out = await r.json();
        if (!r.ok) return showErr(out.message || 'บันทึกไม่สำเร็จ');
        await fetchSessionInfo();
        await refresh();
        showOk(out.message);
      });

      bodyEl.querySelector('#btnStartTotpSetup')?.addEventListener('click', async () => {
        const r = await fetch('/api/auth/totp/setup', { method: 'POST' });
        const out = await r.json();
        if (!r.ok) return showErr(out.message || 'สร้าง QR ไม่สำเร็จ');
        const box = bodyEl.querySelector('#totpSetupBox');
        box.hidden = false;
        box.innerHTML = `
          <div style="display:flex;flex-direction:column;align-items:center;gap:8px;background:#ffffff;color:#0f172a;padding:12px;border-radius:10px">
            ${out.qr_svg}
            <div style="font-size:11.5px;text-align:center">สแกนด้วย Google Authenticator หรือ Microsoft Authenticator</div>
          </div>
          <div style="display:flex;gap:8px;margin-top:10px">
            <input type="text" id="inpConfirmTotpCode" maxlength="6" inputmode="numeric" placeholder="กรอกรหัส 6 หลักเพื่อยืนยัน" style="flex:1;padding:8px 10px;border-radius:8px;border:1px solid #2b3b54;background:#0b111b;color:#f0f6fc;text-align:center;letter-spacing:4px">
            <button type="button" class="btn sm primary" id="btnConfirmTotpSetup">ยืนยันผูก TOTP</button>
          </div>
        `;
        box.querySelector('#btnConfirmTotpSetup')?.addEventListener('click', async () => {
          const code = box.querySelector('#inpConfirmTotpCode')?.value?.trim() || '';
          const vr = await fetch('/api/auth/totp/verify-setup', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ totp_code: code })
          });
          const vout = await vr.json();
          if (!vr.ok) return showErr(vout.message || 'ยืนยัน TOTP ไม่สำเร็จ');
          await fetchSessionInfo();
          await refresh();
          showOk(`${vout.message || 'ผูกแอป Authenticator สำเร็จ'} (ระบบล้างรายการอุปกรณ์ที่เชื่อถือได้เดิมแล้ว เพื่อบังคับถามรหัส Google Authenticator ในการล็อกอินครั้งถัดไป)`);
        });
      });

      bodyEl.querySelector('#btnDisableTotp')?.addEventListener('click', async () => {
        const pwd = bodyEl.querySelector('#inpDisableTotpPwd')?.value || '';
        const r = await fetch('/api/auth/totp/disable', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ password: pwd })
        });
        const out = await r.json();
        if (!r.ok) return showErr(out.message || 'ไม่สามารถยกเลิก Authenticator ได้');
        await fetchSessionInfo();
        await refresh();
        showOk(out.message);
      });

      bodyEl.querySelector('#btnRevokeAllTd')?.addEventListener('click', async () => {
        const r = await fetch('/api/auth/trusted-devices', { method: 'DELETE' });
        const out = await r.json();
        if (!r.ok) return showErr(out.message || 'ยกเลิกไม่สำเร็จ');
        await refresh();
        showOk(out.message);
      });

      bodyEl.querySelectorAll('[data-revoke-td]').forEach(btn => {
        btn.addEventListener('click', async () => {
          const did = btn.getAttribute('data-revoke-td');
          const r = await fetch(`/api/auth/trusted-devices/${encodeURIComponent(did)}`, { method: 'DELETE' });
          const out = await r.json();
          if (!r.ok) return showErr(out.message || 'ยกเลิกไม่สำเร็จ');
          await refresh();
          showOk(out.message);
        });
      });
    }

    refresh();
  }

  function renderForcedPasswordChangeModal(user, daysLeft, onDone, options = {}) {
    const isForced = options.forced !== false;
    let modal = document.getElementById('apex-pwd-change-modal');
    if (modal) modal.remove();

    modal = document.createElement('div');
    modal.id = 'apex-pwd-change-modal';
    modal.className = 'apex-pwd-modal-overlay noprint';

    const titleText = isForced ? 'จำเป็นต้องเปลี่ยนรหัสผ่านใหม่' : 'เปลี่ยนรหัสผ่านบัญชีผู้ใช้';
    const descText = isForced
      ? Number(daysLeft) > 0
        ? `การเข้าใช้งานครั้งแรก (หรือรหัสผ่านถูกรีเซ็ต) — กรุณาตั้งรหัสผ่านใหม่สำหรับบัญชี ${esc(user?.name || user?.username || user?.id || 'Local User')} เพื่อความปลอดภัยก่อนเข้าใช้งาน`
        : `บัญชีท้องถิ่น (${esc(user?.name || user?.username || user?.id || 'Local User')}) ถึงกำหนดเปลี่ยนรหัสผ่านตามรอบความปลอดภัย 90 วัน (ISO 27001) กรุณาตั้งรหัสผ่านใหม่เพื่อเข้าใช้งาน`
      : `บัญชี ${esc(user?.name || user?.username || user?.id || '')} — รหัสผ่านใหม่จะมีผลบังคับใช้นาน 90 วันตามมาตรฐานความปลอดภัย`;

    modal.innerHTML = `
      <div class="apex-pwd-modal-card">
        <div class="apex-modal-head" style="margin-bottom:8px">
          <div style="display:flex;align-items:center;gap:8px">
            <span style="font-size:22px">${isForced ? '🔒' : '🔑'}</span>
            <h2 style="font-size:16px;font-weight:700;margin:0;color:#f0f6fc">${titleText}</h2>
          </div>
          ${!isForced ? '<button type="button" class="apex-modal-close" id="btnClosePwdModal" aria-label="ปิด">✕ ยกเลิก</button>' : ''}
        </div>
        <p style="font-size:12px;color:#8b9bb0;margin:0 0 12px;line-height:1.5">${descText}</p>

        <div id="apexPwdModalError" class="apex-login-error" hidden></div>

        ${renderComplexityChecklistHtml()}

        <form id="apexForcedPwdForm">
          <label class="apex-login-field">
            <span>รหัสผ่านเดิม (Current Password) *</span>
            <div class="apex-pwd-wrap">
              <input type="password" id="apexOldPassword" required placeholder="กรอกรหัสผ่านปัจจุบัน" autocomplete="current-password">
              <button type="button" class="apex-pwd-toggle" data-pwd-target="apexOldPassword" aria-label="แสดงรหัสผ่าน">👁️</button>
            </div>
          </label>
          <label class="apex-login-field">
            <span>รหัสผ่านใหม่ (New Password) *</span>
            <div class="apex-pwd-wrap">
              <input type="password" id="apexNewPassword" maxlength="16" required placeholder="8-16 ตัวอักษร" autocomplete="new-password">
              <button type="button" class="apex-pwd-toggle" data-pwd-target="apexNewPassword" aria-label="แสดงรหัสผ่าน">👁️</button>
            </div>
          </label>
          <label class="apex-login-field">
            <span>ยืนยันรหัสผ่านใหม่ (Confirm Password) *</span>
            <div class="apex-pwd-wrap">
              <input type="password" id="apexConfirmPassword" maxlength="16" required placeholder="กรอกรหัสผ่านใหม่อีกครั้ง" autocomplete="new-password">
              <button type="button" class="apex-pwd-toggle" data-pwd-target="apexConfirmPassword" aria-label="แสดงรหัสผ่าน">👁️</button>
            </div>
          </label>
          <button type="submit" class="apex-login-submit" id="btnSubmitNewPassword" disabled style="opacity:0.55">
            บันทึกรหัสผ่านใหม่ (มีอายุ 90 วัน) →
          </button>
        </form>
      </div>
    `;

    document.body.appendChild(modal);
    bindPasswordToggles(modal);

    modal.querySelector('#btnClosePwdModal')?.addEventListener('click', () => {
      modal.remove();
    });

    const oldPwdInput = modal.querySelector('#apexOldPassword');
    const newPwdInput = modal.querySelector('#apexNewPassword');
    const confirmPwdInput = modal.querySelector('#apexConfirmPassword');
    const submitBtn = modal.querySelector('#btnSubmitNewPassword');
    const errBox = modal.querySelector('#apexPwdModalError');
    const emailPrefix = user?.email && String(user.email).includes('@') ? String(user.email).split('@')[0] : '';
    const username = String(user?.username || user?.uid || emailPrefix || user?.id || '').trim();

    function updateChecklist() {
      const allValid = evaluateComplexityChecklist(
        modal,
        newPwdInput.value,
        confirmPwdInput.value,
        username,
        Boolean(oldPwdInput.value)
      );
      submitBtn.disabled = !allValid;
      submitBtn.style.opacity = allValid ? '1' : '0.55';
    }

    newPwdInput.addEventListener('input', updateChecklist);
    confirmPwdInput.addEventListener('input', updateChecklist);
    oldPwdInput.addEventListener('input', updateChecklist);

    modal.querySelector('#apexForcedPwdForm').addEventListener('submit', async e => {
      e.preventDefault();
      errBox.hidden = true;
      submitBtn.disabled = true;
      submitBtn.textContent = 'กำลังบันทึกรหัสผ่านใหม่...';

      try {
        const res = await fetch('/api/auth/local/change-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            old_password: oldPwdInput.value,
            new_password: newPwdInput.value
          })
        });
        const d = await res.json();
        if (!res.ok) {
          errBox.textContent = d.message || 'ไม่สามารถเปลี่ยนรหัสผ่านได้';
          errBox.hidden = false;
          submitBtn.disabled = false;
          submitBtn.textContent = 'บันทึกรหัสผ่านใหม่ (มีอายุ 90 วัน) →';
          return;
        }

        modal.remove();
        if (typeof window.toast === 'function') {
          window.toast('เปลี่ยนรหัสผ่านเรียบร้อยแล้ว (มีผลบังคับใช้ 90 วันตามมาตรฐาน ISO 27001)');
        } else if (isForced) {
          alert('เปลี่ยนรหัสผ่านเรียบร้อยแล้ว (มีผลบังคับใช้ 90 วันตามมาตรฐาน ISO 27001)');
        }
        if (typeof onDone === 'function') onDone();
      } catch (err) {
        errBox.textContent = 'เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์';
        errBox.hidden = false;
        submitBtn.disabled = false;
        submitBtn.textContent = 'บันทึกรหัสผ่านใหม่ (มีอายุ 90 วัน) →';
      }
    });
  }

  // ==========================================================================
  // 2. TOP SECURITY BAR & SIDEBAR SETTINGS MENU (#v-settings)
  // ==========================================================================
  function openSettingsView() {
    if (!isStrictAdminUser(sessionInfo?.user)) {
      const existing = document.getElementById('v-settings');
      if (existing) existing.hidden = true;
      return;
    }
    const main = document.querySelector('main.main');
    if (!main) return;

    let settingsSection = document.getElementById('v-settings');
    if (!settingsSection) {
      settingsSection = document.createElement('section');
      settingsSection.className = 'view';
      settingsSection.id = 'v-settings';
      main.appendChild(settingsSection);
    }

    // Hide all other views inside <main> and show #v-settings
    main.querySelectorAll(':scope > section.view').forEach(sec => {
      sec.hidden = sec.id !== 'v-settings';
    });

    // Update sidebar active state
    document.querySelectorAll('.views .vbtn').forEach(btn => {
      if (btn.id === 'apex-nav-settings-btn') {
        btn.setAttribute('aria-current', 'page');
      } else {
        btn.removeAttribute('aria-current');
      }
    });

    renderFullSettingsPage(settingsSection);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function injectSidebarAndTopBar() {
    const nav = document.querySelector('nav.views');
    const main = document.querySelector('main.main');

    // 2.1 Add "⚙️ ตั้งค่าระบบ (SSO)" to Left Sidebar Navigation (Admin / Super Admin ONLY — CIAM v2.20.0 §17.1)
    const isAdmin = isStrictAdminUser(sessionInfo?.user);
    const existingNavBtn = document.getElementById('apex-nav-settings-btn');
    if (nav && isAdmin && !existingNavBtn) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.id = 'apex-nav-settings-btn';
      btn.className = 'vbtn';
      btn.innerHTML = `
        <svg viewBox="0 0 20 20" aria-hidden="true">
          <circle cx="10" cy="10" r="3"/>
          <path d="M10 2v2.2M10 15.8V18M2 10h2.2M15.8 10H18M4.3 4.3l1.6 1.6M14.1 14.1l1.6 1.6M15.7 4.3l-1.6 1.6M5.9 14.1l-1.6 1.6"/>
        </svg>
        ตั้งค่าระบบ (SSO)
      `;
      btn.addEventListener('click', e => {
        e.preventDefault();
        e.stopPropagation();
        openSettingsView();
      });
      nav.appendChild(btn);

      // When any standard menu button is clicked, hide #v-settings
      nav.addEventListener('click', e => {
        const stdBtn = e.target.closest('[data-view]');
        if (stdBtn) {
          const settingsSec = document.getElementById('v-settings');
          if (settingsSec) settingsSec.hidden = true;
          btn.removeAttribute('aria-current');
        }
      });
    } else if (!isAdmin && existingNavBtn) {
      existingNavBtn.remove();
    }

    // 2.2 Add Top Security & Session Bar at the top of <main>
    if (main && !document.getElementById('apex-topbar')) {
      const topbar = document.createElement('div');
      topbar.id = 'apex-topbar';
      topbar.className = 'apex-topbar noprint';
      main.insertBefore(topbar, main.firstChild);
    }
    updateTopBar();
  }

  function updateTopBar() {
    const topbar = document.getElementById('apex-topbar');
    if (!topbar) return;
    const u = sessionInfo?.user || window.__APEX_USER__ || { name: 'ผู้ดูแลระบบ', role: 'admin', email: 'admin@windowasia.com' };
    const isAdmin = isStrictAdminUser(u);
    const dbMode = sessionInfo?.database_mode === 'postgresql' ? 'PostgreSQL 16 (ออนไลน์)' : 'Local Fallback';
    const isLocalAuth = u.use_ad_auth === false || isPrimaryAdmin(u);

    topbar.innerHTML = `
      <div class="apex-topbar-left">
        <span class="pill">${isLocalAuth ? '🔑 Local' : '🔐 AD SSO'}</span>
        ${u.account_expires_at ? `<span class="pill warn" style="font-size:11.5px">⏳ หมดอายุ ${new Date(u.account_expires_at).toLocaleDateString('th-TH')}</span>` : ''}
        ${isAdmin && sessionInfo?.database_mode ? `<span class="pill good" style="font-size:11.5px">🗄️ ${dbMode}</span>` : ''}
      </div>
      <div class="apex-topbar-right">
        ${isLocalAuth ? '<button type="button" class="btn sm" id="btnTopSecurity2fa">🛡️ 2FA &amp; อุปกรณ์</button>' : ''}
        ${isLocalAuth ? '<button type="button" class="btn sm" id="btnTopChangePassword">🔑 เปลี่ยนรหัสผ่าน</button>' : ''}
        ${isAdmin ? '<button type="button" class="btn sm primary" id="btnTopOpenSettings">⚙️ ตั้งค่าระบบ & SSO</button>' : ''}
        <button type="button" class="btn sm" id="btnTopLogout">🚪 ออกจากระบบ (Logout)</button>
      </div>
    `;

    topbar.querySelector('#btnTopSecurity2fa')?.addEventListener('click', () => {
      renderUserSecurityModal();
    });

    topbar.querySelector('#btnTopChangePassword')?.addEventListener('click', () => {
      renderForcedPasswordChangeModal(
        u,
        90,
        () => {
          window.location.reload();
        },
        { forced: false }
      );
    });

    topbar.querySelector('#btnTopOpenSettings')?.addEventListener('click', () => {
      openSettingsView();
    });

    topbar.querySelector('#btnTopLogout')?.addEventListener('click', async () => {
      const clearActAs = () => {
        try {
          sessionStorage.removeItem('actAs');
        } catch (_) {}
      };
      try {
        const res = await fetch('/api/auth/sso/logout', { method: 'POST' });
        const out = await res.json().catch(() => null);
        clearActAs();
        if (isSafeRedirectUri(out?.redirect_uri)) {
          window.location.href = out.redirect_uri;
          return;
        }
      } catch (_) {
        clearActAs();
      }
      window.location.href = '/';
    });
  }

  // ==========================================================================
  // 3. FULL SYSTEM SETTINGS, CIAM v2.9.0, AI COPILOT & AUDIT TRAIL PAGE
  // ==========================================================================
  async function renderFullSettingsPage(container) {
    container.innerHTML = `<div class="card">กำลังโหลดข้อมูลการตั้งค่าระบบและประวัติความปลอดภัย...</div>`;
    await fetchCiamSettings();

    if (!ciamSettings) {
      container.innerHTML = `
        <div class="card empty">
          เฉพาะผู้ดูแลระบบ (สิทธิ์จัดการผู้ใช้งาน) เท่านั้นที่สามารถเข้าถึงหน้าตั้งค่าระบบได้
        </div>
      `;
      return;
    }

    const s = ciamSettings;
    container.innerHTML = `
      <div class="phead">
        <div>
          <h2>⚙️ ตั้งค่าระบบ & ความปลอดภัย (System Settings & Central IAM v${esc(s.framework_version || '2.20.0')})</h2>
          <div class="meta">
            บริหารจัดการการเชื่อมต่อ Window Asia Central IAM (SSO), รหัสผ่านผู้ดูแลระบบ, Idle Timeout, AI Copilot และตรวจสอบ Audit Log ตามมาตรฐาน ISO/IEC 27001:2022
          </div>
        </div>
        <div class="row">
          <button type="button" class="btn sm" id="btnTestCiam">🔍 ทดสอบการเชื่อมต่อ OIDC</button>
          <button type="button" class="btn sm primary" id="btnSyncCiamNow">🔄 ซิงค์บัญชีผู้ใช้ทันที (Immediate Sync)</button>
          <button type="button" class="btn sm" id="btnOpenBlueprintView">📐 System Blueprint (Admin)</button>
          <button type="button" class="btn sm ${s.break_glass_enabled ? 'danger' : ''}" id="btnToggleBreakGlass">
            ${s.break_glass_enabled ? '🚨 ปิดโหมดฉุกเฉิน Break-Glass' : '⚡ เปิดโหมดฉุกเฉิน Break-Glass (172.18.0.1:3100)'}
          </button>
        </div>
      </div>

      <div class="kpis" style="margin-bottom:14px">
        <div class="kpi">
          <span class="eyebrow">สถานะฐานข้อมูล</span>
          <strong>${s.database_mode === 'postgresql' ? 'PostgreSQL 16' : 'Local Store'}</strong>
          <span class="sub">ตาราง system_settings & transaction_logs</span>
        </div>
        <div class="kpi">
          <span class="eyebrow">โหมดการยืนยันตัวตน</span>
          <strong>${s.ciam_enabled ? 'Central IAM SSO + Local' : 'Local / Admin Login'}</strong>
          <span class="sub">${s.require_login ? 'บังคับล็อกอินก่อนเข้าใช้งาน' : 'โหมดพัฒนา'}</span>
        </div>
        <div class="kpi">
          <span class="eyebrow">โหมดฉุกเฉิน (Break-Glass)</span>
          <strong>${s.break_glass_enabled ? '🚨 เปิดใช้งานอยู่' : 'ปกติ (ปิด)'}</strong>
          <span class="sub">${s.break_glass_url || 'http://172.18.0.1:3100'}</span>
        </div>
        <div class="kpi">
          <span class="eyebrow">ประวัติความปลอดภัย (Audit Trail)</span>
          <strong>${auditLogs.length} รายการ</strong>
          <span class="sub">${s.last_directory_sync_at ? 'ซิงค์ล่าสุด: ' + new Date(s.last_directory_sync_at).toLocaleString('th-TH') : 'พร้อมบันทึกอัตโนมัติ'}</span>
        </div>
      </div>

      <form id="ciamConfigForm">
        <div class="apex-settings-grid">
          <!-- Card 1: Central IAM SSO -->
          <div class="card">
            <div class="card-head">
              <div>
                <h2>1. การเชื่อมต่อ Window Asia Central IAM (CIAM v2.9.0)</h2>
                <span class="sub">OAuth2 / OIDC + PKCE (S256) · เก็บลงตาราง <code>system_settings</code> (Zero .env)</span>
              </div>
            </div>
            <div class="apex-sgrid apex-sgrid-2">
              <label>CIAM Issuer URL
                <input type="url" name="ciam_issuer_url" value="${s.ciam_issuer_url || 'https://ciam.windowasia.com'}" required>
              </label>
              <label>Spoke App Code
                <input type="text" name="app_code" value="${s.app_code || 'apex'}" readonly>
              </label>
              <label>Production Domain
                <input type="url" name="app_domain" value="${s.app_domain || 'https://apex.windowasia.com'}">
              </label>
              <label>OAuth2 Client ID
                <input type="text" name="ciam_client_id" value="${s.ciam_client_id || 'apex-spoke-client'}">
              </label>
              <label>OAuth2 Client Secret
                <input type="password" name="ciam_client_secret" placeholder="${s.ciam_client_secret_masked || 'กรอก Client Secret จากระบบ CIAM'}">
              </label>
              <label>SSO Callback URI
                <input type="url" name="ciam_redirect_uri" value="${s.ciam_redirect_uri || 'https://apex.windowasia.com/api/auth/sso/callback'}">
              </label>
              <label>Management API Key (Group C Directory Push)
                <input type="password" name="ciam_management_api_key" placeholder="${s.ciam_management_api_key_masked || 'กรอก Management API Key'}">
              </label>
              <label>Allowed CIAM Push IPs (Whitelist)
                <input type="text" name="ciam_allowed_ips" value="${s.ciam_allowed_ips || '157.173.219.153,127.0.0.1'}">
              </label>
              <label class="apex-span-full">Break-Glass Emergency Auth URL
                <input type="url" name="break_glass_url" value="${s.break_glass_url || 'http://172.18.0.1:3100'}">
              </label>
              <label>สิทธิ์เริ่มต้นเมื่อสร้างบัญชีอัตโนมัติ (JIT Provision Role)
                <select name="ciam_auto_provision_group">
                  ${Object.entries(ROLE_TH)
                    .filter(([k]) => k !== 'admin' || s.ciam_auto_provision_group === 'admin')
                    .map(
                      ([k, th]) =>
                        `<option value="${k}" ${(s.ciam_auto_provision_group || 'viewer') === k ? 'selected' : ''}>${k} — ${th}</option>`
                    )
                    .join('')}
                </select>
              </label>
              <label>อายุ Session สูงสุด (นาที / Session TTL)
                <input type="number" name="ciam_session_ttl_minutes" min="15" max="10080" value="${Number(s.ciam_session_ttl_minutes || 480)}">
              </label>
              <label>Idle Timeout (นาที — ตัดเซสชันเมื่อไม่ใช้งาน)
                <input type="number" name="ciam_idle_timeout_minutes" min="1" max="1440" value="${Number(s.ciam_idle_timeout_minutes || 30)}">
              </label>
              <label>แจ้งเตือนก่อนตัดเซสชัน (วินาที / Warning)
                <input type="number" name="ciam_idle_warning_seconds" min="10" max="300" value="${Number(s.ciam_idle_warning_seconds || 60)}">
              </label>
              <label class="apex-chk apex-span-full" style="margin-top:4px">
                <input type="checkbox" name="ciam_enabled" ${s.ciam_enabled ? 'checked' : ''}>
                <strong>เปิดใช้งานการล็อกอินผ่าน Central IAM SSO เป็นหลัก (Redirect ไปยัง ciam.windowasia.com)</strong>
              </label>
              <label class="apex-chk apex-span-full">
                <input type="checkbox" name="ciam_log_ingest_enabled" ${s.ciam_log_ingest_enabled !== false ? 'checked' : ''}>
                <strong>ส่ง Security Audit Logs ไปยัง Central IAM อัตโนมัติ (Non-blocking <code>/api/v1/logs/ingest</code>)</strong>
              </label>
            </div>
          </div>

          <!-- Card 2: Login Security & AI Copilot -->
          <div class="card">
            <div class="card-head">
              <div>
                <h2>2. ตั้งค่าการล็อกอินผู้ดูแลระบบ & In-App AI Copilot</h2>
                <span class="sub">กำหนดรหัสผ่านผู้ดูแลระบบ (Local / Break-Glass) และตั้งค่า AI วิเคราะห์โครงการแบบ Read-Only</span>
              </div>
            </div>
            <div class="apex-sgrid apex-sgrid-2">
              <label class="apex-span-full"><span>เปลี่ยนรหัสผ่านผู้ดูแลระบบหลัก (Primary Local Admin: <code>admin</code> — PBKDF2-SHA256)</span>
                <input type="password" name="admin_local_password" placeholder="เว้นว่างไว้หากไม่ต้องการเปลี่ยนรหัสผ่าน">
              </label>
              <label class="apex-chk apex-span-full">
                <input type="checkbox" name="require_login" ${s.require_login !== false ? 'checked' : ''}>
                <strong>บังคับแสดงหน้าเข้าสู่ระบบ (Login Gate) ทุกครั้งก่อนเข้าใช้งาน</strong>
              </label>

              <hr class="apex-sdiv apex-span-full">

              <label class="apex-span-full">AI Copilot Provider Endpoint
                <input type="url" name="ai_provider_url" value="${s.ai_provider_url || 'https://api.openai.com/v1/chat/completions'}">
              </label>
              <label>AI Model Name
                <input type="text" name="ai_model_name" value="${s.ai_model_name || 'gpt-4o-mini'}">
              </label>
              <label>AI API Key (Zero-Training)
                <input type="password" name="ai_api_key" placeholder="${s.ai_api_key_masked || 'เว้นว่างเพื่อใช้โหมดวิเคราะห์อัตโนมัติในระบบ'}">
              </label>
              <div class="apex-span-full apex-inline-between">
                <label class="apex-chk">
                  <input type="checkbox" name="ai_copilot_enabled" ${s.ai_copilot_enabled ? 'checked' : ''}>
                  <strong>เปิดใช้งานปุ่ม 🤖 AI วิเคราะห์โครงการ (Read-Only 100% · คัดกรอง PII อัตโนมัติ)</strong>
                </label>
                <button type="button" class="btn sm" id="btnTestAiKey">⚡ ทดสอบเชื่อมต่อ AI Key</button>
              </div>
            </div>
          </div>

          <!-- Card 3: Telegram Bot & Email / OTP Notification Settings -->
          <div class="card" style="grid-column:1/-1">
            <div class="card-head">
              <div>
                <h2>3. ระบบแจ้งเตือน Telegram Bot, Email / SMTP และ OTP (ISO 27001 Alerts &amp; Onboarding)</h2>
                <span class="sub">ส่งลิงก์ลงทะเบียนครั้งแรก + รหัส OTP 6 หลักสำหรับผู้ใช้ External / Non-AD และแจ้งเตือนเหตุการณ์ความปลอดภัยลง Telegram</span>
              </div>
              <div class="row" style="gap:8px">
                <button type="button" class="btn sm" id="btnTestTelegram">📨 ทดสอบ Telegram</button>
                <button type="button" class="btn sm" id="btnTestEmail">✉️ ทดสอบ Email</button>
              </div>
            </div>
            <div class="apex-sstack">
              <label class="apex-chk">
                <input type="checkbox" name="telegram_enabled" ${s.telegram_enabled ? 'checked' : ''}>
                <strong>เปิดใช้งานแจ้งเตือนผ่าน Telegram Bot (Audit Alerts, Login, User Invite/Register)</strong>
              </label>
              <div class="apex-sgrid apex-sgrid-2">
                <label>Telegram Bot Token
                  <input type="password" name="telegram_bot_token" placeholder="${esc(s.telegram_bot_token_masked || 'เช่น 123456:ABC-DEF... (เว้นว่างหากไม่เปลี่ยน)')}">
                </label>
                <label>Telegram Default Chat ID / Group ID
                  <input type="text" name="telegram_chat_id" value="${esc(s.telegram_chat_id || '')}" placeholder="เช่น -1001234567890 หรือ 123456789">
                </label>
              </div>
              <div class="apex-chk-group">
                <label class="apex-chk">
                  <input type="checkbox" name="telegram_notify_login" ${s.telegram_notify_login !== false ? 'checked' : ''}>
                  <span>แจ้งเตือนเมื่อมีการเข้าสู่ระบบ (Login)</span>
                </label>
                <label class="apex-chk">
                  <input type="checkbox" name="telegram_notify_user_provision" ${s.telegram_notify_user_provision !== false ? 'checked' : ''}>
                  <span>แจ้งเตือนเมื่อเชิญ/ลงทะเบียนผู้ใช้ใหม่</span>
                </label>
                <label class="apex-chk">
                  <input type="checkbox" name="telegram_notify_security_alert" ${s.telegram_notify_security_alert !== false ? 'checked' : ''}>
                  <span>แจ้งเตือน Security Alerts ทันที (AD Blocked, Account Locked, OTP Fail, Break-Glass)</span>
                </label>
              </div>

              <hr class="apex-sdiv">

              <label class="apex-chk">
                <input type="checkbox" name="email_enabled" ${s.email_enabled ? 'checked' : ''}>
                <strong>เปิดใช้งานส่ง Email อัตโนมัติ (Invite / OTP / External Notification)</strong>
              </label>
              <div class="apex-sgrid apex-sgrid-3">
                <label>SMTP Host
                  <input type="text" name="smtp_host" value="${esc(s.smtp_host || '')}" placeholder="เช่น smtp.office365.com หรือ smtp.gmail.com">
                </label>
                <label>SMTP Port
                  <input type="number" name="smtp_port" min="1" max="65535" value="${Number(s.smtp_port || 587)}">
                </label>
                <label>SMTP Username
                  <input type="text" name="smtp_user" value="${esc(s.smtp_user || '')}" placeholder="noreply@windowasia.com">
                </label>
                <label>SMTP Password / App Password
                  <input type="password" name="smtp_password" placeholder="${esc(s.smtp_password_masked || 'เว้นว่างหากไม่ต้องการเปลี่ยนรหัส SMTP')}">
                </label>
                <label>ชื่อ/อีเมลผู้ส่ง (From Address)
                  <input type="text" name="smtp_from" value="${esc(s.smtp_from || 'APEX Security <noreply@windowasia.com>')}">
                </label>
                <label>Email Webhook URL (ทางเลือก — ส่งแทน/เสริม SMTP)
                  <input type="url" name="email_webhook_url" value="${esc(s.email_webhook_url || '')}" placeholder="https://relay.windowasia.com/hooks/email">
                </label>
              </div>
              <label class="apex-chk">
                <input type="checkbox" name="login_otp_external" ${s.login_otp_external ? 'checked' : ''}>
                <strong>บังคับตรวจ 2FA (TOTP Authenticator / Email OTP) เมื่อผู้รับเหมา/ลูกค้า (External) เข้าสู่ระบบ</strong>
              </label>
              <label class="apex-chk">
                <input type="checkbox" name="require_totp_first_login" ${s.require_totp_first_login !== false ? 'checked' : ''}>
                <strong>บังคับผูก Google Authenticator (TOTP) ระหว่างเข้าสู่ระบบครั้งแรกสำหรับบัญชีที่ต้องใช้ 2FA</strong>
              </label>
              <div class="apex-td-row">
                <label class="apex-chk">
                  <input type="checkbox" name="trusted_device_enabled" ${s.trusted_device_enabled === true ? 'checked' : ''}>
                  <strong>อนุญาตให้จดจำอุปกรณ์ที่เชื่อถือได้ (Trusted Device) หลังผ่าน 2FA</strong>
                </label>
                <label>จำนวนวันจดจำอุปกรณ์เริ่มต้น (7–14 วัน)
                  <input type="number" name="trusted_device_days" min="7" max="14" value="${Math.min(14, Math.max(7, Number(s.trusted_device_days || 14)))}">
                </label>
              </div>
            </div>
          </div>
        </div>

        <div class="card" style="margin-top:14px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px">
          <div>
            <strong>💾 บันทึกการตั้งค่าทั้งหมดลงฐานข้อมูล PostgreSQL (ตาราง <code>system_settings</code>)</strong>
            <div class="sub" id="ciamStatusMsg">${s.last_directory_sync_at ? 'ซิงค์ล่าสุด: ' + new Date(s.last_directory_sync_at).toLocaleString('th-TH') : 'พร้อมบันทึกการเปลี่ยนแปลง (รหัส Audit: CFG-01)'}</div>
          </div>
          <button type="submit" class="btn primary">💾 บันทึกการตั้งค่าระบบ (Save Settings)</button>
        </div>
      </form>

      <div class="card" style="margin-top:14px">
        <div class="card-head" style="flex-wrap:wrap;gap:10px">
          <div>
            <h2>📜 ประวัติความปลอดภัยและการเข้าใช้งาน (Expandable Audit Log Explorer — <code>transaction_logs</code>)</h2>
            <span class="sub">Windows-Aligned Numeric Event IDs (4624/4625/4634/4647/4719/4720–4740) &amp; CIAM 5101–5603 · คลิกแถวเพื่อดูรายละเอียด</span>
          </div>
          <div class="row" style="gap:6px;flex-wrap:wrap">
            <a class="btn sm" href="/api/v1/audit-logs/export?format=csv&${esc(buildAuditExportQuery())}" download>📥 CSV</a>
            <a class="btn sm" href="/api/v1/audit-logs/export?format=json&${esc(buildAuditExportQuery())}" download>📥 JSON (ECS)</a>
            <a class="btn sm" href="/api/v1/audit-logs/export?format=cef&${esc(buildAuditExportQuery())}" download>📥 CEF</a>
            <button type="button" class="btn sm" id="btnRefreshAuditLogs">🔄 รีเฟรช</button>
          </div>
        </div>
        <div class="row" style="gap:8px;flex-wrap:wrap;margin-top:10px">
          <input type="number" id="fltAuditEventId" value="${esc(auditFilters.event_id)}" placeholder="Event ID (เช่น 4624)" style="width:150px">
          <select id="fltAuditCategory">
            <option value="">หมวดหมู่ทั้งหมด</option>
            ${['AUTH', 'POLICY', 'IDENTITY', 'SYNC', 'SYSTEM_ALERT', 'SPOKE_APP']
              .map(c => `<option value="${c}" ${auditFilters.category === c ? 'selected' : ''}>${c}</option>`)
              .join('')}
          </select>
          <select id="fltAuditSeverity">
            <option value="">ระดับทั้งหมด</option>
            ${['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
              .map(v => `<option value="${v}" ${auditFilters.severity === v ? 'selected' : ''}>${v}</option>`)
              .join('')}
          </select>
          <select id="fltAuditStatus">
            <option value="">สถานะทั้งหมด</option>
            ${['SUCCESS', 'FAILED', 'WARNING', 'INFO']
              .map(st => `<option value="${st}" ${auditFilters.status === st ? 'selected' : ''}>${st}</option>`)
              .join('')}
          </select>
          <input type="text" id="fltAuditSearch" value="${esc(auditFilters.search)}" placeholder="ค้นหาผู้ใช้, IP, รหัส, รายละเอียด..." style="flex:1;min-width:180px">
          <button type="button" class="btn sm primary" id="btnApplyAuditFilters">🔍 กรอง</button>
        </div>
        <div class="tablewrap" style="margin-top:10px;max-height:420px;overflow-y:auto">
          <table>
            <thead>
              <tr>
                <th style="width:28px"></th>
                <th>วัน-เวลา</th>
                <th>Event ID</th>
                <th>รหัส</th>
                <th>หมวด / ระดับ</th>
                <th>ผู้กระทำ (Actor)</th>
                <th>IP Address</th>
                <th>เป้าหมาย (Resource)</th>
              </tr>
            </thead>
            <tbody>
              ${
                auditLogs.length
                  ? auditLogs
                      .map((l, idx) => {
                        const sev = String(l.severity || 'INFO').toUpperCase();
                        const sevCls = sev === 'CRITICAL' || sev === 'HIGH' ? 'bad' : sev === 'MEDIUM' ? 'warn' : 'acc';
                        const evId = l.event_id || 5603;
                        const detailJson = esc(JSON.stringify(l.details || {}, null, 2));
                        return `<tr class="apex-audit-row" data-audit-idx="${idx}" style="cursor:pointer">
                          <td class="mono" data-audit-arrow="${idx}">▸</td>
                          <td class="mono">${new Date(l.created_at).toLocaleString('th-TH')}</td>
                          <td><span class="pill ${sevCls} mono">${esc(evId)}</span></td>
                          <td><span class="pill mono">${esc(l.event_code || '–')}</span></td>
                          <td style="font-size:11.5px">${esc(l.category || 'SPOKE_APP')} · <strong>${esc(sev)}</strong></td>
                          <td>${esc(l.actor_id || '–')} ${l.actor_email ? `<span class="sub2">${esc(l.actor_email)}</span>` : ''}</td>
                          <td class="mono">${esc(l.ip_address || '–')}</td>
                          <td class="mono">${esc(l.target_resource || '–')}</td>
                        </tr>
                        <tr class="apex-audit-detail-row" data-audit-detail="${idx}" hidden>
                          <td colspan="8" style="background:rgba(15,23,42,0.04);padding:10px 14px">
                            <div style="font-size:11.5px;margin-bottom:6px">
                              <strong>External Event ID:</strong> <code>${esc(l.external_event_id || '–')}</code> ·
                              <strong>Status:</strong> <code>${esc(l.status || 'SUCCESS')}</code> ·
                              <strong>Role:</strong> <code>${esc(l.actor_role || '–')}</code>
                            </div>
                            <pre class="mono" style="margin:0;font-size:11px;white-space:pre-wrap;word-break:break-word">${detailJson}</pre>
                          </td>
                        </tr>`;
                      })
                      .join('')
                  : '<tr><td colspan="8" class="empty">ยังไม่มีรายการบันทึก Audit Log ที่ตรงกับเงื่อนไข</td></tr>'
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    const form = container.querySelector('#ciamConfigForm');
    form?.addEventListener('submit', async e => {
      e.preventDefault();
      const fd = new FormData(form);
      const body = Object.fromEntries(fd.entries());
      [
        'ciam_enabled',
        'ciam_log_ingest_enabled',
        'require_login',
        'ai_copilot_enabled',
        'telegram_enabled',
        'telegram_notify_login',
        'telegram_notify_user_provision',
        'telegram_notify_security_alert',
        'email_enabled',
        'login_otp_external',
        'require_totp_first_login',
        'trusted_device_enabled'
      ].forEach(k => {
        body[k] = Boolean(form.querySelector(`[name=${k}]`)?.checked);
      });

      const res = await fetch('/api/settings/ciam-sso', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const out = await res.json();
      if (typeof window.toast === 'function') window.toast(out.message || 'บันทึกการตั้งค่าสำเร็จ');
      await fetchSessionInfo();
      await renderFullSettingsPage(container);
      syncCopilotButtonVisibility();
    });

    container.querySelector('#btnTestCiam')?.addEventListener('click', async () => {
      const msgEl = container.querySelector('#ciamStatusMsg');
      if (msgEl) msgEl.textContent = 'กำลังทดสอบการเชื่อมต่อ OIDC Discovery...';
      const res = await fetch('/api/settings/ciam-sso/test', { method: 'POST' });
      const out = await res.json();
      if (msgEl) msgEl.textContent = out.message || `เชื่อมต่อสำเร็จ: ${out.issuer || out.discovery_url}`;
      if (typeof window.toast === 'function') window.toast(out.message || 'ทดสอบ OIDC สำเร็จ');
    });

    container.querySelector('#btnTestTelegram')?.addEventListener('click', async () => {
      const msgEl = container.querySelector('#ciamStatusMsg');
      const chatId = form?.querySelector('[name=telegram_chat_id]')?.value?.trim() || undefined;
      if (msgEl) msgEl.textContent = 'กำลังส่งข้อความทดสอบไปยัง Telegram Bot...';
      const res = await fetch('/api/settings/notifications/test-telegram', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: chatId })
      });
      const out = await res.json();
      if (msgEl) msgEl.textContent = out.message || 'ทดสอบ Telegram สำเร็จ';
      if (typeof window.toast === 'function') window.toast(out.message || 'ทดสอบ Telegram เสร็จสิ้น');
    });

    container.querySelector('#btnTestEmail')?.addEventListener('click', async () => {
      const msgEl = container.querySelector('#ciamStatusMsg');
      const to = window.prompt('ระบุอีเมลปลายทางสำหรับทดสอบส่งแจ้งเตือน (ปล่อยว่างเพื่อใช้อีเมลของคุณ):', sessionInfo?.user?.email || '');
      if (to === null) return;
      if (msgEl) msgEl.textContent = 'กำลังส่งอีเมลทดสอบ...';
      const res = await fetch('/api/settings/notifications/test-email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to: to.trim() || undefined })
      });
      const out = await res.json();
      if (msgEl) msgEl.textContent = out.message || 'ทดสอบ Email สำเร็จ';
      if (typeof window.toast === 'function') window.toast(out.message || 'ทดสอบ Email เสร็จสิ้น');
    });

    container.querySelector('#btnSyncCiamNow')?.addEventListener('click', async () => {
      const res = await fetch('/api/settings/ciam-sso/sync-now', { method: 'POST' });
      const out = await res.json();
      if (typeof window.toast === 'function') window.toast(out.message || 'ซิงค์ข้อมูลสำเร็จ');
      await renderFullSettingsPage(container);
    });

    container.querySelector('#btnToggleBreakGlass')?.addEventListener('click', async () => {
      const nextState = !s.break_glass_enabled;
      const res = await fetch('/api/auth/sso/break-glass', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: nextState, reason: 'Admin manual toggle from APEX Settings UI' })
      });
      if (res.ok) {
        if (typeof window.toast === 'function') {
          window.toast(nextState ? 'เปิดโหมดฉุกเฉิน Break-Glass (BG-01) แล้ว' : 'ปิดโหมดฉุกเฉิน Break-Glass (BG-02) แล้ว');
        }
        await renderFullSettingsPage(container);
      }
    });

    container.querySelector('#btnTestAiKey')?.addEventListener('click', async () => {
      const msgEl = container.querySelector('#ciamStatusMsg');
      if (msgEl) msgEl.textContent = 'กำลังทดสอบการเชื่อมต่อ AI Copilot...';
      const res = await fetch('/api/settings/ai/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          base_url: form?.querySelector('[name=ai_provider_url]')?.value || undefined
        })
      });
      const out = await res.json();
      if (msgEl) msgEl.textContent = out.message || 'ทดสอบ AI Copilot เสร็จสิ้น';
      if (typeof window.toast === 'function') window.toast(out.message || 'ทดสอบ AI Copilot เสร็จสิ้น');
    });

    container.querySelector('#btnOpenBlueprintView')?.addEventListener('click', () => {
      renderBlueprintPanel(container);
    });

    container.querySelector('#btnRefreshAuditLogs')?.addEventListener('click', async () => {
      await renderFullSettingsPage(container);
    });

    container.querySelector('#btnApplyAuditFilters')?.addEventListener('click', async () => {
      auditFilters = {
        event_id: container.querySelector('#fltAuditEventId')?.value?.trim() || '',
        category: container.querySelector('#fltAuditCategory')?.value || '',
        severity: container.querySelector('#fltAuditSeverity')?.value || '',
        status: container.querySelector('#fltAuditStatus')?.value || '',
        search: container.querySelector('#fltAuditSearch')?.value?.trim() || ''
      };
      await renderFullSettingsPage(container);
    });

    container.querySelectorAll('.apex-audit-row').forEach(row => {
      row.addEventListener('click', () => {
        const idx = row.getAttribute('data-audit-idx');
        const detailRow = container.querySelector(`[data-audit-detail="${idx}"]`);
        const arrow = container.querySelector(`[data-audit-arrow="${idx}"]`);
        if (detailRow) {
          const nextHidden = !detailRow.hidden;
          detailRow.hidden = nextHidden;
          if (arrow) arrow.textContent = nextHidden ? '▸' : '▾';
        }
      });
    });
  }

  function renderSafeMarkdownHtml(mdText) {
    const lines = String(mdText || '').replace(/\r\n/g, '\n').split('\n');
    let html = '';
    let inCode = false;
    let codeLang = '';
    let codeBuf = [];
    for (const line of lines) {
      if (line.trim().startsWith('```')) {
        if (!inCode) {
          inCode = true;
          codeLang = line.trim().slice(3).trim().toLowerCase();
          codeBuf = [];
        } else {
          const codeEsc = esc(codeBuf.join('\n'));
          if (codeLang === 'mermaid') {
            html += `<div class="card" style="margin:10px 0;background:var(--surface-2)"><div class="sub mono" style="margin-bottom:6px">📊 Mermaid Diagram</div><pre class="mermaid mono" style="white-space:pre-wrap;font-size:12px;margin:0">${codeEsc}</pre></div>`;
          } else {
            html += `<pre style="background:#0b111b;color:#e2e8f0;padding:10px 12px;border-radius:8px;overflow-x:auto;font-size:12px"><code>${codeEsc}</code></pre>`;
          }
          inCode = false;
          codeLang = '';
          codeBuf = [];
        }
        continue;
      }
      if (inCode) {
        codeBuf.push(line);
        continue;
      }
      const t = line.trim();
      if (!t) {
        html += '<div style="height:6px"></div>';
      } else if (t.startsWith('### ')) {
        html += `<h4 style="margin:12px 0 4px">${esc(t.slice(4))}</h4>`;
      } else if (t.startsWith('## ')) {
        html += `<h3 style="margin:14px 0 6px;border-bottom:1px solid var(--line);padding-bottom:4px">${esc(t.slice(3))}</h3>`;
      } else if (t.startsWith('# ')) {
        html += `<h2 style="margin:6px 0 8px">${esc(t.slice(2))}</h2>`;
      } else if (t.startsWith('- ') || t.startsWith('* ')) {
        html += `<div style="padding-left:14px;margin:2px 0">• ${esc(t.slice(2))}</div>`;
      } else if (t.startsWith('> ')) {
        html += `<blockquote style="border-left:3px solid var(--accent);margin:6px 0;padding:4px 10px;color:var(--muted)">${esc(t.slice(2))}</blockquote>`;
      } else {
        html += `<p style="margin:4px 0;line-height:1.55">${esc(line)}</p>`;
      }
    }
    return html;
  }

  async function renderBlueprintPanel(container) {
    container.innerHTML = `<div class="card">กำลังโหลด System Blueprint (docs/blueprint/*.md)...</div>`;
    try {
      const res = await fetch('/api/v1/system/blueprint');
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        container.innerHTML = `<div class="card empty">${esc(err.message || 'เฉพาะผู้ดูแลระบบเท่านั้น')}</div>`;
        return;
      }
      const data = await res.json();
      const sections = Array.isArray(data.sections) ? data.sections : [];
      let activeId = sections[0]?.id || '';
      let query = '';

      function draw() {
        const filtered = query.trim()
          ? sections.filter(s => (s.title + '\n' + s.content).toLowerCase().includes(query.trim().toLowerCase()))
          : sections;
        const current = filtered.find(s => s.id === activeId) || filtered[0] || null;
        if (current) activeId = current.id;

        container.innerHTML = `
          <div class="phead">
            <div>
              <h2>📐 System Blueprint (Docs-as-Code · CIAM v${esc(data.framework_version || '2.20.0')})</h2>
              <div class="meta">อัปเดตล่าสุด: ${data.last_updated_at ? new Date(data.last_updated_at).toLocaleString('th-TH') : '–'} · ${sections.length} หมวดเอกสาร (Zero Secrets)</div>
            </div>
            <div class="row">
              <button type="button" class="btn sm" id="btnBpBack">← กลับหน้าตั้งค่าระบบ</button>
              <a class="btn sm primary" href="/api/v1/system/blueprint/export" download>⬇️ Export .md</a>
              <button type="button" class="btn sm" id="btnBpPrint">🖨️ พิมพ์ / Save PDF</button>
            </div>
          </div>
          <div class="card" style="margin-bottom:12px">
            <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
              <div class="row" style="flex-wrap:wrap;gap:6px">
                ${filtered.map(s => `<button type="button" class="btn sm ${s.id === activeId ? 'primary' : ''}" data-bp-sec="${esc(s.id)}">${esc(s.filename)}</button>`).join('') || '<span class="sub">ไม่พบหมวดที่ตรงกับคำค้นหา</span>'}
              </div>
              <input type="text" id="bpSearchInput" value="${esc(query)}" placeholder="ค้นหาใน System Blueprint..." style="width:240px">
            </div>
          </div>
          <div class="card" id="bpDocBody">
            ${
              current
                ? `<div class="sub mono" style="margin-bottom:8px">📄 ${esc(current.filename)} · ${current.line_count} บรรทัด ${current.has_mermaid ? '· 📊 มี Mermaid Diagram' : ''}</div>
                   ${renderSafeMarkdownHtml(current.content)}`
                : '<div class="empty">ไม่พบเนื้อหาที่ตรงกับคำค้นหา</div>'
            }
          </div>
        `;

        container.querySelector('#btnBpBack')?.addEventListener('click', () => renderFullSettingsPage(container));
        container.querySelector('#btnBpPrint')?.addEventListener('click', () => window.print());
        container.querySelectorAll('[data-bp-sec]').forEach(b => {
          b.addEventListener('click', () => {
            activeId = b.getAttribute('data-bp-sec');
            draw();
          });
        });
        const qInput = container.querySelector('#bpSearchInput');
        qInput?.addEventListener('input', e => {
          query = e.target.value;
          const pos = e.target.selectionStart;
          draw();
          const nextQ = container.querySelector('#bpSearchInput');
          if (nextQ) {
            nextQ.focus();
            nextQ.setSelectionRange(pos, pos);
          }
        });
      }
      draw();
    } catch (_) {
      container.innerHTML = `<div class="card empty">ไม่สามารถโหลด System Blueprint ได้</div>`;
    }
  }

  let idleWatcherStarted = false;
  function initIdleTimeoutWatcher() {
    if (idleWatcherStarted || !sessionInfo?.authenticated) return;
    idleWatcherStarted = true;

    const idleTimeoutMinutes = Math.max(1, Number(sessionInfo.idle_timeout_minutes) || 30);
    const warningSeconds = Math.max(10, Number(sessionInfo.idle_warning_seconds) || 60);
    const idleLimitMs = idleTimeoutMinutes * 60 * 1000;
    const warnThresholdMs = Math.max(5000, idleLimitMs - warningSeconds * 1000);

    let lastActivityAt = Date.now();
    let lastEventAt = 0;
    let isWarnOpen = false;
    let timer = null;

    const onActivity = () => {
      const now = Date.now();
      if (now - lastEventAt < 1500) return;
      lastEventAt = now;
      if (!isWarnOpen) {
        lastActivityAt = now;
      }
    };

    ['mousemove', 'mousedown', 'keydown', 'touchstart', 'scroll', 'click'].forEach(evt => {
      window.addEventListener(evt, onActivity, { passive: true });
    });

    async function performIdleLogout() {
      try {
        sessionStorage.removeItem('actAs');
      } catch (_) {}
      try {
        const res = await fetch('/api/auth/sso/logout', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reason: 'idle_timeout' }),
        });
        const out = await res.json().catch(() => null);
        if (isSafeRedirectUri(out?.redirect_uri)) {
          window.location.href = out.redirect_uri;
          return;
        }
      } catch (_) {}
      window.location.href = '/?reason=idle_timeout';
    }

    function showOrUpdateWarningModal(remSeconds) {
      let modal = document.getElementById('apex-idle-warning-modal');
      if (!modal) {
        modal = document.createElement('div');
        modal.id = 'apex-idle-warning-modal';
        modal.className = 'apex-pwd-modal-overlay noprint';
        modal.innerHTML = `
          <div class="apex-pwd-modal-card">
            <h2 style="margin:0 0 8px;font-size:16px;color:#fcd34d">⏱️ แจ้งเตือนไม่มีการใช้งานระบบ (Idle Timeout)</h2>
            <p style="font-size:13px;color:#cbd5e1;line-height:1.55;margin:0 0 14px">
              คุณไม่มีการใช้งานระบบมาระยะหนึ่ง ระบบจะออกจากระบบอัตโนมัติเพื่อความปลอดภัยในอีก
              <strong id="apexIdleCountdown" style="color:#ff7b72;font-size:16px">${remSeconds}</strong> วินาที
            </p>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <button type="button" class="apex-login-submit" id="btnExtendIdleSession" style="flex:1;margin-top:0">✅ ขยายเวลาใช้งานต่อ</button>
              <button type="button" class="apex-sso-btn" id="btnLogoutNowIdle" style="flex:1">🚪 ออกจากระบบทันที</button>
            </div>
          </div>
        `;
        document.body.appendChild(modal);
        modal.querySelector('#btnExtendIdleSession')?.addEventListener('click', async () => {
          lastActivityAt = Date.now();
          isWarnOpen = false;
          modal.remove();
          await fetch('/api/auth/session/keepalive', { method: 'POST' }).catch(() => {});
        });
        modal.querySelector('#btnLogoutNowIdle')?.addEventListener('click', () => {
          if (timer) clearInterval(timer);
          modal.remove();
          performIdleLogout();
        });
      }
      const cdEl = modal.querySelector('#apexIdleCountdown');
      if (cdEl) cdEl.textContent = String(remSeconds);
    }

    timer = setInterval(() => {
      const elapsed = Date.now() - lastActivityAt;
      if (elapsed >= idleLimitMs) {
        clearInterval(timer);
        document.getElementById('apex-idle-warning-modal')?.remove();
        performIdleLogout();
      } else if (elapsed >= warnThresholdMs) {
        isWarnOpen = true;
        const rem = Math.max(0, Math.ceil((idleLimitMs - elapsed) / 1000));
        showOrUpdateWarningModal(rem);
      } else if (isWarnOpen) {
        isWarnOpen = false;
        document.getElementById('apex-idle-warning-modal')?.remove();
      }
    }, 1000);
  }

  // Group E: Read-Only In-App AI Copilot Floating Widget
  function initCopilotWidget() {
    if (document.getElementById('apex-copilot-fab')) return;
    const btn = document.createElement('button');
    btn.id = 'apex-copilot-fab';
    btn.type = 'button';
    btn.className = 'btn primary noprint';
    btn.style.cssText =
      'position:fixed;bottom:18px;right:18px;z-index:45;border-radius:999px;padding:10px 16px;box-shadow:0 6px 20px rgba(0,0,0,.18);font-weight:600;';
    btn.innerHTML = '🤖 AI วิเคราะห์โครงการ (Read-Only)';

    const box = document.createElement('div');
    box.id = 'apex-copilot-box';
    box.className = 'card noprint';
    box.hidden = true;
    box.style.cssText =
      'position:fixed;bottom:68px;right:18px;width:min(420px,calc(100vw - 32px));z-index:46;box-shadow:0 12px 32px rgba(0,0,0,.22);border:1px solid var(--accent);';
    box.innerHTML = `
      <div class="card-head" style="margin-bottom:8px">
        <div>
          <strong>🤖 APEX AI Copilot (Read-Only)</strong>
          <span class="sub">Zero-Mutation · Zero-Training · คัดกรอง PII อัตโนมัติ</span>
        </div>
        <button type="button" class="btn sm" id="apexCopilotClose">ปิด</button>
      </div>
      <div id="apexCopilotAnswer" style="background:var(--surface-2);padding:10px 12px;border-radius:8px;font-size:13px;white-space:pre-line;max-height:240px;overflow-y:auto;margin-bottom:8px">
        สวัสดีครับ! กดปุ่มถาม AI ด้านล่าง หรือพิมพ์คำถามเกี่ยวกับความคืบหน้าโครงการ ช่องเปิด และ NCR ได้เลยครับ
      </div>
      <form id="apexCopilotForm" class="row" style="flex-wrap:nowrap">
        <input type="text" id="apexCopilotInput" placeholder="เช่น สรุปความคืบหน้าทุกโครงการและ NCR ค้าง" value="สรุปภาพรวมความคืบหน้าโครงการและ NCR ค้าง" style="flex:1;min-width:0">
        <button type="submit" class="btn primary sm">ถาม AI</button>
      </form>
    `;

    document.body.appendChild(btn);
    document.body.appendChild(box);

    btn.addEventListener('click', () => {
      copilotOpen = !copilotOpen;
      box.hidden = !copilotOpen;
    });
    box.querySelector('#apexCopilotClose')?.addEventListener('click', () => {
      copilotOpen = false;
      box.hidden = true;
    });
    box.querySelector('#apexCopilotForm')?.addEventListener('submit', async e => {
      e.preventDefault();
      const input = box.querySelector('#apexCopilotInput');
      const ans = box.querySelector('#apexCopilotAnswer');
      const q = input.value.trim();
      if (!q) return;
      ans.textContent = 'กำลังวิเคราะห์ข้อมูลภายใต้สิทธิ์ RBAC ของคุณ...';
      try {
        const headers = { 'Content-Type': 'application/json' };
        const actAs = sessionStorage.getItem('actAs');
        if (actAs) headers['X-Act-As-User'] = actAs;
        const res = await fetch('/api/v1/ai/copilot/query', {
          method: 'POST',
          headers,
          body: JSON.stringify({ question: q })
        });
        const out = await res.json();
        ans.textContent = out.answer || out.message || 'ไม่สามารถประมวลผลคำตอบได้';
      } catch (err) {
        ans.textContent = 'เกิดข้อผิดพลาดในการเชื่อมต่อ AI Copilot';
      }
    });

    syncCopilotButtonVisibility();
  }

  async function syncCopilotButtonVisibility() {
    try {
      const res = await fetch('/api/v1/ai/copilot/status');
      if (res.ok) {
        const st = await res.json();
        const btn = document.getElementById('apex-copilot-fab');
        const box = document.getElementById('apex-copilot-box');
        if (btn) btn.hidden = !st.enabled;
        if (!st.enabled && box) box.hidden = true;
      }
    } catch (_) {}
  }

  function initExternalUserDeleteControls() {
    if (!isStrictAdminUser(sessionInfo?.user)) return;
    const container = document.getElementById('v-users');
    if (!container || container.dataset.apexExtDelInit === '1') return;
    container.dataset.apexExtDelInit = '1';

    function injectExternalDeleteButtons() {
      const extTabActive = Boolean(container.querySelector('[data-ukind="external"][aria-pressed="true"]'));
      if (!extTabActive) return;
      container.querySelectorAll('table tbody tr').forEach(tr => {
        const editBtn = tr.querySelector('[data-uopen]');
        if (!editBtn) return;
        const uid = editBtn.getAttribute('data-uopen');
        if (!uid || uid === 'new' || isPrimaryAdmin(uid)) return;
        const actionCell = editBtn.closest('td');
        if (!actionCell || actionCell.querySelector('[data-udel-ext]')) return;
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn sm danger';
        delBtn.setAttribute('data-udel-ext', uid);
        delBtn.title = 'ลบบัญชีภายนอก (เฉพาะบัญชีที่ไม่ Active กับโครงการแล้ว · เก็บประวัติธุรกรรมไว้เป็นหลักฐานทั้งหมด)';
        delBtn.textContent = '🗑️ ลบ';
        actionCell.appendChild(delBtn);
      });
    }

    const obs = new MutationObserver(() => injectExternalDeleteButtons());
    obs.observe(container, { childList: true, subtree: true });
    injectExternalDeleteButtons();

    container.addEventListener('click', async e => {
      const delBtn = e.target.closest('[data-udel-ext]');
      if (!delBtn) return;
      const uid = delBtn.getAttribute('data-udel-ext');
      if (!uid) return;
      const ok = window.confirm(
        `ยืนยันลบบัญชีผู้ใช้งานภายนอก "${uid}" ใช่หรือไม่?\n\n` +
        `• ระบบจะอนุญาตให้ลบเฉพาะบัญชีที่ไม่ Active กับโครงการที่กำลังดำเนินการแล้วเท่านั้น\n` +
        `• ประวัติธุรกรรมและ Audit Log เดิมทั้งหมดของบัญชีนี้จะยังคงถูกเก็บไว้เป็นหลักฐานในระบบครบถ้วน`
      );
      if (!ok) return;
      delBtn.disabled = true;
      try {
        const res = await fetch(`/api/v1/users/${encodeURIComponent(uid)}`, { method: 'DELETE' });
        const out = await res.json().catch(() => ({}));
        if (!res.ok) {
          const msg = out.message || 'ไม่สามารถลบบัญชีภายนอกได้';
          if (typeof window.toast === 'function') window.toast(msg);
          else window.alert(msg);
          return;
        }
        const msg = out.message || 'ลบบัญชีภายนอกเรียบร้อยแล้ว (เก็บประวัติธุรกรรมไว้เป็นหลักฐานครบถ้วน)';
        if (typeof window.toast === 'function') window.toast(msg);
        else window.alert(msg);
        if (typeof window.__APEX_REFRESH_COLLECTION__ === 'function') {
          await window.__APEX_REFRESH_COLLECTION__('users');
        } else {
          window.location.reload();
        }
      } catch (_) {
        const msg = 'เกิดข้อผิดพลาดในการเชื่อมต่อเซิร์ฟเวอร์';
        if (typeof window.toast === 'function') window.toast(msg);
        else window.alert(msg);
      } finally {
        delBtn.disabled = false;
      }
    });
  }

  window.addEventListener('DOMContentLoaded', async () => {
    const searchParams = new URLSearchParams(window.location.search || '');
    if (
      searchParams.has('code') &&
      searchParams.has('state') &&
      !window.location.pathname.startsWith('/api/auth/sso/callback')
    ) {
      window.location.replace('/api/auth/sso/callback' + window.location.search);
      return;
    }
    injectSecurityStyles();
    await fetchSessionInfo();
    renderLoginOverlay();
    injectSidebarAndTopBar();
    initExternalUserDeleteControls();
    initCopilotWidget();
    initIdleTimeoutWatcher();
    const urlParams = new URLSearchParams(window.location.search || '');
    if (!sessionInfo?.authenticated && urlParams.has('register_token')) {
      renderFirstTimeRegistrationModal({
        username: urlParams.get('username') || '',
        token: urlParams.get('register_token') || '',
        notice: 'กรุณาตั้งรหัสผ่านใหม่เพื่อยืนยันตัวตนและเปิดใช้งานบัญชีครั้งแรก'
      });
    }
    if (
      sessionInfo?.authenticated &&
      sessionInfo?.user?.must_change_password &&
      sessionInfo?.user?.use_ad_auth === false
    ) {
      renderForcedPasswordChangeModal(
        sessionInfo.user,
        0,
        () => window.location.reload(),
        { forced: true }
      );
    }
  });
})();
