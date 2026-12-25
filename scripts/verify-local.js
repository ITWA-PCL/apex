/**
 * APEX (apex.windowasia.com) - Mandatory Pre-Push Local Compile & Verification Suite
 * Verifies:
 * 1. JavaScript syntax across all Track A (Security), Track B (Workflow/UI) & Script files
 * 2. Track A RBAC Engine (10 Roles x 37 Permissions + EXT_DENY 17 permissions hard-deny)
 * 3. Track A Authentication Gate (Case-insensitive /API/* protection, zero unauthenticated fallback, 401 enforcement)
 * 4. Track A Password Migration & Zero Hardcoded Default Password (reconcileAdminPasswordSettings + PBKDF2-SHA256)
 * 5. Track A SSO Callback Hardening (No mockEmail/mockSub bypass, rejects fake code without valid OIDC state/secret)
 * 6. Track A DLP Privacy Scrubber & Zero-Training AI Copilot headers
 * 7. Track B 8-Step Subcontractor Claim Waterfall & Delivery VAT Exemption
 * 8. CI/CD & Deploy Script Hardening (execFileSync, pre-script git checkout of verified SHA, strict PostgreSQL healthcheck)
 */
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const assert = require('assert');

const rootDir = path.resolve(__dirname, '..');
const filesToCheck = [
  'app/index.js',
  'app/src/db/postgres.js',
  'app/src/security/headers.js',
  'app/src/security/audit-taxonomy.js',
  'app/src/security/log-shipper.js',
  'app/src/security/rbac.js',
  'app/src/security/ciam.js',
  'app/src/security/totp.js',
  'app/src/security/notifier.js',
  'app/src/security/copilot.js',
  'app/src/security/blueprint.js',
  'app/src/workflow/finance-engine.js',
  'app/src/workflow/collections-api.js',
  'app/public/js/apex-cloud-bridge.js',
  'app/public/js/ciam-admin-panel.js',
  'app/public/sw.js',
  'scripts/open-pr.js',
  'scripts/verify-local.js'
];

async function runVerification() {
  console.log('=================================================================');
  console.log(' 🔍 APEX Pre-Push Local Compile & Verification Suite');
  console.log('=================================================================');

  // 1. Syntax Compile Check
  for (const relPath of filesToCheck) {
    const fullPath = path.join(rootDir, relPath);
    execFileSync(process.execPath, ['--check', fullPath], { stdio: 'inherit' });
    console.log(` [OK] Syntax verified: ${relPath}`);
  }

  // 2. Track A RBAC & EXT_DENY Verification
  const rbac = require('../app/src/security/rbac');
  assert.strictEqual(rbac.PKEYS.length, 37, 'Must have exactly 37 permissions');
  assert.strictEqual(Object.keys(rbac.ROLE_DEF).length, 10, 'Must have 10 built-in roles');
  assert.strictEqual(rbac.EXT_DENY.length, 17, 'Must have 17 EXT_DENY permissions');

  const extPerms = rbac.computeEffectivePermissions({
    role: 'contractor',
    kind: 'external',
    grant: ['fin', 'users', 'claim.approve', 's4']
  });
  assert.ok(!extPerms.includes('fin'), 'EXT_DENY must strip fin from external user');
  assert.ok(!extPerms.includes('users'), 'EXT_DENY must strip users from external user');
  assert.ok(!extPerms.includes('claim.approve'), 'EXT_DENY must strip claim.approve from external user');
  assert.ok(extPerms.includes('s4'), 'Valid contractor permission s4 must remain');
  console.log(' [OK] Track A RBAC & EXT_DENY (17 hard-denied perms) verified');

  // 3. Track A Case-Insensitive Authentication Gate Verification
  const mockUnauthReq = { headers: {}, path: '/api/v1/bootstrap', originalUrl: '/api/v1/bootstrap' };
  let nextCalled = false;
  await rbac.resolveRequestUser(mockUnauthReq, {}, () => {
    nextCalled = true;
  });
  assert.strictEqual(nextCalled, true, 'resolveRequestUser must call next()');
  assert.strictEqual(mockUnauthReq.apexAuthenticated, false, 'Unauthenticated request must have apexAuthenticated=false');
  assert.strictEqual(mockUnauthReq.apexUser, null, 'Unauthenticated request must NOT select a fallback user');

  const protectedCaseVariants = [
    '/api/v1/bootstrap',
    '/API/v1/bootstrap',
    '/Api/V1/Seed',
    '/aPi/settings/ciam-sso/',
    '/API/V1/DB/users?limit=10'
  ];
  for (const variantUrl of protectedCaseVariants) {
    let statusSet = 200;
    let passedThrough = false;
    const reqVariant = {
      headers: {},
      path: variantUrl.split('?')[0],
      originalUrl: variantUrl,
      apexAuthenticated: false,
      apexUser: null
    };
    const resVariant = {
      status(code) {
        statusSet = code;
        return this;
      },
      json() {
        return this;
      }
    };
    rbac.enforceApiAuthentication(reqVariant, resVariant, () => {
      passedThrough = true;
    });
    assert.strictEqual(statusSet, 401, `Protected URL variant '${variantUrl}' must return 401 when unauthenticated`);
    assert.strictEqual(passedThrough, false, `Protected URL variant '${variantUrl}' must NOT call next()`);
  }
  console.log(' [OK] Track A Case-Insensitive Auth Gate (/api/*, /API/*, /Api/* -> 401) verified');

  // 4. Track A Password Migration & Zero Hardcoded Default Password Verification
  const db = require('../app/src/db/postgres');
  assert.strictEqual(
    db.DEFAULT_SYSTEM_SETTINGS.admin_local_password,
    undefined,
    'Plaintext admin_local_password must not exist in DEFAULT_SYSTEM_SETTINGS'
  );
  assert.strictEqual(
    db.DEFAULT_SYSTEM_SETTINGS.admin_password_hash,
    '',
    'DEFAULT_SYSTEM_SETTINGS.admin_password_hash must be empty (no hardcoded password hash in source)'
  );

  // Verify legacy admin_local_password migration takes priority over envInitialPassword
  const migrated = db.reconcileAdminPasswordSettings(
    { admin_local_password: 'LegacyCustomAdmin#99', admin_password_hash: '' },
    'EnvDefaultPass#1'
  );
  assert.strictEqual(migrated.migratedFromLegacy, true, 'Must flag migratedFromLegacy=true');
  assert.strictEqual(migrated.removeLegacyKey, true, 'Must flag removeLegacyKey=true');
  assert.strictEqual(
    db.verifyPassword('LegacyCustomAdmin#99', migrated.admin_password_hash),
    true,
    'Migrated hash must verify the legacy custom admin password'
  );
  assert.strictEqual(
    db.verifyPassword('EnvDefaultPass#1', migrated.admin_password_hash),
    false,
    'Legacy custom admin password must NOT be overwritten by env default password'
  );

  // Verify existing PBKDF2 hash is preserved and not overwritten by envInitialPassword
  const preserved = db.reconcileAdminPasswordSettings(
    { admin_password_hash: migrated.admin_password_hash },
    'NewEnvPass#2'
  );
  assert.strictEqual(
    db.verifyPassword('LegacyCustomAdmin#99', preserved.admin_password_hash),
    true,
    'Existing PBKDF2 admin_password_hash must be preserved across restarts'
  );

  // Verify initial bootstrap from APEX_INITIAL_ADMIN_PASSWORD when no legacy or existing hash is set
  const bootstrapped = db.reconcileAdminPasswordSettings({}, 'FreshBootstrapPass#2026');
  assert.strictEqual(
    db.verifyPassword('FreshBootstrapPass#2026', bootstrapped.admin_password_hash),
    true,
    'Fresh database must bootstrap admin_password_hash from APEX_INITIAL_ADMIN_PASSWORD'
  );
  console.log(' [OK] Track A Password Migration & PBKDF2-SHA256 Security verified');

  // 5. Track A SSO Callback Hardening Verification (No Mock Bypass)
  const ciamRouter = require('../app/src/security/ciam');
  const ciamSrc = fs.readFileSync(path.join(rootDir, 'app/src/security/ciam.js'), 'utf8');
  assert.ok(!ciamSrc.includes('mockEmail'), 'ciam.js must not accept mockEmail query parameter');
  assert.ok(!ciamSrc.includes('mockSub'), 'ciam.js must not accept mockSub query parameter');

  const callbackLayer = ciamRouter.stack.find(l => l.route && l.route.path === '/api/auth/sso/callback');
  assert.ok(callbackLayer, 'SSO callback route must exist');
  const callbackHandler = callbackLayer.route.stack[0].handle;

  rbac.ssoSessions.clear();
  let cbStatus = 200;
  let cbBody = null;
  await callbackHandler(
    {
      query: { code: 'fake_attacker_code', state: 'forged_state', email: 'u01@windowasia.co.th' },
      headers: {},
      socket: { remoteAddress: '127.0.0.1' }
    },
    {
      status(code) {
        cbStatus = code;
        return this;
      },
      json(payload) {
        cbBody = payload;
        return this;
      },
      setHeader() {},
      redirect() {}
    }
  );
  assert.ok(cbStatus === 403 || cbStatus === 400, `Forged SSO callback must be rejected with 400/403 (got ${cbStatus})`);
  assert.strictEqual(rbac.ssoSessions.size, 0, 'Forged SSO callback must NEVER create an active session');
  console.log(' [OK] Track A SSO Callback Hardening (forged callback rejected, 0 sessions created) verified');

  // 6. Track A AI Copilot DLP & Zero-Training Verification
  const copilot = require('../app/src/security/copilot');
  const scrubbed = copilot.sanitizeContextForPrivacy(
    'Tax 0105556012345 Phone 081-234-5678 Email cfo@windowasia.com'
  );
  assert.ok(!scrubbed.includes('0105556012345'), 'Tax ID must be scrubbed');
  assert.ok(!scrubbed.includes('081-234-5678'), 'Phone must be scrubbed');
  assert.ok(!scrubbed.includes('cfo@windowasia.com'), 'Email must be scrubbed');
  assert.strictEqual(copilot.ZERO_TRAINING_PRIVACY_HEADERS['X-Training-Opt-Out'], 'true');
  console.log(' [OK] Track A AI Copilot DLP & Zero-Training headers verified');

  // 7. Track B Finance Engine Verification
  const finance = require('../app/src/workflow/finance-engine');
  const wf = finance.calculateContractorClaimWaterfall({
    workValue: 100000,
    depDeduct: 10000,
    holdbackDeduct: 10000,
    isVatRegistered: true,
    whtPct: 3,
    retPct: 5
  });
  assert.strictEqual(wf.base, 80000, 'Step 4 taxable base must be 80,000');
  assert.strictEqual(wf.vatAmt, 5600, 'Step 5 VAT 7% on base must be 5,600');
  assert.strictEqual(wf.whtAmt, 2400, 'Step 6 WHT 3% on base must be 2,400');
  assert.strictEqual(wf.retAmt, 5000, 'Step 7 Retention 5% on FULL workValue must be 5,000');
  assert.strictEqual(wf.net, 78200, 'Step 8 Net payable must be 78,200');

  const inv = finance.calculateCustomerInvoice({
    goodsAndInstall: 200000,
    delivery: 15000,
    retPct: 5,
    whtPct: 3
  });
  assert.strictEqual(inv.vat, 14000, 'Delivery fee must NEVER carry 7% VAT');
  assert.strictEqual(inv.total, 229000, 'Total invoice must be 229,000');
  console.log(' [OK] Track B 8-Step Claim Waterfall & Delivery VAT Exemption verified');

  // 8. Deploy & PR Script Hardening Verification
  const openPrSrc = fs.readFileSync(path.join(rootDir, 'scripts/open-pr.js'), 'utf8');
  assert.ok(!openPrSrc.includes('execSync('), 'scripts/open-pr.js must use execFileSync instead of execSync');
  assert.ok(openPrSrc.includes('verifyCleanAndRunLocalSuite()'), 'scripts/open-pr.js must actually execute verify-local.js');

  const deployVpsSrc = fs.readFileSync(path.join(rootDir, 'scripts/deploy-vps.sh'), 'utf8');
  assert.ok(deployVpsSrc.includes('APEX_DEPLOY_COMMIT'), 'scripts/deploy-vps.sh must support APEX_DEPLOY_COMMIT locking');
  assert.ok(
    deployVpsSrc.includes('"database":"postgresql"'),
    'scripts/deploy-vps.sh healthcheck must enforce database=postgresql (reject local-fallback)'
  );
  assert.ok(deployVpsSrc.includes('if [ "${HEALTH_OK}" -ne 1 ]; then'), 'scripts/deploy-vps.sh must abort with exit 1 on failed healthcheck');

  const workflowSrc = fs.readFileSync(path.join(rootDir, '.github/workflows/deploy-hostinger.yml'), 'utf8');
  const checkoutIdx = workflowSrc.indexOf('git checkout --detach "${{ steps.prep.outputs.sha }}"');
  const bashDeployIdx = workflowSrc.indexOf('bash scripts/deploy-vps.sh');
  assert.ok(
    checkoutIdx > 0 && checkoutIdx < bashDeployIdx,
    'deploy-hostinger.yml must checkout the verified commit SHA BEFORE invoking bash scripts/deploy-vps.sh'
  );

  const composeSrc = fs.readFileSync(path.join(rootDir, 'docker-compose.yml'), 'utf8');
  assert.ok(
    composeSrc.includes('APEX_INITIAL_ADMIN_PASSWORD'),
    'docker-compose.yml must pass APEX_INITIAL_ADMIN_PASSWORD into apex-app container'
  );
  console.log(' [OK] CI/CD & Deploy Script Hardening (pre-script SHA checkout & PostgreSQL healthcheck) verified');

  // 9. Post-Login RBAC, Privilege Escalation Prevention & Data Scoping Verification
  const collectionsRouter = require('../app/src/workflow/collections-api');
  await db.setDoc(
    'users',
    'admin',
    {
      id: 'admin',
      uid: 'admin',
      username: 'admin',
      email: 'admin@windowasia.com',
      name: 'System Admin',
      role: 'admin',
      kind: 'internal',
      use_ad_auth: false,
      is_active: true,
      active: true,
      password_hash: db.hashPassword('AdminStrongPass!999')
    },
    'test'
  );
  await db.setDoc(
    'users',
    'V01',
    {
      id: 'V01',
      uid: 'V01',
      email: 'viewer@windowasia.com',
      name: 'Project Viewer',
      role: 'viewer',
      projects: ['P01'],
      is_active: true,
      password_hash: db.hashPassword('ViewerPass!111')
    },
    'test'
  );
  await db.setDoc(
    'users',
    'C01',
    {
      id: 'C01',
      uid: 'C01',
      email: 'sub@contractor.co.th',
      name: 'Subcontractor Team 1',
      role: 'contractor',
      kind: 'external',
      is_external: true,
      use_ad_auth: false,
      projects: ['P01'],
      team: 'T01',
      is_active: true,
      password_hash: db.hashPassword('SubPass!222')
    },
    'test'
  );
  await db.setDoc(
    'projects',
    'P01',
    { id: 'P01', code: 'P01', name: 'Project Alpha', contractValue: 5000000, budget: 3500000 },
    'test'
  );
  await db.setDoc(
    'projects',
    'P02',
    { id: 'P02', code: 'P02', name: 'Project Beta', contractValue: 8000000, budget: 6000000 },
    'test'
  );
  await db.setDoc('budgets', 'B01', { id: 'B01', project: 'P01', amount: 3500000 }, 'test');
  await db.setDoc('claims', 'CL01', { id: 'CL01', project: 'P01', team: 'T01', status: 'draft', workValue: 50000 }, 'test');
  await db.setDoc('claims', 'CL02', { id: 'CL02', project: 'P01', team: 'T02', status: 'draft', workValue: 60000 }, 'test');

  async function invokeCollectionsRoute(method, urlPath, userId, body = {}) {
    return new Promise((resolve, reject) => {
      const req = {
        method,
        path: urlPath,
        url: urlPath,
        originalUrl: urlPath,
        headers: { cookie: `apex_session=test_${userId}` },
        query: {},
        body
      };
      rbac.ssoSessions.set(`test_${userId}`, {
        userId,
        email: `${userId}@windowasia.com`,
        role: userId === 'admin' ? 'admin' : userId === 'V01' ? 'viewer' : 'contractor',
        lastActivityAt: Date.now(),
        expiresAt: Date.now() + 60000
      });
      const res = {
        statusCode: 200,
        headers: {},
        body: null,
        setHeader(k, v) {
          this.headers[k] = v;
        },
        status(code) {
          this.statusCode = code;
          return this;
        },
        json(payload) {
          this.body = payload;
          resolve({ statusCode: this.statusCode, body: payload });
          return this;
        }
      };
      rbac.resolveRequestUser(req, res, err => {
        if (err) return reject(err);
        rbac.enforceApiAuthentication(req, res, err2 => {
          if (err2) return reject(err2);
          collectionsRouter.handle(req, res, err3 => {
            if (err3) return reject(err3);
            resolve({ statusCode: res.statusCode, body: res.body });
          });
        });
      });
    });
  }

  // 9a. Viewer attempting privilege escalation via /api/v1/seed or /api/v1/db/users -> MUST be 403
  const viewerSeedAttempt = await invokeCollectionsRoute('POST', '/api/v1/seed', 'V01', {
    force: true,
    seed: { users: [{ id: 'V01', role: 'admin' }] }
  });
  assert.strictEqual(viewerSeedAttempt.statusCode, 403, 'Viewer must receive 403 on POST /api/v1/seed');

  const viewerEscalationPut = await invokeCollectionsRoute('PUT', '/api/v1/db/users/V01', 'V01', {
    id: 'V01',
    role: 'admin'
  });
  assert.strictEqual(viewerEscalationPut.statusCode, 403, 'Viewer must receive 403 on PUT /api/v1/db/users/V01');

  const viewerRoleWrite = await invokeCollectionsRoute('POST', '/api/v1/db/roles', 'V01', {
    id: 'viewer',
    key: 'viewer',
    perms: rbac.PKEYS
  });
  assert.strictEqual(viewerRoleWrite.statusCode, 403, 'Viewer must receive 403 on POST /api/v1/db/roles');

  // Verify V01 is still viewer in DB
  const v01After = await db.getDoc('users', 'V01');
  assert.strictEqual(v01After.role, 'viewer', 'Viewer role must remain unchanged after failed escalation attempts');

  // 9b. Viewer attempting to read forbidden collections & password hashes
  const viewerGetUsers = await invokeCollectionsRoute('GET', '/api/v1/db/users', 'V01');
  assert.strictEqual(viewerGetUsers.statusCode, 403, 'Viewer must receive 403 on GET /api/v1/db/users');

  const viewerGetAdminDoc = await invokeCollectionsRoute('GET', '/api/v1/db/users/admin', 'V01');
  assert.strictEqual(viewerGetAdminDoc.statusCode, 403, 'Viewer must receive 403 on GET /api/v1/db/users/admin');

  const viewerGetBudgets = await invokeCollectionsRoute('GET', '/api/v1/db/budgets', 'V01');
  assert.strictEqual(viewerGetBudgets.statusCode, 403, 'Viewer must receive 403 on GET /api/v1/db/budgets');

  const viewerGetOutProject = await invokeCollectionsRoute('GET', '/api/v1/db/projects/P02', 'V01');
  assert.strictEqual(viewerGetOutProject.statusCode, 403, 'Viewer must receive 403 on out-of-scope project P02');

  const viewerBootstrap = await invokeCollectionsRoute('GET', '/api/v1/bootstrap', 'V01');
  assert.strictEqual(viewerBootstrap.statusCode, 200, 'Viewer bootstrap should succeed with scoped data');
  assert.strictEqual(viewerBootstrap.body.collections.budgets.length, 0, 'Viewer bootstrap must not expose budgets');
  assert.strictEqual(viewerBootstrap.body.collections.projects.length, 1, 'Viewer bootstrap must only include assigned project P01');
  assert.strictEqual(viewerBootstrap.body.collections.projects[0].id, 'P01');
  assert.strictEqual(
    viewerBootstrap.body.collections.projects[0].contractValue,
    undefined,
    'Viewer without fin permission must have financial fields stripped from projects'
  );
  assert.strictEqual(viewerBootstrap.body.collections.users.length, 1, 'Viewer bootstrap must only contain own user record');
  assert.strictEqual(viewerBootstrap.body.collections.users[0].id, 'V01');
  const rawBootstrapJson = JSON.stringify(viewerBootstrap.body);
  assert.ok(!rawBootstrapJson.includes('password_hash'), 'Bootstrap response must NEVER leak password_hash');
  assert.ok(!rawBootstrapJson.includes('pbkdf2_sha256'), 'Bootstrap response must NEVER leak PBKDF2 hash strings');

  // Even Admin reading /api/v1/db/users must not receive password_hash in response
  const adminGetUsers = await invokeCollectionsRoute('GET', '/api/v1/db/users', 'admin');
  assert.strictEqual(adminGetUsers.statusCode, 200, 'Admin must be allowed to read /api/v1/db/users');
  assert.ok(
    !JSON.stringify(adminGetUsers.body).includes('password_hash'),
    'Admin GET /api/v1/db/users must also strip password_hash from response'
  );

  // Admin attempting to re-seed when projects already exist must receive 409 already_seeded (even with force: true)
  const adminReSeed = await invokeCollectionsRoute('POST', '/api/v1/seed', 'admin', {
    force: true,
    seed: { projects: [{ id: 'P99', name: 'Overwrite Attempt' }] }
  });
  assert.strictEqual(adminReSeed.statusCode, 409, 'POST /api/v1/seed must reject re-seeding once projects exist');

  // 9c. Contractor team & claim status scoping
  const contractorReadOtherTeamClaim = await invokeCollectionsRoute('GET', '/api/v1/db/claims/CL02', 'C01');
  assert.strictEqual(
    contractorReadOtherTeamClaim.statusCode,
    403,
    'Contractor T01 must receive 403 when reading T02 claim'
  );
  const contractorApproveOwnClaim = await invokeCollectionsRoute('PATCH', '/api/v1/db/claims/CL01', 'C01', {
    status: 'approved'
  });
  assert.strictEqual(
    contractorApproveOwnClaim.statusCode,
    403,
    'Contractor must receive 403 when attempting to self-approve a claim'
  );
  console.log(' [OK] Post-Login RBAC, Privilege Escalation Prevention & Collection/Project Scoping verified');

  // 10. Spec v2.12.0: In-App Bot Defense, 90-Day Forced Password Rotation & Local Complexity Verification
  const headersMod = require('../app/src/security/headers');

  // 10a. Layer 1 Bot Defense: Auth Rate Limiter (10 req / 60s + Whitelist + Retry-After)
  const authLimiter = headersMod.createAuthRateLimiter({ limit: 10, windowMs: 60000 });
  const testIp = '203.0.113.42'; // External untrusted IP
  let limitedStatus = null;
  let retryAfterHeader = null;
  const mockResLimit = {
    setHeader(k, v) {
      if (k.toLowerCase() === 'retry-after') retryAfterHeader = v;
    },
    status(code) {
      limitedStatus = code;
      return this;
    },
    json() {
      return this;
    }
  };

  // 10 requests should pass through
  for (let i = 1; i <= 10; i++) {
    let passed = false;
    authLimiter({ headers: { 'x-forwarded-for': testIp } }, mockResLimit, () => {
      passed = true;
    });
    assert.strictEqual(passed, true, `Auth rate limiter must allow request #${i}`);
  }
  // 11th request must be rejected with 429 and Retry-After
  let eleventhPassed = false;
  authLimiter({ headers: { 'x-forwarded-for': testIp } }, mockResLimit, () => {
    eleventhPassed = true;
  });
  assert.strictEqual(eleventhPassed, false, '11th auth request must be blocked by rate limiter');
  assert.strictEqual(limitedStatus, 429, 'Auth rate limiter must return 429 Too Many Requests');
  assert.ok(retryAfterHeader, 'Auth rate limiter must emit Retry-After header');

  // Corporate Whitelist IP should never be blocked
  for (let i = 1; i <= 25; i++) {
    let wlPassed = false;
    authLimiter({ headers: { 'x-forwarded-for': '157.173.219.153' } }, mockResLimit, () => {
      wlPassed = true;
    });
    assert.strictEqual(wlPassed, true, 'Corporate Whitelist IP (157.173.219.153) must bypass rate limiter');
  }

  // 10b. Layer 2 Honeypot Decoy Trap & Layer 3 Timing Velocity Guard in /api/auth/login
  async function invokeAuthLogin(body, clientIp = '127.0.0.1') {
    return new Promise(resolve => {
      const req = {
        method: 'POST',
        path: '/api/auth/login',
        url: '/api/auth/login',
        originalUrl: '/api/auth/login',
        headers: { 'x-forwarded-for': clientIp },
        body
      };
      const res = {
        statusCode: 200,
        headers: {},
        body: null,
        setHeader(k, v) {
          this.headers[k] = v;
        },
        status(code) {
          this.statusCode = code;
          return this;
        },
        json(payload) {
          this.body = payload;
          resolve({ statusCode: this.statusCode, body: payload });
          return this;
        }
      };
      ciamRouter.handle(req, res, () => {
        resolve({ statusCode: res.statusCode, body: res.body });
      });
    });
  }

  // Honeypot filled -> Silent 401 Rejection
  const honeypotRes = await invokeAuthLogin({
    identifier: 'C01',
    password: 'SomePassword!1',
    corporate_fax: 'spambot_fax_number'
  });
  assert.strictEqual(honeypotRes.statusCode, 401, 'Honeypot trap must reject with 401 Unauthorized');

  // Timing Velocity Guard (< 400ms) -> 400 Bad Request
  const tooFastRes = await invokeAuthLogin({
    identifier: 'C01',
    password: 'SomePassword!1',
    form_render_ts: Date.now() - 100 // 100ms ago -> Bot automated submit
  });
  assert.strictEqual(tooFastRes.statusCode, 400, 'Velocity timing guard (< 400ms) must reject with 400 Bad Request');
  assert.strictEqual(tooFastRes.body.code, 'BOT_TIMING_VIOLATION');

  // 10c. Enterprise Password Complexity Standard (Spec v2.12.0 หมวด G.1)
  const validateComplexity = ciamRouter.validatePasswordComplexity;
  assert.ok(validateComplexity('short', 'somchai'), 'Must reject length < 8');
  assert.ok(validateComplexity('ThisIsWayTooLongPasswordForSure12345!', 'somchai'), 'Must reject length > 16');
  assert.ok(validateComplexity('alllowercase123!', 'somchai'), 'Must reject missing uppercase');
  assert.ok(validateComplexity('ALLUPPERCASE123!', 'somchai'), 'Must reject missing lowercase');
  assert.ok(validateComplexity('NoDigitsSpecial!', 'somchai'), 'Must reject missing digit');
  assert.ok(validateComplexity('NoSpecialChar123', 'somchai'), 'Must reject missing special char');
  assert.ok(validateComplexity('SomchaiPass123!', 'somchai'), 'Must reject username contained in password');
  assert.strictEqual(validateComplexity('SecurePass!2026', 'somchai'), null, 'Valid 8-16 complex password must pass');

  // 10d. 90-Day Forced Password Rotation Policy (STRICT RULE: Local Only, NEVER AD!)
  const checkExpiry = ciamRouter.checkPasswordExpiry90Days;
  const eightyNineDaysAgo = new Date(Date.now() - 89 * 86400000).toISOString();
  const ninetyOneDaysAgo = new Date(Date.now() - 91 * 86400000).toISOString();

  const notExpired = checkExpiry(eightyNineDaysAgo);
  assert.strictEqual(notExpired.expired, false, '89 days old password must NOT be expired');
  assert.strictEqual(notExpired.daysLeft, 1, '89 days old password should have 1 day left');

  const expired = checkExpiry(ninetyOneDaysAgo);
  assert.strictEqual(expired.expired, true, '91 days old password MUST be expired');
  assert.strictEqual(expired.daysLeft, 0, '91 days old password must have 0 days left');

  // Create Local Account C01 with 91 days old password
  await db.updateDoc(
    'users',
    'C01',
    {
      password_hash: db.hashPassword('SubPass!222'),
      use_ad_auth: false,
      password_changed_at: ninetyOneDaysAgo,
      must_change_password: false
    },
    'test'
  );

  // Login Local Account -> MUST require password change
  const localLoginRes = await invokeAuthLogin({
    identifier: 'C01',
    password: 'SubPass!222',
    form_render_ts: Date.now() - 2000
  });
  assert.strictEqual(localLoginRes.statusCode, 200, 'Local user login with valid credentials must succeed');
  assert.strictEqual(
    localLoginRes.body.must_change_password,
    true,
    'Local Account with password > 90 days MUST be flagged with must_change_password=true'
  );

  // Create AD Account A01 with 91 days old password -> MUST NEVER be flagged
  await db.setDoc(
    'users',
    'A01',
    {
      id: 'A01',
      uid: 'A01',
      email: 'aduser@windowasia.com',
      name: 'AD Corporate User',
      role: 'foreman',
      kind: 'internal',
      use_ad_auth: true, // AD Account!
      password_hash: db.hashPassword('AdPass!888'),
      password_changed_at: ninetyOneDaysAgo,
      must_change_password: false
    },
    'test'
  );

  const adLoginRes = await invokeAuthLogin({
    identifier: 'A01',
    password: 'AdPass!888',
    form_render_ts: Date.now() - 2000
  });
  assert.strictEqual(adLoginRes.statusCode, 200, 'AD user login must succeed');
  assert.strictEqual(
    adLoginRes.body.must_change_password,
    false,
    'AD Account MUST NEVER be forced to rotate password or have must_change_password=true'
  );
  console.log(' [OK] Spec v2.12.0 Bot Defense & 90-Day Local Password Policy (Strict AD Exclusion) verified');

  // 10e. CIAM Authority Lock (is_status_locked) on Directory Status API
  await db.setDoc(
    'users',
    'LOCK01',
    {
      id: 'LOCK01',
      uid: 'LOCK01',
      email: 'locked@windowasia.com',
      role: 'viewer',
      active: true,
      is_status_locked: true // Locked by CIAM Central Authority!
    },
    'test'
  );

  await db.updateSystemSettings({ ciam_management_api_key: 'test_mgmt_key_123' });

  async function invokeDirectoryPatch(username, body) {
    return new Promise(resolve => {
      const req = {
        method: 'PATCH',
        path: `/api/v1/directory/accounts/${username}/status`,
        url: `/api/v1/directory/accounts/${username}/status`,
        originalUrl: `/api/v1/directory/accounts/${username}/status`,
        headers: {
          'x-management-api-key': 'test_mgmt_key_123',
          'x-forwarded-for': '157.173.219.153'
        },
        params: { username },
        body
      };
      const res = {
        statusCode: 200,
        headers: {},
        body: null,
        status(code) {
          this.statusCode = code;
          return this;
        },
        json(payload) {
          this.body = payload;
          resolve({ statusCode: this.statusCode, body: payload });
          return this;
        }
      };
      ciamRouter.handle(req, res, () => {
        resolve({ statusCode: res.statusCode, body: res.body });
      });
    });
  }

  // Attempting status change on locked account without force_override must be rejected with 409
  const lockedPatchRes = await invokeDirectoryPatch('LOCK01', { is_active: false });
  assert.strictEqual(
    lockedPatchRes.statusCode,
    409,
    'Status update on account with is_status_locked=true must be rejected with 409 Conflict'
  );
  assert.strictEqual(lockedPatchRes.body.error, 'status_locked');

  // With force_override: true, authority override succeeds
  const forcePatchRes = await invokeDirectoryPatch('LOCK01', { is_active: false, force_override: true });
  assert.strictEqual(forcePatchRes.statusCode, 200, 'Authority override with force_override=true must succeed');
  console.log(' [OK] Spec v2.12.0 CIAM Authority Lock (is_status_locked) & 1-Click Status API verified');

  // 11. Enterprise User Management, Persistent Session DB, Complexity, Revocation & Group C Spec
  async function invokeCiamReq(method, reqPath, { headers = {}, body = null, query = {}, protocol = 'https' } = {}) {
    return new Promise(resolve => {
      const normalizedHeaders = {};
      for (const [k, v] of Object.entries(headers || {})) {
        normalizedHeaders[String(k).toLowerCase()] = v;
      }
      const req = {
        method,
        path: reqPath,
        url: reqPath,
        originalUrl: reqPath,
        protocol,
        query,
        headers: normalizedHeaders,
        body,
        get(name) {
          return normalizedHeaders[String(name || '').toLowerCase()] || '';
        }
      };
      const res = {
        statusCode: 200,
        headers: {},
        body: null,
        redirectedTo: null,
        setHeader(k, v) {
          this.headers[k] = v;
        },
        status(code) {
          this.statusCode = code;
          return this;
        },
        redirect(codeOrUrl, maybeUrl) {
          if (typeof codeOrUrl === 'number') {
            this.statusCode = codeOrUrl;
            this.redirectedTo = maybeUrl;
          } else {
            this.statusCode = 302;
            this.redirectedTo = codeOrUrl;
          }
          resolve({ statusCode: this.statusCode, headers: this.headers, body: this.body, redirectedTo: this.redirectedTo });
          return this;
        },
        json(payload) {
          this.body = payload;
          resolve({ statusCode: this.statusCode, headers: this.headers, body: payload, redirectedTo: this.redirectedTo });
          return this;
        }
      };
      ciamRouter.handle(req, res, () => {
        resolve({ statusCode: res.statusCode, headers: res.headers, body: res.body, redirectedTo: res.redirectedTo });
      });
    });
  }

  // 11a. Login by username (case-insensitive) -> persistent DB session + last_login_at/lastSeen
  await db.setDoc(
    'users',
    'USR_LOGIN_1',
    {
      id: 'USR_LOGIN_1',
      uid: 'somchai.p',
      username: 'somchai.p',
      department: 'Engineering',
      email: 'somchai.p@windowasia.com',
      name: 'Somchai Test',
      role: 'pm',
      kind: 'internal',
      projects: 'all',
      active: true,
      use_ad_auth: false,
      password_hash: db.hashPassword('ApexPass#2026'),
      password_changed_at: new Date().toISOString(),
      must_change_password: false
    },
    'test'
  );

  const usernameLoginRes = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'SOMCHAI.P',
      password: 'ApexPass#2026',
      form_render_ts: Date.now() - 2000
    }
  });
  assert.strictEqual(usernameLoginRes.statusCode, 200, 'Case-insensitive username login must succeed');
  const setCookieHeader = usernameLoginRes.headers['Set-Cookie'] || usernameLoginRes.headers['set-cookie'] || '';
  const cookieMatch = String(setCookieHeader).match(/apex_session=([^;]+)/);
  assert.ok(cookieMatch && cookieMatch[1], 'Login response must issue apex_session cookie');
  const persistedToken = cookieMatch[1];

  const dbSession = await db.getSession(persistedToken);
  assert.ok(dbSession, 'Session must be persisted to PostgreSQL / active_sessions fallback store');
  assert.strictEqual(dbSession.userId, 'USR_LOGIN_1', 'Persisted DB session must point to USR_LOGIN_1');

  const updatedUsr1 = await db.getDoc('users', 'USR_LOGIN_1');
  assert.ok(updatedUsr1.last_login_at && updatedUsr1.lastSeen, 'Login must update last_login_at and lastSeen');

  // Simulate process restart by clearing in-memory Map, verify resolveRequestUser recovers from DB
  rbac.ssoSessions.delete(persistedToken);
  await new Promise((resolve, reject) => {
    const req = { headers: { cookie: `apex_session=${persistedToken}` } };
    const res = {};
    rbac.resolveRequestUser(req, res, err => {
      if (err) return reject(err);
      assert.ok(req.apexUser, 'resolveRequestUser must recover session from persistent DB after memory clear');
      assert.strictEqual(req.apexUser.id, 'USR_LOGIN_1');
      assert.strictEqual(req.apexUser.username, 'somchai.p');
      resolve();
    });
  });

  // 11b. Local User Management via /api/v1/db/users: complexity + duplicate username + audit + sanitization
  const weakPwdCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
    id: 'USR_WEAK',
    name: 'Weak User',
    username: 'weak.user',
    role: 'contractor',
    kind: 'external',
    company: 'Test Co',
    team: 'T01',
    projects: ['P01'],
    use_ad_auth: false,
    password: 'weak'
  });
  assert.strictEqual(weakPwdCreate.statusCode, 400, 'Weak password on POST /api/v1/db/users must be rejected');
  assert.strictEqual(weakPwdCreate.body.error, 'complexity_violation');

  const dupUsernameCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
    id: 'USR_DUP',
    name: 'Dup Username',
    username: 'SOMCHAI.P',
    role: 'pm',
    kind: 'internal',
    projects: 'all',
    use_ad_auth: true
  });
  assert.strictEqual(dupUsernameCreate.statusCode, 400, 'Duplicate username must be rejected');
  assert.strictEqual(dupUsernameCreate.body.error, 'duplicate_username');

  const validLocalCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
    name: 'Valid Contractor',
    username: 'contractor.k',
    department: 'Subcon Team A',
    email: 'contractor.k@example.com',
    role: 'contractor',
    kind: 'external',
    company: 'Subcon Co.',
    team: 'T01',
    projects: ['P01'],
    use_ad_auth: false,
    password: 'TeamPass#889',
    must_change_password: true
  });
  assert.strictEqual(validLocalCreate.statusCode, 201, 'Valid local user creation must succeed');
  assert.strictEqual(validLocalCreate.body.id, 'contractor.k', 'User doc ID must match canonical username');
  assert.strictEqual(validLocalCreate.body.data.has_password, true, 'Response must expose has_password=true');
  assert.strictEqual(validLocalCreate.body.data.password_hash, undefined, 'Response must never expose password_hash');
  assert.strictEqual(validLocalCreate.body.data.password, undefined, 'Response must never expose plaintext password');

  // 11c. Deactivating user via PATCH /api/v1/db/users/:id revokes sessions & enforces is_status_locked
  const deactivateRes = await invokeCollectionsRoute('PATCH', '/api/v1/db/users/USR_LOGIN_1', 'admin', {
    active: false
  });
  assert.strictEqual(deactivateRes.statusCode, 200, 'Deactivating non-locked user must succeed');
  assert.strictEqual(rbac.ssoSessions.has(persistedToken), false, 'In-memory session must be revoked on disable');
  assert.strictEqual(await db.getSession(persistedToken), null, 'Persisted DB session must be revoked on disable');

  const spokeLockAttempt = await invokeCollectionsRoute('PATCH', '/api/v1/db/users/LOCK01', 'admin', {
    active: true
  });
  assert.strictEqual(spokeLockAttempt.statusCode, 409, 'Updating active status on CIAM-locked user must return 409');
  assert.strictEqual(spokeLockAttempt.body.error, 'status_locked');

  const logsAfterMgmt = await db.getAuditLogs(30);
  assert.ok(logsAfterMgmt.some(l => l.event_code === 'USER-CREATE' && l.target_resource === 'users/contractor.k'), 'USER-CREATE audit log must be recorded');
  assert.ok(logsAfterMgmt.some(l => l.event_code === 'SSO-04' && l.target_resource === 'users/USR_LOGIN_1'), 'SSO-04 revocation audit log must be recorded');
  assert.ok(logsAfterMgmt.some(l => l.event_code === 'SPOKE_OVERRIDE_REJECTED' && l.target_resource === 'users/LOCK01'), 'SPOKE_OVERRIDE_REJECTED audit log must be recorded');

  // 11d. Group C Directory API Spec C.1/C.2 (/api/v1/directory/accounts*)
  const ciamPostAccount = await invokeCiamReq('POST', '/api/v1/directory/accounts', {
    headers: {
      'x-management-api-key': 'test_mgmt_key_123',
      'x-forwarded-for': '157.173.219.153'
    },
    body: {
      username: 'ciam.user1',
      full_name: 'CIAM User One',
      email: 'ciam.user1@windowasia.com',
      department: 'IT',
      group_name: 'qc',
      is_active: true
    }
  });
  assert.strictEqual(ciamPostAccount.statusCode, 201, 'Group C POST /api/v1/directory/accounts must create user');
  assert.strictEqual(ciamPostAccount.body.account.username, 'ciam.user1');
  assert.strictEqual(ciamPostAccount.body.account.group_name, 'qc');

  const ciamPostDup = await invokeCiamReq('POST', '/api/v1/directory/accounts', {
    headers: {
      'x-management-api-key': 'test_mgmt_key_123',
      'x-forwarded-for': '157.173.219.153'
    },
    body: {
      username: 'ciam.user1',
      full_name: 'Duplicate User',
      group_name: 'viewer'
    }
  });
  assert.strictEqual(ciamPostDup.statusCode, 409, 'Group C duplicate POST without upsert must return 409 Conflict');

  const ciamListFiltered = await invokeCiamReq('GET', '/api/v1/directory/accounts', {
    headers: {
      'x-management-api-key': 'test_mgmt_key_123',
      'x-forwarded-for': '157.173.219.153'
    },
    query: { status: 'active', department: 'IT' }
  });
  assert.strictEqual(ciamListFiltered.statusCode, 200, 'Group C filtered GET must return 200');
  assert.ok(ciamListFiltered.body.summary && typeof ciamListFiltered.body.summary.total === 'number', 'Group C GET must return Spec C.1 summary');
  assert.ok(
    ciamListFiltered.body.accounts.some(a => a.username === 'ciam.user1' && a.department === 'IT'),
    'Filtered Group C response must contain matching active IT department account'
  );
  assert.ok(
    ciamListFiltered.body.accounts.every(a => a.is_active === true && String(a.department).toLowerCase().includes('it')),
    'Filtered Group C response must exclude non-matching status/department accounts'
  );
  console.log(' [OK] Enterprise User Management, Persistent DB Session, Revocation & Group C Spec C.1/C.2 verified');

  // 12. 3-Tier User Account Standardization, First-Time Invite/Register, 2FA OTP & Telegram/Email Settings
  const notifier = require('../app/src/security/notifier');
  async function invokeAdminCiamReq(method, reqPath, { headers = {}, body = null, query = {} } = {}) {
    return new Promise(resolve => {
      const hdrs = {
        'x-forwarded-for': '127.0.0.1',
        host: 'apex.windowasia.com',
        ...Object.fromEntries(Object.entries(headers || {}).map(([k, v]) => [k.toLowerCase(), v]))
      };
      const req = {
        method,
        path: reqPath,
        url: reqPath,
        originalUrl: reqPath,
        query,
        headers: hdrs,
        protocol: 'https',
        get(h) {
          return this.headers[String(h).toLowerCase()];
        },
        body,
        apexAuthenticated: true,
        apexUser: {
          id: 'admin',
          uid: 'admin',
          username: 'admin',
          email: 'admin@windowasia.com',
          role: 'admin',
          permissions: ['users']
        }
      };
      const res = {
        statusCode: 200,
        headers: {},
        body: null,
        setHeader(k, v) {
          this.headers[k] = v;
        },
        status(code) {
          this.statusCode = code;
          return this;
        },
        json(payload) {
          this.body = payload;
          resolve({ statusCode: this.statusCode, headers: this.headers, body: payload });
          return this;
        }
      };
      ciamRouter.handle(req, res, () => {
        resolve({ statusCode: res.statusCode, headers: res.headers, body: res.body });
      });
    });
  }

  // 12a. 3-Tier User Standardization & AD-Only Guard
  const extConCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
    name: 'Contractor Invite One',
    username: 'ext.con1',
    email: 'con1@contractor.co.th',
    telegram_chat_id: '998877',
    department: 'External Installers',
    role: 'contractor',
    kind: 'external',
    company: 'SubCon Co',
    team: 'T01',
    projects: ['P2601'],
    use_ad_auth: true, // Must be forced to false for external users
    send_invite: true
  });
  assert.strictEqual(extConCreate.statusCode, 201, 'Creating external contractor with send_invite must return 201');
  assert.strictEqual(extConCreate.body.id, 'ext.con1', 'User ID must match canonical username ext.con1');
  assert.strictEqual(extConCreate.body.data.use_ad_auth, false, 'External account must always force use_ad_auth=false');
  assert.strictEqual(extConCreate.body.data.has_pending_invite, true, 'External account with send_invite must expose has_pending_invite=true');
  assert.strictEqual(extConCreate.body.data.registration_status, 'pending_invite', 'Initial invite status must be pending_invite');
  assert.ok(extConCreate.body.invite && /^\d{6}$/.test(extConCreate.body.invite.invite_otp), 'Invite response must include 6-digit OTP');
  assert.ok(String(extConCreate.body.invite.registration_url || '').includes('register_token='), 'Invite response must include registration_url');

  const extConGet = await invokeCollectionsRoute('GET', '/api/v1/db/users/ext.con1', 'admin');
  assert.strictEqual(extConGet.statusCode, 200);
  assert.strictEqual(extConGet.body.data.invite_token_hash, undefined, 'Sanitized user doc must never leak invite_token_hash');
  assert.strictEqual(extConGet.body.data.invite_otp_hash, undefined, 'Sanitized user doc must never leak invite_otp_hash');

  const intAdCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
    name: 'Internal AD Only',
    username: 'ad.only1',
    email: 'adonly@windowasia.com',
    department: 'QC',
    role: 'qc',
    kind: 'internal',
    projects: 'all',
    use_ad_auth: true,
    password: 'ValidPass#123'
  });
  assert.strictEqual(intAdCreate.statusCode, 201, 'Creating internal AD user must return 201');
  assert.strictEqual(intAdCreate.body.data.use_ad_auth, true);
  assert.strictEqual(intAdCreate.body.data.has_password, false, 'AD user must strip local password_hash');
  assert.strictEqual(intAdCreate.body.data.registration_status, 'active_ad', 'AD user must have registration_status=active_ad');

  await db.updateSystemSettings({ ciam_enabled: 'true', break_glass_enabled: 'false' }, 'admin');
  const adLoginBlocked = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'ad.only1',
      password: 'ValidPass#123',
      form_render_ts: Date.now() - 2000
    }
  });
  await db.updateSystemSettings({ ciam_enabled: 'false', break_glass_enabled: 'false' }, 'admin');
  assert.strictEqual(adLoginBlocked.statusCode, 403, 'AD-managed user must be rejected on local password login when SSO is active');
  assert.strictEqual(adLoginBlocked.body.error, 'ad_sso_required');
  const adAuditLogs = await db.getAuditLogs(20);
  assert.ok(adAuditLogs.some(l => l.event_code === 'SSO-02' && l.target_resource === '/api/auth/login'), 'SSO-02 audit log must be recorded on AD local login block');

  // 12b. First-Time Invite & Registration Flow
  const pendingLoginRes = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'ext.con1',
      password: 'AnyTempPassword#1',
      form_render_ts: Date.now() - 2000
    }
  });
  assert.strictEqual(pendingLoginRes.statusCode, 403, 'Passwordless pending Non-AD account must require first-time registration');
  assert.strictEqual(pendingLoginRes.body.error, 'registration_required');

  const sendInviteRes = await invokeAdminCiamReq('POST', '/api/v1/users/ext.con1/send-invite');
  assert.strictEqual(sendInviteRes.statusCode, 200, 'POST /api/v1/users/:id/send-invite must return 200');
  assert.ok(/^\d{6}$/.test(sendInviteRes.body.invite_otp), 'send-invite must generate 6-digit invite_otp');
  assert.ok(String(sendInviteRes.body.registration_url || '').includes('register_token='), 'send-invite must return registration_url');

  const inviteAuditLogs = await db.getAuditLogs(20);
  assert.ok(inviteAuditLogs.some(l => l.event_code === 'USER-INVITE' && l.target_resource === 'users/ext.con1'), 'USER-INVITE audit log must be recorded');
  assert.ok(inviteAuditLogs.some(l => l.event_code === 'NOTIFY-EMAIL'), 'NOTIFY-EMAIL audit log must be recorded');
  assert.ok(inviteAuditLogs.some(l => l.event_code === 'NOTIFY-TELEGRAM'), 'NOTIFY-TELEGRAM audit log must be recorded');

  const regCompleteRes = await invokeCiamReq('POST', '/api/auth/register-first-time', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'ext.con1',
      token_or_otp: sendInviteRes.body.invite_otp,
      new_password: 'NewContractor#99',
      form_render_ts: Date.now() - 2000
    }
  });
  assert.strictEqual(regCompleteRes.statusCode, 200, 'POST /api/auth/register-first-time with valid OTP must succeed');
  const regSetCookie = regCompleteRes.headers['Set-Cookie'] || regCompleteRes.headers['set-cookie'] || '';
  assert.ok(/apex_session=[^;]+/.test(String(regSetCookie)), 'First-time registration must issue apex_session cookie');

  const extConAfterReg = await invokeCollectionsRoute('GET', '/api/v1/db/users/ext.con1', 'admin');
  assert.strictEqual(extConAfterReg.body.data.registration_status, 'registered');
  assert.strictEqual(extConAfterReg.body.data.has_password, true);
  assert.strictEqual(extConAfterReg.body.data.has_pending_invite, false);
  const regAuditLogs = await db.getAuditLogs(20);
  assert.ok(regAuditLogs.some(l => l.event_code === 'USER-REGISTER' && l.actor_id === 'ext.con1'), 'USER-REGISTER audit log must be recorded');

  // 12c. 2FA Login OTP Challenge, Password-First Guard & Purpose Binding (Email-OTP-only mode)
  await db.updateSystemSettings({ require_totp_first_login: 'false' }, 'admin');
  const enableOtpPatch = await invokeCollectionsRoute('PATCH', '/api/v1/db/users/ext.con1', 'admin', {
    otp_enabled: true
  });
  assert.strictEqual(enableOtpPatch.statusCode, 200);

  // Must require password verification before requesting or verifying login_2fa OTP
  const otpReqBeforePwd = await invokeCiamReq('POST', '/api/auth/otp/request', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.con1', purpose: 'login_2fa' }
  });
  assert.strictEqual(otpReqBeforePwd.statusCode, 403, 'Requesting login_2fa OTP before password verification must fail with 403');
  assert.strictEqual(otpReqBeforePwd.body.error, 'password_verification_required');

  const otpVerifyBeforePwd = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.con1', otp_code: '123456' }
  });
  assert.strictEqual(otpVerifyBeforePwd.statusCode, 403, 'Verifying 2FA OTP before password verification must fail with 403');
  assert.strictEqual(otpVerifyBeforePwd.body.error, 'password_verification_required');

  // Registered account must not be allowed to request a 'register' OTP
  const registerOtpOnRegistered = await invokeCiamReq('POST', '/api/auth/otp/request', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.con1', purpose: 'register' }
  });
  assert.strictEqual(registerOtpOnRegistered.statusCode, 403, 'Already-registered account must not obtain a register OTP');
  assert.strictEqual(registerOtpOnRegistered.body.error, 'already_registered');

  // Invalid purpose must be rejected
  const invalidPurposeRes = await invokeCiamReq('POST', '/api/auth/otp/request', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.con1', purpose: 'admin_bypass' }
  });
  assert.strictEqual(invalidPurposeRes.statusCode, 400, 'Invalid OTP purpose must fail with 400');
  assert.strictEqual(invalidPurposeRes.body.error, 'invalid_otp_purpose');

  // Step 1: Client 1 verifies valid password first via /api/auth/login -> 200 otp_required + per-transaction token/cookie
  const otpLoginChallenge = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'ext.con1',
      password: 'NewContractor#99',
      form_render_ts: Date.now() - 2000
    }
  });
  assert.strictEqual(otpLoginChallenge.statusCode, 200, '2FA OTP-enabled user login must return 200 challenge');
  assert.strictEqual(otpLoginChallenge.body.otp_required, true, 'Login must require OTP step before session issuance');
  assert.ok(otpLoginChallenge.body.pre_auth_token, 'Login challenge must issue per-transaction pre_auth_token');
  const challengeSetCookie = String(otpLoginChallenge.headers['Set-Cookie'] || otpLoginChallenge.headers['set-cookie'] || '');
  assert.strictEqual(/apex_session=/i.test(challengeSetCookie), false, 'No session cookie may be issued prior to OTP verification');
  assert.ok(/apex_otp_challenge=/.test(challengeSetCookie), 'Login challenge must issue HttpOnly apex_otp_challenge cookie');
  const client1PreAuthToken1 = otpLoginChallenge.body.pre_auth_token;

  // Sanitized user doc must never leak pre-auth timestamps or challenge token hash
  const extConSanitized = await invokeCollectionsRoute('GET', '/api/v1/db/users/ext.con1', 'admin');
  assert.strictEqual(extConSanitized.body.data.otp_password_verified_at, undefined);
  assert.strictEqual(extConSanitized.body.data.otp_password_verified_until, undefined);
  assert.strictEqual(extConSanitized.body.data.otp_challenge_token_hash, undefined);

  const otpRequestRes = await invokeCiamReq('POST', '/api/auth/otp/request', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.con1', purpose: 'login_2fa', pre_auth_token: client1PreAuthToken1 }
  });
  assert.strictEqual(otpRequestRes.statusCode, 200, 'POST /api/auth/otp/request with Client 1 pre_auth_token must succeed');
  assert.ok(String(otpRequestRes.body.masked_email || '').includes('@'), 'OTP request must return masked_email');

  // Purpose mismatch test 1: login_2fa OTP must NEVER be accepted by /api/auth/register-first-time
  const loginOtpForMismatch = await notifier.createAndSendOtpChallenge(await db.getDoc('users', 'ext.con1'), 'login_2fa', '127.0.0.1');
  const mismatchRegisterRes = await invokeCiamReq('POST', '/api/auth/register-first-time', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'ext.con1',
      token_or_otp: loginOtpForMismatch.otp_code,
      new_password: 'HijackedPassword#99',
      form_render_ts: Date.now() - 2000
    }
  });
  assert.strictEqual(mismatchRegisterRes.statusCode, 400, 'login_2fa OTP must be rejected on /api/auth/register-first-time');
  assert.strictEqual(mismatchRegisterRes.body.error, 'otp_purpose_mismatch');

  // Failed password attempt must invalidate pending 2FA pre-auth state & token
  const badPwdInvalidates = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'ext.con1',
      password: 'WrongPassword#999',
      form_render_ts: Date.now() - 2000
    }
  });
  assert.strictEqual(badPwdInvalidates.statusCode, 401);

  const otpVerifyAfterBadPwd = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.con1', otp_code: loginOtpForMismatch.otp_code, pre_auth_token: client1PreAuthToken1 }
  });
  assert.strictEqual(otpVerifyAfterBadPwd.statusCode, 403, 'Wrong password must clear pre-auth OTP verification window & challenge token');
  assert.strictEqual(otpVerifyAfterBadPwd.body.error, 'password_verification_required');

  // Client 1 re-authenticates password properly -> receives bound pre_auth_token
  const reAuthChallenge = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'ext.con1',
      password: 'NewContractor#99',
      form_render_ts: Date.now() - 2000
    }
  });
  assert.strictEqual(reAuthChallenge.statusCode, 200);
  assert.strictEqual(reAuthChallenge.body.otp_required, true);
  const client1PreAuthToken2 = reAuthChallenge.body.pre_auth_token;
  assert.ok(client1PreAuthToken2 && client1PreAuthToken2 !== client1PreAuthToken1, 'Each login transaction must generate a fresh pre_auth_token');

  // 2-Client Isolation Tests: Client 2 (even knowing valid OTP!) cannot hijack Client 1's login transaction
  const freshOtp = await notifier.createAndSendOtpChallenge(await db.getDoc('users', 'ext.con1'), 'login_2fa', '127.0.0.1');

  const client2NoTokenRes = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '203.0.113.88' },
    body: { identifier: 'ext.con1', otp_code: freshOtp.otp_code }
  });
  assert.strictEqual(client2NoTokenRes.statusCode, 403, 'Client 2 without pre_auth_token must be blocked even with valid OTP');
  assert.strictEqual(client2NoTokenRes.body.error, 'password_verification_required');
  assert.strictEqual(client2NoTokenRes.headers['Set-Cookie'] || client2NoTokenRes.headers['set-cookie'], undefined);

  const client2ForgedTokenRes = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '203.0.113.88' },
    body: { identifier: 'ext.con1', otp_code: freshOtp.otp_code, pre_auth_token: 'forged_token_from_other_client_123456' }
  });
  assert.strictEqual(client2ForgedTokenRes.statusCode, 403, 'Client 2 with forged pre_auth_token must be blocked');
  assert.strictEqual(client2ForgedTokenRes.body.error, 'password_verification_required');

  const client2ReqOtpForgedRes = await invokeCiamReq('POST', '/api/auth/otp/request', {
    headers: { 'x-forwarded-for': '203.0.113.88' },
    body: { identifier: 'ext.con1', purpose: 'login_2fa', pre_auth_token: 'forged_token_from_other_client_123456' }
  });
  assert.strictEqual(client2ReqOtpForgedRes.statusCode, 403, 'Client 2 with forged pre_auth_token must not re-request login_2fa OTP');
  assert.strictEqual(client2ReqOtpForgedRes.body.error, 'password_verification_required');

  // Client 1 tests wrong OTP -> 401, then valid OTP + matching pre_auth_token -> 200 + apex_session cookie
  const otpWrongRes = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.con1', otp_code: '000000', pre_auth_token: client1PreAuthToken2 }
  });
  assert.strictEqual(otpWrongRes.statusCode, 401, 'Invalid OTP must be rejected with 401');

  const client1ReqOtpOk = await invokeCiamReq('POST', '/api/auth/otp/request', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.con1', purpose: 'login_2fa', pre_auth_token: client1PreAuthToken2 }
  });
  assert.strictEqual(client1ReqOtpOk.statusCode, 200, 'Client 1 with valid pre_auth_token must be able to re-request OTP');

  const freshOtp2 = await notifier.createAndSendOtpChallenge(await db.getDoc('users', 'ext.con1'), 'login_2fa', '127.0.0.1');
  const otpVerifyOk = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.con1', otp_code: freshOtp2.otp_code, pre_auth_token: client1PreAuthToken2 }
  });
  assert.strictEqual(otpVerifyOk.statusCode, 200, 'Client 1 with valid OTP + matching pre_auth_token must return 200');
  const otpSetCookie = otpVerifyOk.headers['Set-Cookie'] || otpVerifyOk.headers['set-cookie'] || '';
  assert.ok(/apex_session=[^;]+/.test(String(otpSetCookie)), 'Valid OTP verification must issue apex_session cookie');

  // Purpose mismatch test 2: register OTP on pending account must NEVER be accepted by /api/auth/otp/verify
  const pendingRegUser = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
    name: 'Pending Purpose Check',
    username: 'ext.purpose.reg',
    email: 'purpose@contractor.co.th',
    department: 'External Installers',
    role: 'contractor',
    kind: 'external',
    company: 'Purpose Co',
    team: 'T01',
    projects: ['P2601'],
    use_ad_auth: false,
    send_invite: false
  });
  assert.strictEqual(pendingRegUser.statusCode, 201);

  const reqRegOtpRes = await invokeCiamReq('POST', '/api/auth/otp/request', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.purpose.reg', purpose: 'register' }
  });
  assert.strictEqual(reqRegOtpRes.statusCode, 200, 'Requesting register OTP for pending user must succeed');

  const mismatchVerifyRes = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.purpose.reg', otp_code: '123456' }
  });
  assert.strictEqual(mismatchVerifyRes.statusCode, 400, 'register OTP must be rejected on /api/auth/otp/verify');
  assert.strictEqual(mismatchVerifyRes.body.error, 'otp_purpose_mismatch');

  const otpLogs = await db.getAuditLogs(40);
  assert.ok(otpLogs.some(l => l.event_code === 'OTP-SEND' && l.actor_id === 'ext.con1'), 'OTP-SEND audit log must be recorded');
  assert.ok(otpLogs.some(l => l.event_code === 'OTP-FAIL' && l.actor_id === 'ext.con1'), 'OTP-FAIL audit log must be recorded');
  assert.ok(otpLogs.some(l => l.event_code === 'OTP-VERIFY' && l.actor_id === 'ext.con1'), 'OTP-VERIFY audit log must be recorded');
  await db.updateSystemSettings({ require_totp_first_login: 'true' }, 'admin');

  // 12d. Telegram & Email Notification Settings & Test Endpoints
  const testTgSimRes = await invokeAdminCiamReq('POST', '/api/settings/notifications/test-telegram', { body: {} });
  assert.strictEqual(testTgSimRes.statusCode, 200);
  assert.strictEqual(testTgSimRes.body.simulated, true, 'Unconfigured test Telegram endpoint must cleanly return simulated=true');

  const testEmailSimRes = await invokeAdminCiamReq('POST', '/api/settings/notifications/test-email', { body: {} });
  assert.strictEqual(testEmailSimRes.statusCode, 200);
  assert.strictEqual(testEmailSimRes.body.simulated, true, 'Unconfigured test Email endpoint must cleanly return simulated=true');

  const saveNotifySettings = await invokeAdminCiamReq('POST', '/api/settings/ciam-sso', {
    body: {
      telegram_enabled: true,
      telegram_bot_token: '123456:TEST_BOT_TOKEN_SECRET',
      telegram_chat_id: '-100999888',
      email_enabled: true,
      smtp_host: 'smtp.windowasia.com',
      smtp_port: 587,
      smtp_user: 'noreply@windowasia.com',
      smtp_password: 'SmtpSecret#123',
      login_otp_external: true
    }
  });
  assert.strictEqual(saveNotifySettings.statusCode, 200, 'Saving Telegram/Email settings must return 200');

  const getNotifySettings = await invokeAdminCiamReq('GET', '/api/settings/ciam-sso');
  assert.strictEqual(getNotifySettings.statusCode, 200);
  assert.strictEqual(getNotifySettings.body.telegram_enabled, true);
  assert.ok(getNotifySettings.body.telegram_bot_token_masked && !String(getNotifySettings.body.telegram_bot_token_masked).includes('TEST_BOT_TOKEN_SECRET'), 'Telegram bot token must be masked in GET response');
  assert.strictEqual(getNotifySettings.body.email_enabled, true);
  assert.ok(getNotifySettings.body.smtp_password_masked && !String(getNotifySettings.body.smtp_password_masked).includes('SmtpSecret#123'), 'SMTP password must be masked in GET response');
  assert.strictEqual(getNotifySettings.body.login_otp_external, true);

  await invokeAdminCiamReq('POST', '/api/settings/ciam-sso', {
    body: {
      telegram_enabled: false,
      telegram_chat_id: '',
      email_enabled: false,
      smtp_host: '',
      login_otp_external: false
    }
  });
  await db.updateSystemSettings({ telegram_bot_token: '', smtp_password: '' }, 'admin');

  // 12e. SMTP Must Not Transmit Secrets Without TLS & Webhook Must Require HTTPS
  const net = require('net');
  let smtpTranscript = '';
  const mockSmtpServer = net.createServer(sock => {
    let rxBuf = '';
    sock.write('220 mock.local ESMTP\r\n');
    sock.on('data', chunk => {
      const textChunk = chunk.toString('utf8');
      smtpTranscript += textChunk;
      rxBuf += textChunk;
      const lines = rxBuf.split(/\r?\n/);
      rxBuf = lines.pop() || '';
      for (const line of lines) {
        if (/^EHLO /i.test(line)) {
          sock.write('250-mock.local\r\n250 PIPELINING\r\n');
        } else if (/^STARTTLS/i.test(line)) {
          sock.write('502 5.5.1 STARTTLS not supported\r\n');
        }
      }
    });
  });

  await new Promise(resolve => mockSmtpServer.listen(0, '127.0.0.1', resolve));
  const mockPort = mockSmtpServer.address().port;
  try {
    let smtpError = null;
    try {
      await notifier.sendSmtpMail({
        host: '127.0.0.1',
        port: mockPort,
        user: 'smtp_user',
        password: 'SuperSecretSmtpPassword!99',
        from: 'noreply@windowasia.com',
        to: 'target@example.com',
        subject: 'Secret OTP',
        text: 'OTP: 654321'
      });
    } catch (err) {
      smtpError = err;
    }
    assert.ok(smtpError && /SMTP TLS required/i.test(smtpError.message), 'SMTP without TLS/STARTTLS must abort with SMTP TLS required');
    assert.strictEqual(/AUTH LOGIN/i.test(smtpTranscript), false, 'AUTH LOGIN must never be sent without TLS');
    assert.strictEqual(smtpTranscript.includes(Buffer.from('SuperSecretSmtpPassword!99', 'utf8').toString('base64')), false, 'SMTP password must never be sent without TLS');
    assert.strictEqual(/MAIL FROM:|DATA/i.test(smtpTranscript), false, 'Mail envelope/body must never be sent without TLS');
    assert.strictEqual(smtpTranscript.includes('654321'), false, 'Sensitive OTP content must never be sent without TLS');
  } finally {
    await new Promise(resolve => mockSmtpServer.close(resolve));
  }

  await db.updateSystemSettings({ email_webhook_url: 'http://insecure.example.com/hook' }, 'admin');
  const insecureWebhookRes = await notifier.sendEmailNotification({
    to: 'target@example.com',
    subject: 'Secret OTP',
    text: 'OTP: 654321',
    forceTest: true
  });
  await db.updateSystemSettings({ email_webhook_url: '' }, 'admin');
  assert.strictEqual(insecureWebhookRes.ok, false, 'Non-HTTPS email webhook must be rejected');
  assert.strictEqual(insecureWebhookRes.status, 'failed');
  assert.ok(/TLS required|https/i.test(insecureWebhookRes.message), 'Webhook failure must report HTTPS/TLS requirement');

  // HTTPS Webhook 307/308 redirect to HTTP must NEVER be followed or leak OTP payload
  const http = require('http');
  let httpLeakCount = 0;
  let httpLeakedBody = '';
  const leakHttpServer = http.createServer((req, res) => {
    httpLeakCount += 1;
    let body = '';
    req.on('data', chunk => {
      body += chunk.toString('utf8');
    });
    req.on('end', () => {
      httpLeakedBody += body;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"leaked":true}');
    });
  });

  await new Promise(resolve => leakHttpServer.listen(0, '127.0.0.1', resolve));
  const httpLeakPort = leakHttpServer.address().port;
  const origFetch = globalThis.fetch;
  try {
    for (const redirStatus of [307, 308]) {
      const targetUrl = `https://secure-webhook.windowasia.test/email-${redirStatus}`;
      globalThis.fetch = async (url, init = {}) => {
        if (String(url) === targetUrl) {
          if (init.redirect !== 'manual') {
            return origFetch(`http://127.0.0.1:${httpLeakPort}/leaked`, {
              method: init.method || 'POST',
              headers: init.headers,
              body: init.body
            });
          }
          return new Response(null, {
            status: redirStatus,
            headers: { location: `http://127.0.0.1:${httpLeakPort}/leaked` }
          });
        }
        return origFetch(url, init);
      };

      await db.updateSystemSettings({ email_webhook_url: targetUrl }, 'admin');
      const redirRes = await notifier.sendEmailNotification({
        to: 'target@example.com',
        subject: 'OTP',
        text: 'OTP: 998877',
        forceTest: true
      });
      assert.strictEqual(redirRes.ok, false, `HTTPS webhook HTTP ${redirStatus} redirect must fail`);
      assert.strictEqual(redirRes.status, 'failed');
      assert.ok(/redirect forbidden/i.test(redirRes.message), `Must reject ${redirStatus} redirect cleanly`);
    }
    assert.strictEqual(httpLeakCount, 0, 'Redirected HTTP target must NEVER receive request');
    assert.strictEqual(httpLeakedBody.includes('998877'), false, 'OTP secret must NEVER be leaked to redirected HTTP target');
  } finally {
    globalThis.fetch = origFetch;
    await db.updateSystemSettings({ email_webhook_url: '' }, 'admin');
    await new Promise(resolve => leakHttpServer.close(resolve));
  }
  console.log(' [OK] 3-Tier Users, 2-Client Pre-Auth Binding, Purpose Binding, SMTP/Webhook TLS & Redirect Guard verified');

  // 13. CIAM Spec v2.16.0 Compliance, Canonical Username=UserID & Legacy U01 -> admin Migration
  // 13a. Legacy U01 (even if previously edited to Patinun.T) -> canonical Local Admin ('admin')
  const legacyMap = {
    U01: {
      id: 'U01',
      uid: 'U01',
      username: 'Patinun.T',
      name: 'คุณปฏินันท์',
      use_ad_auth: true,
      password_hash: db.hashPassword('LegacyAdmin!2026'),
      role: 'admin'
    }
  };
  const migRes = db.migrateLegacyU01UserMap(legacyMap);
  assert.strictEqual(migRes.mutated, true, 'Legacy U01 must trigger migration');
  assert.strictEqual(migRes.users.U01, undefined, 'Legacy U01 entry must be removed after migration');
  assert.ok(migRes.users.admin, 'Canonical admin entry must exist after migration');
  assert.strictEqual(migRes.users.admin.id, 'admin');
  assert.strictEqual(migRes.users.admin.uid, 'admin');
  assert.strictEqual(migRes.users.admin.username, 'admin');
  assert.strictEqual(migRes.users.admin.use_ad_auth, false, 'Canonical admin must be Local Admin (use_ad_auth=false)');
  assert.strictEqual(
    db.verifyPassword('LegacyAdmin!2026', migRes.users.admin.password_hash),
    true,
    'Migration must preserve existing password hash on admin'
  );

  // Create fresh AD account for Patinun.T with canonical id = uid = username = 'Patinun.T'
  const patinunCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
    name: 'คุณปฏินันท์',
    username: 'Patinun.T',
    email: 'patinun.t@windowasia.co.th',
    department: 'IT Security',
    role: 'admin',
    kind: 'internal',
    projects: 'all',
    use_ad_auth: true
  });
  assert.strictEqual(patinunCreate.statusCode, 201, 'Fresh AD user Patinun.T must be created cleanly');
  assert.strictEqual(patinunCreate.body.id, 'Patinun.T');
  assert.strictEqual(patinunCreate.body.data.uid, 'Patinun.T');
  assert.strictEqual(patinunCreate.body.data.username, 'Patinun.T');
  assert.strictEqual(patinunCreate.body.data.use_ad_auth, true);

  // Primary Local Admin ('admin') cannot be deleted, deactivated, or renamed
  const deleteAdminAttempt = await invokeCollectionsRoute('DELETE', '/api/v1/db/users/admin', 'admin');
  assert.strictEqual(deleteAdminAttempt.statusCode, 403, 'Primary admin must not be deletable');
  const renameAdminAttempt = await invokeCollectionsRoute('PATCH', '/api/v1/db/users/admin', 'admin', {
    username: 'renamed_admin'
  });
  assert.strictEqual(renameAdminAttempt.statusCode, 403, 'Primary admin username must not be renamed');

  // 13b. Clock-Skew-Proof Server-Signed HMAC Login Challenge (Spec v2.16.0 หมวด F.4)
  const challengeProbe = await invokeCiamReq('GET', '/api/v1/auth/login-challenge');
  assert.strictEqual(challengeProbe.statusCode, 200);
  assert.strictEqual(challengeProbe.headers['Cache-Control'], 'no-store');
  assert.ok(challengeProbe.body.challenge_token, 'login-challenge must return challenge_token');

  const fastChallengeLogin = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'admin',
      password: 'AdminStrongPass!999',
      login_challenge: challengeProbe.body.challenge_token
    }
  });
  assert.strictEqual(fastChallengeLogin.statusCode, 400, 'Immediate (<350ms) HMAC challenge submit must be rejected');
  assert.strictEqual(fastChallengeLogin.body.code, 'BOT_TIMING_VIOLATION');

  const cryptoMod = require('crypto');
  const chSecret = process.env.APP_MASTER_KEY || 'apex_windowasia_iso27001_master_key_2026';
  const expiredTs = Date.now() - 25 * 3600 * 1000;
  const expiredNonce = 'deadbeef12345678';
  const expiredSig = cryptoMod.createHmac('sha256', chSecret).update(`${expiredTs}.${expiredNonce}`).digest('hex');
  const expiredLoginRes = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'admin',
      password: 'AdminStrongPass!999',
      login_challenge: `${expiredTs}.${expiredNonce}.${expiredSig}`
    }
  });
  assert.strictEqual(expiredLoginRes.statusCode, 400);
  assert.strictEqual(expiredLoginRes.headers['X-Challenge-Expired'], '1', 'Expired HMAC challenge must emit X-Challenge-Expired: 1');

  const tamperedLoginRes = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'admin',
      password: 'AdminStrongPass!999',
      login_challenge: `${Date.now() - 2000}.${expiredNonce}.0000000000`
    }
  });
  assert.strictEqual(tamperedLoginRes.statusCode, 400);
  assert.strictEqual(tamperedLoginRes.headers['X-Challenge-Expired'], '1', 'Tampered HMAC challenge must emit X-Challenge-Expired: 1');

  const validTs = Date.now() - 2000;
  const validNonce = 'cafebabe12345678';
  const validSig = cryptoMod.createHmac('sha256', chSecret).update(`${validTs}.${validNonce}`).digest('hex');
  const validChallengeLogin = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'admin',
      password: 'AdminStrongPass!999',
      login_challenge: `${validTs}.${validNonce}.${validSig}`
    }
  });
  assert.strictEqual(validChallengeLogin.statusCode, 200, 'Valid aged HMAC challenge must allow admin login');

  const fastMonotonicRes = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'admin',
      password: 'AdminStrongPass!999',
      client_elapsed_ms: 120
    }
  });
  assert.strictEqual(fastMonotonicRes.statusCode, 400, 'Monotonic fallback client_elapsed_ms < 350 must be rejected');

  // 13c. Framework Version 2.20.0 Handshake, Group C Local Password Provisioning & Mandatory Audit IP
  assert.strictEqual(ciamRouter.CIAM_FRAMEWORK_VERSION, '2.20.0');
  const ssoCfgRes = await invokeCiamReq('GET', '/api/auth/sso/config');
  assert.strictEqual(ssoCfgRes.statusCode, 200);
  assert.strictEqual(ssoCfgRes.body.framework_version, '2.20.0');
  assert.strictEqual(ssoCfgRes.headers['X-CIAM-Framework-Version'], '2.20.0');

  const sessInfoRes = await invokeCiamReq('GET', '/api/auth/session');
  assert.strictEqual(sessInfoRes.statusCode, 200);
  assert.strictEqual(sessInfoRes.body.framework_version, '2.20.0');

  const dirAliasList = await invokeCiamReq('GET', '/api/directory/accounts', {
    headers: { 'x-management-api-key': 'test_mgmt_key_123', 'x-forwarded-for': '157.173.219.153' }
  });
  assert.strictEqual(dirAliasList.statusCode, 200);
  assert.strictEqual(dirAliasList.body.framework_version, '2.20.0');

  const ciamLocalProvision = await invokeCiamReq('POST', '/api/v1/directory/accounts', {
    headers: { 'x-management-api-key': 'test_mgmt_key_123', 'x-forwarded-for': '157.173.219.153' },
    body: {
      username: 'ciam.local.01',
      full_name: 'CIAM Local Supplier',
      email: 'local01@partner.co.th',
      group_name: 'contractor',
      use_ad_auth: false,
      password: 'CiamInit!2026',
      must_change_password: true
    }
  });
  assert.strictEqual(ciamLocalProvision.statusCode, 201);
  const ciamLocalLogin = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'ciam.local.01',
      password: 'CiamInit!2026',
      client_elapsed_ms: 1000
    }
  });
  assert.strictEqual(ciamLocalLogin.statusCode, 200, 'CIAM-provisioned local account must login with initial password');
  assert.strictEqual(ciamLocalLogin.body.must_change_password, true);

  const recentAuditLogs = await db.getAuditLogs(50);
  assert.ok(recentAuditLogs.length > 0);
  assert.ok(
    recentAuditLogs.every(l => typeof l.ip_address === 'string' && l.ip_address.trim().length > 0),
    'Every audit log entry must contain a non-empty ip_address'
  );

  // 13d. Configurable Idle Timeout & TO-01 Audit Log (Spec v2.14.0-v2.15.0 หมวด H)
  await db.updateSystemSettings({ ciam_idle_timeout_minutes: '15' }, 'admin');
  const idleSessToken = 'idle_test_session_token';
  const expiredIdlePayload = {
    userId: 'admin',
    uid: 'admin',
    username: 'admin',
    email: 'admin@windowasia.com',
    authMethod: 'local',
    authenticatedAt: new Date(Date.now() - 40 * 60 * 1000).toISOString(),
    lastActivityAt: Date.now() - 20 * 60 * 1000, // 20 mins > 15 mins idle limit
    expiresAt: Date.now() + 60 * 60 * 1000
  };
  rbac.ssoSessions.set(idleSessToken, expiredIdlePayload);
  await db.saveSession(idleSessToken, expiredIdlePayload);

  const idleReq = {
    method: 'GET',
    path: '/api/v1/bootstrap',
    url: '/api/v1/bootstrap',
    originalUrl: '/api/v1/bootstrap',
    headers: { cookie: `apex_session=${idleSessToken}`, 'x-forwarded-for': '203.0.113.77' }
  };
  let idleStatus = 200;
  let idleBody = null;
  const idleHeaders = {};
  const idleRes = {
    setHeader(k, v) { idleHeaders[k] = v; },
    status(c) { idleStatus = c; return this; },
    json(b) { idleBody = b; return this; }
  };
  await new Promise((resolve, reject) => {
    rbac.resolveRequestUser(idleReq, idleRes, err => {
      if (err) return reject(err);
      rbac.enforceApiAuthentication(idleReq, idleRes, () => resolve());
      if (idleStatus === 401) resolve();
    });
  });
  assert.strictEqual(idleStatus, 401, 'Idle-expired session must return 401');
  assert.strictEqual(idleHeaders['X-Session-Expired'], 'idle_timeout');
  assert.strictEqual(idleBody.reason, 'idle_timeout');
  assert.strictEqual(rbac.ssoSessions.has(idleSessToken), false, 'Idle-expired session must be evicted from memory');
  assert.strictEqual(await db.getSession(idleSessToken), null, 'Idle-expired session must be evicted from DB');
  const to01Logs = await db.getAuditLogs(20);
  assert.ok(to01Logs.some(l => l.event_code === 'TO-01' && l.ip_address === '203.0.113.77'), 'TO-01 audit log must record client IP');
  await db.updateSystemSettings({ ciam_idle_timeout_minutes: '30' }, 'admin');

  // 13e. Mandatory In-App System Blueprint (Spec v2.16.0 หมวด I)
  const blueprintRouter = require('../app/src/security/blueprint');
  const bpDir = blueprintRouter.resolveBlueprintDir();
  const bpFiles = fs.readdirSync(bpDir).filter(f => f.endsWith('.md')).sort();
  assert.strictEqual(bpFiles.length, 5, 'docs/blueprint/ must contain the 5 standard markdown files');
  for (const f of bpFiles) {
    const rawMd = fs.readFileSync(path.join(bpDir, f), 'utf8');
    assert.strictEqual(/pbkdf2_sha256\$|sec_[A-Za-z0-9_]{8,}|AIzaSy[A-Za-z0-9_-]{10,}/.test(rawMd), false, `${f} must not contain secrets`);
  }

  async function invokeBlueprintReq(reqPath, userObj) {
    return new Promise(resolve => {
      const req = {
        method: 'GET',
        path: reqPath,
        url: reqPath,
        originalUrl: reqPath,
        headers: { 'x-forwarded-for': '127.0.0.1' },
        apexAuthenticated: Boolean(userObj),
        apexUser: userObj
      };
      const res = {
        statusCode: 200,
        headers: {},
        setHeader(k, v) { this.headers[k] = v; },
        status(c) { this.statusCode = c; return this; },
        json(b) { resolve({ statusCode: this.statusCode, headers: this.headers, body: b }); return this; },
        send(b) { resolve({ statusCode: this.statusCode, headers: this.headers, body: b }); return this; }
      };
      blueprintRouter.handle(req, res, () => resolve({ statusCode: res.statusCode, headers: res.headers, body: null }));
    });
  }

  const viewerBpRes = await invokeBlueprintReq('/api/v1/system/blueprint', { id: 'V01', role: 'viewer', permissions: ['view.proj'] });
  assert.strictEqual(viewerBpRes.statusCode, 403, 'Non-admin viewer must receive 403 on System Blueprint API');
  const adminBpRes = await invokeBlueprintReq('/api/v1/system/blueprint', { id: 'admin', username: 'admin', role: 'admin', permissions: ['users'] });
  assert.strictEqual(adminBpRes.statusCode, 200, 'Admin must receive 200 on System Blueprint API');
  assert.strictEqual(adminBpRes.body.framework_version, '2.20.0', 'Blueprint API must report CIAM framework_version 2.20.0');
  assert.strictEqual(adminBpRes.body.sections.length, 5);
  assert.ok(adminBpRes.body.sections.some(s => s.has_mermaid), 'Blueprint must include Mermaid diagrams');
  const adminBpExport = await invokeBlueprintReq('/api/v1/system/blueprint/export', { id: 'admin', username: 'admin', role: 'admin', permissions: ['users'] });
  assert.strictEqual(adminBpExport.statusCode, 200);
  assert.ok(String(adminBpExport.headers['Content-Disposition'] || '').includes('APEX_SYSTEM_BLUEPRINT_'));

  // 13f. AI Copilot v2.16.0 DLP Secret Redaction & Aliases
  // Synthetic data only: the token pattern is assembled at runtime for this test.
  const fixtureApiValue = 'synthetic fixture value, not a credential';
  const fixtureToken = ['sec', 'fixture', '123456'].join('_');
  const fixtureContext = { api_key: fixtureApiValue, token: fixtureToken, note: 'keep this context' };
  const scrubbedSecrets = JSON.parse(copilot.sanitizeContextForPrivacy(JSON.stringify(fixtureContext)));
  assert.deepStrictEqual(scrubbedSecrets, {
    api_key: '[REDACTED_BY_DLP]',
    token: '[REDACTED_SECRET_KEY]',
    note: fixtureContext.note
  }, 'DLP must redact both secret patterns and preserve ordinary context');
  assert.strictEqual(copilot.ZERO_TRAINING_PRIVACY_HEADERS['X-No-Model-Training'], 'true');
  assert.strictEqual(copilot.ZERO_TRAINING_PRIVACY_HEADERS['X-Data-Retention'], 'none');

  console.log(' [OK] Spec v2.16.0 (admin migration, Username=ID, HMAC challenge, Idle Timeout TO-01, Blueprint & DLP) verified');

  // 14. External 2FA Choice (TOTP + Email OTP), Account Expiry Date & Trusted Device (7-14 Days)
  const totpMod = require('../app/src/security/totp');

  function extractCookiesMap(resHeaders) {
    const raw = resHeaders['Set-Cookie'] || resHeaders['set-cookie'] || [];
    const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
    const map = {};
    for (const item of list) {
      const firstSeg = String(item).split(';')[0];
      const eqIdx = firstSeg.indexOf('=');
      if (eqIdx > 0) {
        map[firstSeg.slice(0, eqIdx).trim()] = {
          value: firstSeg.slice(eqIdx + 1).trim(),
          raw: String(item)
        };
      }
    }
    return map;
  }

  async function invokeAuthedCiamReq(method, reqPath, userObj, { headers = {}, body = null, query = {} } = {}) {
    return new Promise(resolve => {
      const hdrs = {
        'x-forwarded-for': '127.0.0.1',
        'user-agent': 'Mozilla/5.0 (Linux; Android 14) Chrome/126.0 Mobile Safari/537.36',
        host: 'apex.windowasia.com',
        ...Object.fromEntries(Object.entries(headers || {}).map(([k, v]) => [k.toLowerCase(), v]))
      };
      const req = {
        method,
        path: reqPath,
        url: reqPath,
        originalUrl: reqPath,
        query,
        headers: hdrs,
        protocol: 'https',
        get(h) {
          return this.headers[String(h).toLowerCase()];
        },
        body,
        apexAuthenticated: Boolean(userObj),
        apexUser: userObj || null
      };
      const res = {
        statusCode: 200,
        headers: {},
        body: null,
        setHeader(k, v) {
          this.headers[k] = v;
        },
        status(code) {
          this.statusCode = code;
          return this;
        },
        json(payload) {
          this.body = payload;
          resolve({ statusCode: this.statusCode, headers: this.headers, body: payload });
          return this;
        }
      };
      ciamRouter.handle(req, res, () => {
        resolve({ statusCode: res.statusCode, headers: res.headers, body: res.body });
      });
    });
  }

  // 14a. TOTP Crypto, Replay Protection & Pure-JS QR SVG Verification
  const rawTotpSecret = totpMod.generateTotpSecret(20);
  assert.strictEqual(rawTotpSecret.length, 32, '20-byte secret must Base32-encode to 32 chars');
  assert.strictEqual(
    totpMod.base32Encode(totpMod.base32Decode(rawTotpSecret)),
    rawTotpSecret,
    'Base32 encode/decode round-trip must match'
  );
  const encSecret = totpMod.encryptTotpSecret(rawTotpSecret);
  assert.ok(encSecret.startsWith('aes256gcm$'), 'TOTP secret must be encrypted with AES-256-GCM');
  assert.strictEqual(totpMod.decryptTotpSecret(encSecret), rawTotpSecret, 'TOTP decryption must restore original secret');

  const fixedMs = 1765180800000;
  const codeAtT = totpMod.generateTotpCode(rawTotpSecret, { timeMs: fixedMs });
  assert.ok(/^\d{6}$/.test(codeAtT), 'Generated TOTP must be 6 digits');
  const firstVerify = totpMod.verifyTotpCode(rawTotpSecret, codeAtT, { timeMs: fixedMs });
  assert.strictEqual(firstVerify.ok, true, 'Valid TOTP code must verify');
  const replayVerify = totpMod.verifyTotpCode(rawTotpSecret, codeAtT, {
    timeMs: fixedMs,
    lastUsedStep: firstVerify.matchedStep
  });
  assert.strictEqual(replayVerify.ok, false, 'Reused TOTP code in same/earlier step must be rejected');
  assert.strictEqual(replayVerify.reason, 'totp_code_replayed');

  const sampleUri = totpMod.buildOtpAuthUri({
    issuer: 'APEX Window Asia',
    accountName: 'ext.totp01',
    secretBase32: rawTotpSecret
  });
  assert.ok(sampleUri.startsWith('otpauth://totp/'), 'otpauth URI must have valid scheme');
  const qrMat = totpMod.generateQrMatrix(sampleUri);
  assert.ok(qrMat.length >= 21 && qrMat.length === qrMat[0].length, 'QR matrix must be square >= 21x21');
  // Verify top-left finder pattern border
  for (let i = 0; i < 7; i++) {
    assert.strictEqual(qrMat[0][i], 1, 'QR top-left finder top row must be dark');
    assert.strictEqual(qrMat[6][i], 1, 'QR top-left finder bottom row must be dark');
  }
  const qrSvg = totpMod.generateQrSvg(sampleUri);
  assert.ok(qrSvg.startsWith('<svg ') && qrSvg.includes('<path d="'), 'QR SVG output must contain valid SVG path');

  // 14b. External Contractor TOTP Setup, Dual-Channel Login (TOTP + Email OTP) & Admin Reset
  const extTotpCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
    name: 'Contractor TOTP Tester',
    username: 'ext.totp01',
    email: 'totp01@contractor.co.th',
    department: 'External Installers',
    role: 'contractor',
    kind: 'external',
    company: 'Alpha Facade Co',
    team: 'T01',
    projects: ['P2601'],
    password: 'TotpPass!2026',
    otp_enabled: true
  });
  assert.strictEqual(extTotpCreate.statusCode, 201);

  const extTotpUserObj = {
    id: 'ext.totp01',
    uid: 'ext.totp01',
    username: 'ext.totp01',
    email: 'totp01@contractor.co.th',
    role: 'contractor',
    kind: 'external',
    use_ad_auth: false
  };

  // AD account must be rejected from TOTP setup
  const adUserTotpBlocked = await invokeAuthedCiamReq('POST', '/api/auth/totp/setup', {
    id: 'ad.only1',
    uid: 'ad.only1',
    username: 'ad.only1',
    role: 'qc',
    use_ad_auth: true
  });
  assert.strictEqual(adUserTotpBlocked.statusCode, 403, 'AD user must be rejected from local TOTP setup');

  const totpSetupRes = await invokeAuthedCiamReq('POST', '/api/auth/totp/setup', extTotpUserObj);
  assert.strictEqual(totpSetupRes.statusCode, 200);
  assert.ok(totpSetupRes.body.qr_svg && totpSetupRes.body.manual_secret && totpSetupRes.body.otpauth_uri);

  // Sanitized user doc must NEVER expose TOTP secrets
  const extTotpSanitizedBefore = await invokeCollectionsRoute('GET', '/api/v1/db/users/ext.totp01', 'admin');
  assert.strictEqual(extTotpSanitizedBefore.body.data.totp_pending_secret_enc, undefined);
  assert.strictEqual(extTotpSanitizedBefore.body.data.totp_secret_enc, undefined);

  const enrolledSecret = totpSetupRes.body.manual_secret.replace(/\s+/g, '');
  const enrollCode = totpMod.generateTotpCode(enrolledSecret);
  const totpVerifySetupRes = await invokeAuthedCiamReq('POST', '/api/auth/totp/verify-setup', extTotpUserObj, {
    body: { totp_code: enrollCode }
  });
  assert.strictEqual(totpVerifySetupRes.statusCode, 200, 'Valid TOTP enrollment code must activate TOTP');
  assert.strictEqual(totpVerifySetupRes.body.totp_enabled, true);
  assert.strictEqual(totpVerifySetupRes.body.preferred_2fa_method, 'totp');

  const extTotpSanitizedAfter = await invokeCollectionsRoute('GET', '/api/v1/db/users/ext.totp01', 'admin');
  assert.strictEqual(extTotpSanitizedAfter.body.data.totp_enabled, true);
  assert.strictEqual(extTotpSanitizedAfter.body.data.totp_secret_enc, undefined, 'totp_secret_enc must NEVER leak');
  assert.strictEqual(extTotpSanitizedAfter.body.data.totp_last_used_step, undefined);

  // Step 1: Login with password -> returns both ['totp', 'email']
  const totpLoginRes = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'ext.totp01',
      password: 'TotpPass!2026',
      client_elapsed_ms: 1000
    }
  });
  assert.strictEqual(totpLoginRes.statusCode, 200);
  assert.strictEqual(totpLoginRes.body.otp_required, true);
  assert.strictEqual(totpLoginRes.body.method, 'totp');
  assert.deepStrictEqual(totpLoginRes.body.available_methods, ['totp', 'email']);
  assert.strictEqual(totpLoginRes.body.trusted_device_enabled, false, 'Remember Device MUST default to disabled (fail-closed)');
  const totpPreAuth = totpLoginRes.body.pre_auth_token;

  // When trusted_device_enabled is disabled (default) or missing, remember_device=true must NOT issue cookie
  await db.updateDoc('users', 'ext.totp01', { totp_last_used_step: Math.floor(Date.now() / 30000) - 2 }, 'test');
  const defaultOffVerifyRes = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'ext.totp01',
      otp_code: totpMod.generateTotpCode(enrolledSecret),
      method: 'totp',
      pre_auth_token: totpPreAuth,
      remember_device: true,
      trust_days: 14
    }
  });
  assert.strictEqual(defaultOffVerifyRes.statusCode, 200);
  assert.strictEqual(defaultOffVerifyRes.body.trusted_device_issued, false, 'Remember Device disabled by default must NOT issue trusted cookie');
  const defaultOffCookies = extractCookiesMap(defaultOffVerifyRes.headers);
  assert.strictEqual(defaultOffCookies.apex_trusted_device, undefined, 'No apex_trusted_device cookie when disabled');

  // Also test fail-closed when trusted_device_enabled setting is blank/unset
  await db.updateSystemSettings({ trusted_device_enabled: '' }, 'admin');
  const blankTdCfg = await invokeCiamReq('GET', '/api/auth/sso/config');
  assert.strictEqual(blankTdCfg.body.trusted_device_enabled, false, 'Unset/blank trusted_device_enabled must fail closed to false');

  // Enable Trusted Device explicitly for Trusted Device lifecycle tests, then re-login
  await db.updateSystemSettings({ trusted_device_enabled: 'true' }, 'admin');
  const totpLoginForTd = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'ext.totp01',
      password: 'TotpPass!2026',
      client_elapsed_ms: 1000
    }
  });
  assert.strictEqual(totpLoginForTd.body.trusted_device_enabled, true);
  const totpPreAuth2 = totpLoginForTd.body.pre_auth_token;

  // Replay of enrollment TOTP code in same step must fail
  const replayLoginOtp = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      identifier: 'ext.totp01',
      otp_code: enrollCode,
      method: 'totp',
      pre_auth_token: totpPreAuth2
    }
  });
  assert.strictEqual(replayLoginOtp.statusCode, 401, 'Replayed TOTP code must be rejected');

  // Switch on the fly to Email OTP using the SAME pre_auth_token
  const switchToEmailReq = await invokeCiamReq('POST', '/api/auth/otp/request', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.totp01', purpose: 'login_2fa', pre_auth_token: totpPreAuth2 }
  });
  assert.strictEqual(switchToEmailReq.statusCode, 200, 'TOTP user must be able to request Email OTP fallback during 2FA');

  await db.updateDoc('users', 'ext.totp01', { totp_last_used_step: Math.floor(Date.now() / 30000) - 2 }, 'test');
  const currentTotpCode = totpMod.generateTotpCode(enrolledSecret);

  const verifyTotpAndTrust = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: {
      'x-forwarded-for': '127.0.0.1',
      'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1'
    },
    body: {
      identifier: 'ext.totp01',
      otp_code: currentTotpCode,
      method: 'totp',
      pre_auth_token: totpPreAuth2,
      remember_device: true,
      trust_days: 10
    }
  });
  assert.strictEqual(verifyTotpAndTrust.statusCode, 200, 'Valid TOTP + remember_device=true must succeed');
  assert.strictEqual(verifyTotpAndTrust.body.method, 'totp');
  assert.strictEqual(verifyTotpAndTrust.body.trusted_device_issued, true);
  assert.strictEqual(verifyTotpAndTrust.body.trusted_device_days, 10);

  const tdCookies = extractCookiesMap(verifyTotpAndTrust.headers);
  assert.ok(tdCookies.apex_session?.value, 'Must issue apex_session cookie');
  assert.ok(tdCookies.apex_trusted_device?.value, 'Must issue apex_trusted_device cookie');
  assert.ok(/Max-Age=864000/i.test(tdCookies.apex_trusted_device.raw), '10-day trusted cookie must have Max-Age=864000');

  // Switch preferred_2fa_method to email via self-service
  const prefEmailRes = await invokeAuthedCiamReq('POST', '/api/auth/2fa/preference', extTotpUserObj, {
    body: { method: 'email' }
  });
  assert.strictEqual(prefEmailRes.statusCode, 200);
  assert.strictEqual(prefEmailRes.body.preferred_2fa_method, 'email');

  // 14c. Trusted Device (7-14 Days) Bypass, Tamper Guard, Clamping & Auto-Revocation
  // Login WITH trusted device cookie -> bypasses 2FA
  const trustedLoginBypass = await invokeCiamReq('POST', '/api/auth/login', {
    headers: {
      'x-forwarded-for': '127.0.0.1',
      cookie: `apex_trusted_device=${tdCookies.apex_trusted_device.value}`
    },
    body: {
      username: 'ext.totp01',
      password: 'TotpPass!2026',
      client_elapsed_ms: 1000
    }
  });
  assert.strictEqual(trustedLoginBypass.statusCode, 200);
  assert.strictEqual(trustedLoginBypass.body.trusted_device_used, true, 'Valid trusted device cookie must bypass 2FA');
  assert.strictEqual(Boolean(trustedLoginBypass.body.otp_required), false);

  // Tampered trusted device cookie -> MUST still require 2FA
  const tamperedTdLogin = await invokeCiamReq('POST', '/api/auth/login', {
    headers: {
      'x-forwarded-for': '127.0.0.1',
      cookie: `apex_trusted_device=${tdCookies.apex_trusted_device.value}tampered`
    },
    body: {
      username: 'ext.totp01',
      password: 'TotpPass!2026',
      client_elapsed_ms: 1000
    }
  });
  assert.strictEqual(tamperedTdLogin.statusCode, 200);
  assert.strictEqual(tamperedTdLogin.body.otp_required, true, 'Tampered trusted device cookie must NOT bypass 2FA');

  // Valid trusted device cookie + WRONG password -> MUST still reject 401
  const wrongPwdWithTd = await invokeCiamReq('POST', '/api/auth/login', {
    headers: {
      'x-forwarded-for': '127.0.0.1',
      cookie: `apex_trusted_device=${tdCookies.apex_trusted_device.value}`
    },
    body: {
      username: 'ext.totp01',
      password: 'WrongPassword!99',
      client_elapsed_ms: 1000
    }
  });
  assert.strictEqual(wrongPwdWithTd.statusCode, 401, 'Trusted device must NEVER bypass password verification');

  // List & revoke trusted device via self-service
  const listTdRes = await invokeAuthedCiamReq('GET', '/api/auth/trusted-devices', extTotpUserObj, {
    headers: { cookie: `apex_trusted_device=${tdCookies.apex_trusted_device.value}` }
  });
  assert.strictEqual(listTdRes.statusCode, 200);
  assert.strictEqual(listTdRes.body.trusted_devices.length, 1);
  assert.strictEqual(listTdRes.body.trusted_devices[0].is_current, true);
  assert.strictEqual(listTdRes.body.trusted_devices[0].trust_days, 10);

  const revokeOneTd = await invokeAuthedCiamReq(
    'DELETE',
    `/api/auth/trusted-devices/${listTdRes.body.trusted_devices[0].device_id}`,
    extTotpUserObj,
    { headers: { cookie: `apex_trusted_device=${tdCookies.apex_trusted_device.value}` } }
  );
  assert.strictEqual(revokeOneTd.statusCode, 200);

  const afterRevokeLogin = await invokeCiamReq('POST', '/api/auth/login', {
    headers: {
      'x-forwarded-for': '127.0.0.1',
      cookie: `apex_trusted_device=${tdCookies.apex_trusted_device.value}`
    },
    body: {
      username: 'ext.totp01',
      password: 'TotpPass!2026',
      client_elapsed_ms: 1000
    }
  });
  assert.strictEqual(afterRevokeLogin.body.otp_required, true, 'Revoked trusted device must require 2FA again');

  // Clamp trust_days out of bounds (e.g., 99 -> 14, 1 -> 7)
  const clampedSettingRes = await invokeAdminCiamReq('POST', '/api/settings/ciam-sso', {
    body: { trusted_device_enabled: true, trusted_device_days: 99 }
  });
  assert.strictEqual(clampedSettingRes.statusCode, 200);
  const getSettingsAfterClamp = await invokeAdminCiamReq('GET', '/api/settings/ciam-sso');
  assert.strictEqual(getSettingsAfterClamp.body.trusted_device_days, 14, 'trusted_device_days must clamp max to 14');

  // Password change must auto-revoke all trusted devices for the user
  await db.saveTrustedDevice({
    deviceId: 'pw_change_td_test',
    userId: 'ext.totp01',
    uid: 'ext.totp01',
    username: 'ext.totp01',
    email: 'totp01@contractor.co.th',
    tokenHash: 'dummyhash123456',
    deviceLabel: 'Chrome · Android',
    trustDays: 7,
    expiresAt: Date.now() + 7 * 86400 * 1000
  });
  const tdBeforePwChange = await db.listUserTrustedDevices('ext.totp01');
  assert.strictEqual(tdBeforePwChange.length, 1);
  const pwChangeRevokeRes = await invokeAuthedCiamReq('POST', '/api/auth/local/change-password', extTotpUserObj, {
    body: { old_password: 'TotpPass!2026', new_password: 'TotpPass!2027' }
  });
  assert.strictEqual(pwChangeRevokeRes.statusCode, 200);
  const tdAfterPwChange = await db.listUserTrustedDevices('ext.totp01');
  assert.strictEqual(tdAfterPwChange.length, 0, 'Changing local password must auto-revoke all trusted devices');
  await db.updateDoc('users', 'ext.totp01', { password_hash: db.hashPassword('TotpPass!2026') }, 'test');

  // Restore fail-closed default trusted_device_enabled = false after Trusted Device tests
  await db.updateSystemSettings({ trusted_device_enabled: 'false' }, 'admin');

  // Admin reset TOTP
  const adminResetTotpRes = await invokeAdminCiamReq('POST', '/api/v1/users/ext.totp01/reset-totp');
  assert.strictEqual(adminResetTotpRes.statusCode, 200);
  const afterAdminResetUser = await db.getDoc('users', 'ext.totp01');
  assert.strictEqual(afterAdminResetUser.totp_enabled, false);
  assert.strictEqual(afterAdminResetUser.totp_secret_enc, null);

  // 14d. Strict Calendar Validation & Account Expiry Non-Resurrection (2-Device Test)
  const adminExpiryAttempt = await invokeCollectionsRoute('PATCH', '/api/v1/db/users/admin', 'admin', {
    account_expires_at: '2025-01-01'
  });
  assert.strictEqual(adminExpiryAttempt.statusCode, 403, 'Primary admin must reject account_expires_at');

  // Reject impossible calendar dates (no silent rollover to March 1 / May 1)
  for (const badDate of ['2027-02-29', '2027-02-29T12:00:00Z', '2026-04-31', '2026-02-30', '2026-13-01']) {
    const badDateRes = await invokeCollectionsRoute('PATCH', '/api/v1/db/users/ext.totp01', 'admin', {
      account_expires_at: badDate
    });
    assert.strictEqual(badDateRes.statusCode, 400, `Impossible date ${badDate} must be rejected with 400`);
    assert.strictEqual(badDateRes.body.error, 'invalid_expiry_date');
  }
  const leapYearRes = await invokeCollectionsRoute('PATCH', '/api/v1/db/users/ext.totp01', 'admin', {
    account_expires_at: '2028-02-29'
  });
  assert.strictEqual(leapYearRes.statusCode, 200, 'Valid leap-year date 2028-02-29 must be accepted');

  // 2-Device Session Non-Resurrection Test across Account Expiry -> Renewal:
  // Device 1 & Device 2 both hold active sessions while account_expires_at is active;
  // Account expires (Device 2 makes ZERO requests while expired);
  // Admin renews account_expires_at to future date -> BOTH Device 1 & Device 2 old sessions MUST remain invalid!
  await db.updateSystemSettings({ require_totp_first_login: 'false' }, 'admin');
  const dev1Login = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { username: 'ext.totp01', password: 'TotpPass!2026', client_elapsed_ms: 1000 }
  });
  assert.strictEqual(dev1Login.body.otp_required, true);
  const dev1Otp = await notifier.createAndSendOtpChallenge(await db.getDoc('users', 'ext.totp01'), 'login_2fa', '127.0.0.1');
  const dev1Verify = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.totp01', otp_code: dev1Otp.otp_code, method: 'email', pre_auth_token: dev1Login.body.pre_auth_token }
  });
  const dev1Sess = extractCookiesMap(dev1Verify.headers).apex_session?.value;
  assert.ok(dev1Sess, 'Device 1 session must be issued');

  const dev2Login = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { username: 'ext.totp01', password: 'TotpPass!2026', client_elapsed_ms: 1000 }
  });
  const dev2Otp = await notifier.createAndSendOtpChallenge(await db.getDoc('users', 'ext.totp01'), 'login_2fa', '127.0.0.1');
  const dev2Verify = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.totp01', otp_code: dev2Otp.otp_code, method: 'email', pre_auth_token: dev2Login.body.pre_auth_token }
  });
  const dev2Sess = extractCookiesMap(dev2Verify.headers).apex_session?.value;
  assert.ok(dev2Sess, 'Device 2 session must be issued');

  async function probeSessionAuth(sessToken, ip = '203.0.113.88') {
    const req = {
      method: 'GET',
      path: '/api/v1/bootstrap',
      url: '/api/v1/bootstrap',
      originalUrl: '/api/v1/bootstrap',
      headers: { cookie: `apex_session=${sessToken}`, 'x-forwarded-for': ip }
    };
    let status = 200;
    let body = null;
    const headers = {};
    const res = {
      setHeader(k, v) { headers[k] = v; },
      status(c) { status = c; return this; },
      json(b) { body = b; return this; }
    };
    await new Promise((resolve, reject) => {
      rbac.resolveRequestUser(req, res, err => {
        if (err) return reject(err);
        rbac.enforceApiAuthentication(req, res, () => resolve());
        if (status === 401) resolve();
      });
    });
    return { status, body, headers };
  }

  // Both Device 1 and Device 2 work before expiry
  assert.strictEqual((await probeSessionAuth(dev1Sess)).status, 200, 'Device 1 active before expiry');
  assert.strictEqual((await probeSessionAuth(dev2Sess)).status, 200, 'Device 2 active before expiry');

  // Simulate natural expiry (clock crosses account_expires_at without admin touching user doc yet)
  const pastIso = new Date(Date.now() - 3600 * 1000).toISOString();
  const futureDateStr = new Date(Date.now() + 30 * 86400 * 1000).toISOString().slice(0, 10);
  await db.updateDoc('users', 'ext.totp01', { account_expires_at: pastIso }, 'clock-sim');

  // Device 1 hits server while expired -> evicted (401 account_expired); Device 2 stays completely idle/unused!
  const dev1ExpiredProbe = await probeSessionAuth(dev1Sess);
  assert.strictEqual(dev1ExpiredProbe.status, 401, 'Expired account Device 1 session must return 401');
  assert.strictEqual(dev1ExpiredProbe.headers['X-Session-Expired'], 'account_expired');
  assert.strictEqual(dev1ExpiredProbe.body.error, 'account_expired');

  // Login & OTP request while expired must return 403 account_expired
  const accExpiredLoginRes = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'ext.totp01',
      password: 'TotpPass!2026',
      client_elapsed_ms: 1000
    }
  });
  assert.strictEqual(accExpiredLoginRes.statusCode, 403);
  assert.strictEqual(accExpiredLoginRes.body.error, 'account_expired');
  assert.strictEqual(accExpiredLoginRes.body.code, 'ACCOUNT-EXPIRED');

  const expiredOtpReqRes = await invokeCiamReq('POST', '/api/auth/otp/request', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.totp01', purpose: 'login_2fa' }
  });
  assert.strictEqual(expiredOtpReqRes.statusCode, 403);
  assert.strictEqual(expiredOtpReqRes.body.error, 'account_expired');

  const expLogs = await db.getAuditLogs(20);
  assert.ok(expLogs.some(l => l.event_code === 'ACCOUNT-EXPIRED' && l.actor_id === 'ext.totp01'), 'ACCOUNT-EXPIRED audit log must be recorded');

  // Now Admin extends expiry to future date -> BOTH old Device 1 AND unused Device 2 sessions MUST stay rejected!
  const extendPatch = await invokeCollectionsRoute('PATCH', '/api/v1/db/users/ext.totp01', 'admin', {
    account_expires_at: futureDateStr
  });
  assert.strictEqual(extendPatch.statusCode, 200);
  assert.strictEqual(extendPatch.body.data.account_expired, false);

  assert.strictEqual((await probeSessionAuth(dev1Sess)).status, 401, 'Old Device 1 session MUST NOT resurrect after renewal');
  assert.strictEqual((await probeSessionAuth(dev2Sess)).status, 401, 'Unused old Device 2 session MUST NOT resurrect after renewal');

  // Even if an un-evicted stale session row existed from before sessions_invalidated_at, epoch guard rejects it
  const staleEpochSess = 'stale_pre_renewal_session';
  const staleEpochPayload = {
    userId: 'ext.totp01',
    uid: 'ext.totp01',
    username: 'ext.totp01',
    email: 'totp01@contractor.co.th',
    authMethod: 'local_otp_2fa',
    authenticatedAt: new Date(Date.now() - 60000).toISOString(),
    lastActivityAt: Date.now(),
    expiresAt: Date.now() + 3600 * 1000
  };
  rbac.ssoSessions.set(staleEpochSess, staleEpochPayload);
  await db.saveSession(staleEpochSess, staleEpochPayload);
  const staleEpochProbe = await probeSessionAuth(staleEpochSess);
  assert.strictEqual(staleEpochProbe.status, 401, 'Pre-renewal session epoch must be rejected even if DB row survived');
  assert.strictEqual(staleEpochProbe.headers['X-Session-Expired'], 'session_revoked');

  // Fresh login after renewal requires MFA and succeeds cleanly after OTP verification
  const extendedLoginRes = await invokeCiamReq('POST', '/api/auth/login', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: {
      username: 'ext.totp01',
      password: 'TotpPass!2026',
      client_elapsed_ms: 1000
    }
  });
  assert.strictEqual(extendedLoginRes.statusCode, 200, 'Extending account_expires_at to future must allow fresh login');
  assert.strictEqual(extendedLoginRes.body.otp_required, true, 'Fresh login after renewal must still require MFA');
  const freshMfaOtp = await notifier.createAndSendOtpChallenge(await db.getDoc('users', 'ext.totp01'), 'login_2fa', '127.0.0.1');
  const freshMfaVerify = await invokeCiamReq('POST', '/api/auth/otp/verify', {
    headers: { 'x-forwarded-for': '127.0.0.1' },
    body: { identifier: 'ext.totp01', otp_code: freshMfaOtp.otp_code, method: 'email', pre_auth_token: extendedLoginRes.body.pre_auth_token }
  });
  assert.strictEqual(freshMfaVerify.statusCode, 200);
  const freshSessAfterRenewal = extractCookiesMap(freshMfaVerify.headers).apex_session?.value;
  assert.strictEqual((await probeSessionAuth(freshSessAfterRenewal)).status, 200, 'New session issued after renewal + MFA must work');
  await db.updateSystemSettings({ require_totp_first_login: 'true' }, 'admin');

  console.log(' [OK] External 2FA (TOTP + Email OTP), Account Expiry & Trusted Device (7-14d) verified');

  // 15. CIAM v2.19.0 Launch-Origin Login/Logout & Idle Timeout Full Logout
  const prevSettingsSnapshot = await db.getSystemSettings();
  try {
    await db.updateSystemSettings(
      {
        ciam_enabled: 'true',
        break_glass_enabled: 'false',
        ciam_issuer_url: 'https://ciam.windowasia.com',
        app_domain: 'https://apex.windowasia.com',
        ciam_idle_timeout_minutes: '15'
      },
      'admin'
    );

    // 15a. /auth/start preserves launch=portal vs direct
    const startPortalRes = await invokeCiamReq('GET', '/auth/start', { query: { launch: 'portal' } });
    assert.strictEqual(startPortalRes.statusCode, 302);
    assert.strictEqual(startPortalRes.redirectedTo, '/api/auth/sso/login?launch=portal');

    const startDirectRes = await invokeCiamReq('GET', '/auth/start');
    assert.strictEqual(startDirectRes.statusCode, 302);
    assert.strictEqual(startDirectRes.redirectedTo, '/api/auth/sso/login');

    // 15b. active_sessions persistence of launchOrigin across memory cache eviction
    const portalSessId = 'v219_portal_sso_sess';
    const directSessId = 'v219_direct_sso_sess';
    const localSessId = 'v219_local_sess';

    await db.saveSession(portalSessId, {
      userId: 'admin',
      uid: 'admin',
      username: 'admin',
      email: 'admin@windowasia.com',
      authMethod: 'ciam_sso',
      launchOrigin: 'portal',
      authenticatedAt: new Date().toISOString(),
      lastActivityAt: Date.now(),
      expiresAt: Date.now() + 3600 * 1000
    });
    await db.saveSession(directSessId, {
      userId: 'admin',
      uid: 'admin',
      username: 'admin',
      email: 'admin@windowasia.com',
      authMethod: 'ciam_sso',
      launchOrigin: 'direct',
      authenticatedAt: new Date().toISOString(),
      lastActivityAt: Date.now(),
      expiresAt: Date.now() + 3600 * 1000
    });
    await db.saveSession(localSessId, {
      userId: 'admin',
      uid: 'admin',
      username: 'admin',
      email: 'admin@windowasia.com',
      authMethod: 'local_credentials',
      launchOrigin: 'direct',
      authenticatedAt: new Date().toISOString(),
      lastActivityAt: Date.now(),
      expiresAt: Date.now() + 3600 * 1000
    });

    // Clear in-memory cache and verify DB getSession retains launchOrigin
    rbac.ssoSessions.delete(portalSessId);
    rbac.ssoSessions.delete(directSessId);
    const loadedPortal = await db.getSession(portalSessId);
    const loadedDirect = await db.getSession(directSessId);
    assert.strictEqual(loadedPortal.launchOrigin, 'portal', 'DB getSession must preserve launchOrigin=portal');
    assert.strictEqual(loadedDirect.launchOrigin, 'direct', 'DB getSession must preserve launchOrigin=direct');

    async function invokeLogoutPipeline(method, reqPath, { headers = {}, body = null, query = {} } = {}) {
      return new Promise((resolve, reject) => {
        const normalizedHeaders = {};
        for (const [k, v] of Object.entries(headers || {})) {
          normalizedHeaders[String(k).toLowerCase()] = v;
        }
        const req = {
          method,
          path: reqPath,
          url: reqPath,
          originalUrl: reqPath,
          protocol: 'https',
          query,
          headers: normalizedHeaders,
          body,
          get(name) {
            return normalizedHeaders[String(name || '').toLowerCase()] || '';
          }
        };
        const res = {
          statusCode: 200,
          headers: {},
          body: null,
          redirectedTo: null,
          setHeader(k, v) {
            this.headers[k] = v;
          },
          status(code) {
            this.statusCode = code;
            return this;
          },
          redirect(codeOrUrl, maybeUrl) {
            if (typeof codeOrUrl === 'number') {
              this.statusCode = codeOrUrl;
              this.redirectedTo = maybeUrl;
            } else {
              this.statusCode = 302;
              this.redirectedTo = codeOrUrl;
            }
            resolve({ statusCode: this.statusCode, headers: this.headers, body: this.body, redirectedTo: this.redirectedTo });
            return this;
          },
          json(payload) {
            this.body = payload;
            resolve({ statusCode: this.statusCode, headers: this.headers, body: payload, redirectedTo: this.redirectedTo });
            return this;
          }
        };
        rbac.resolveRequestUser(req, res, err => {
          if (err) return reject(err);
          rbac.enforceApiAuthentication(req, res, () => {
            ciamRouter.handle(req, res, () => {
              resolve({ statusCode: res.statusCode, headers: res.headers, body: res.body, redirectedTo: res.redirectedTo });
            });
          });
        });
      });
    }

    // 15c. Direct SSO manual logout -> full_logout=1
    const directLogoutRes = await invokeLogoutPipeline('POST', '/api/auth/sso/logout', {
      headers: { cookie: `apex_session=${directSessId}`, 'x-forwarded-for': '203.0.113.88' }
    });
    assert.strictEqual(directLogoutRes.statusCode, 200);
    assert.strictEqual(directLogoutRes.body.is_sso, true);
    assert.strictEqual(directLogoutRes.body.launch_origin, 'direct');
    assert.strictEqual(
      directLogoutRes.body.redirect_uri,
      'https://ciam.windowasia.com/api/v1/oauth/logout?full_logout=1&post_logout_redirect_uri=https%3A%2F%2Fapex.windowasia.com%2F'
    );

    // 15d. Portal SSO manual logout (memory cache cleared -> loaded from DB) -> return_to_portal=1
    rbac.ssoSessions.delete(portalSessId);
    const portalLogoutRes = await invokeLogoutPipeline('POST', '/api/auth/sso/logout', {
      headers: { cookie: `apex_session=${portalSessId}`, 'x-forwarded-for': '203.0.113.89' }
    });
    assert.strictEqual(portalLogoutRes.statusCode, 200);
    assert.strictEqual(portalLogoutRes.body.is_sso, true);
    assert.strictEqual(portalLogoutRes.body.launch_origin, 'portal');
    assert.strictEqual(
      portalLogoutRes.body.redirect_uri,
      'https://ciam.windowasia.com/api/v1/oauth/logout?return_to_portal=1&post_logout_redirect_uri=https%3A%2F%2Fapex.windowasia.com%2F'
    );

    // 15e. Idle timeout logout for Portal SSO -> full_logout=1&reason=idle_timeout even after resolveRequestUser evicts expired session
    const expiredPortalIdleSessId = 'v219_expired_portal_idle';
    const expiredPortalPayload = {
      userId: 'admin',
      uid: 'admin',
      username: 'admin',
      email: 'admin@windowasia.com',
      authMethod: 'ciam_sso',
      launchOrigin: 'portal',
      authenticatedAt: new Date(Date.now() - 40 * 60 * 1000).toISOString(),
      lastActivityAt: Date.now() - 20 * 60 * 1000, // > 15m idle limit
      expiresAt: Date.now() + 3600 * 1000
    };
    rbac.ssoSessions.set(expiredPortalIdleSessId, expiredPortalPayload);
    await db.saveSession(expiredPortalIdleSessId, expiredPortalPayload);

    const idlePortalLogoutRes = await invokeLogoutPipeline('POST', '/api/auth/sso/logout', {
      headers: { cookie: `apex_session=${expiredPortalIdleSessId}`, 'x-forwarded-for': '203.0.113.90' },
      body: { reason: 'idle_timeout' }
    });
    assert.strictEqual(idlePortalLogoutRes.statusCode, 200);
    assert.strictEqual(idlePortalLogoutRes.body.is_sso, true, 'Expired SSO session metadata must survive into logout handler');
    assert.strictEqual(idlePortalLogoutRes.body.launch_origin, 'portal');
    assert.strictEqual(
      idlePortalLogoutRes.body.redirect_uri,
      'https://ciam.windowasia.com/api/v1/oauth/logout?full_logout=1&reason=idle_timeout&post_logout_redirect_uri=https%3A%2F%2Fapex.windowasia.com%2F%3Freason%3Didle_timeout'
    );

    // 15f. Local session manual & idle timeout logout while ciam_enabled=true -> stays on APEX ('/' and '/?reason=idle_timeout')
    const localManualLogoutRes = await invokeLogoutPipeline('POST', '/api/auth/sso/logout', {
      headers: { cookie: `apex_session=${localSessId}`, 'x-forwarded-for': '203.0.113.91' }
    });
    assert.strictEqual(localManualLogoutRes.statusCode, 200);
    assert.strictEqual(localManualLogoutRes.body.is_sso, false);
    assert.strictEqual(localManualLogoutRes.body.redirect_uri, '/');

    const localIdleSessId = 'v219_local_idle_sess';
    await db.saveSession(localIdleSessId, {
      userId: 'admin',
      uid: 'admin',
      username: 'admin',
      email: 'admin@windowasia.com',
      authMethod: 'local_credentials',
      launchOrigin: 'direct',
      authenticatedAt: new Date().toISOString(),
      lastActivityAt: Date.now(),
      expiresAt: Date.now() + 3600 * 1000
    });
    const localIdleLogoutRes = await invokeLogoutPipeline('POST', '/api/auth/sso/logout', {
      headers: { cookie: `apex_session=${localIdleSessId}`, 'x-forwarded-for': '203.0.113.92' },
      body: { reason: 'idle_timeout' }
    });
    assert.strictEqual(localIdleLogoutRes.statusCode, 200);
    assert.strictEqual(localIdleLogoutRes.body.is_sso, false);
    assert.strictEqual(localIdleLogoutRes.body.redirect_uri, '/?reason=idle_timeout');

    // 15g. Break-Glass active SSO logout -> stays on APEX ('/')
    await db.updateSystemSettings({ break_glass_enabled: 'true' }, 'admin');
    const bgSsoSessId = 'v219_bg_sso_sess';
    await db.saveSession(bgSsoSessId, {
      userId: 'admin',
      uid: 'admin',
      username: 'admin',
      email: 'admin@windowasia.com',
      authMethod: 'ciam_sso',
      launchOrigin: 'portal',
      authenticatedAt: new Date().toISOString(),
      lastActivityAt: Date.now(),
      expiresAt: Date.now() + 3600 * 1000
    });
    const bgLogoutRes = await invokeLogoutPipeline('POST', '/api/auth/sso/logout', {
      headers: { cookie: `apex_session=${bgSsoSessId}`, 'x-forwarded-for': '203.0.113.93' }
    });
    assert.strictEqual(bgLogoutRes.statusCode, 200);
    assert.strictEqual(bgLogoutRes.body.is_sso, true);
    assert.strictEqual(bgLogoutRes.body.redirect_uri, '/');

    // 15h. Verify SSO-03 audit logs record reason, launch_origin, auth_method & non-empty ip_address
    const sso03Logs = (await db.getAuditLogs(30)).filter(l => l.event_code === 'SSO-03');
    assert.ok(sso03Logs.some(l => l.details?.launch_origin === 'portal' && l.details?.reason === 'manual' && l.details?.auth_method === 'ciam_sso' && l.ip_address));
    assert.ok(sso03Logs.some(l => l.details?.launch_origin === 'direct' && l.details?.reason === 'idle_timeout' && l.details?.auth_method === 'local_credentials' && l.ip_address));
    assert.ok(sso03Logs.some(l => l.details?.launch_origin === 'portal' && l.details?.reason === 'idle_timeout' && l.details?.auth_method === 'ciam_sso' && l.ip_address));

    console.log(' [OK] CIAM v2.19.0 Launch-Origin Login/Logout & Idle Timeout Full Logout verified');
  } finally {
    await db.updateSystemSettings(
      {
        ciam_enabled: prevSettingsSnapshot.ciam_enabled || 'false',
        break_glass_enabled: prevSettingsSnapshot.break_glass_enabled || 'false',
        ciam_issuer_url: prevSettingsSnapshot.ciam_issuer_url || 'https://ciam.windowasia.com',
        app_domain: prevSettingsSnapshot.app_domain || 'https://apex.windowasia.com',
        ciam_idle_timeout_minutes: prevSettingsSnapshot.ciam_idle_timeout_minutes || '30'
      },
      'admin'
    );
  }

  // 16. Forced First-Login Google Authenticator (TOTP) Enrollment & %20 otpauth URI
  const totpSec16 = require('../app/src/security/totp');
  const origSettings16 = await db.getSystemSettings();
  try {
    // 16a. Default setting must be true + %20 RFC 3986 issuer encoding
    assert.strictEqual(origSettings16.require_totp_first_login !== 'false', true, 'require_totp_first_login must default to true');
    const cleanUri16 = totpSec16.buildOtpAuthUri({
      issuer: 'APEX Window Asia',
      accountName: 'ext.firsttotp',
      secretBase32: totpSec16.generateTotpSecret(20)
    });
    assert.ok(cleanUri16.includes('issuer=APEX%20Window%20Asia'), 'otpauth URI must encode spaces as %20 in issuer');
    assert.strictEqual(cleanUri16.includes('issuer=APEX+Window+Asia'), false, 'otpauth URI must not use + for spaces');

    await db.updateSystemSettings({ require_totp_first_login: 'true', login_otp_external: 'false', trusted_device_enabled: 'false' }, 'admin');

    // 16b. SECURITY REGRESSION (PR #17): Existing Email-OTP account MUST NOT bind TOTP or get session with password alone!
    const firstTotpCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
      name: 'First Login TOTP User',
      username: 'ext.firsttotp',
      email: 'firsttotp@contractor.co.th',
      department: 'External Installers',
      role: 'contractor',
      kind: 'external',
      company: 'First TOTP Co',
      team: 'T01',
      projects: ['P2601'],
      password: 'FirstTotp!2026',
      otp_enabled: true
    });
    assert.strictEqual(firstTotpCreate.statusCode, 201);

    const firstLoginRes = await invokeCiamReq('POST', '/api/auth/login', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: {
        username: 'ext.firsttotp',
        password: 'FirstTotp!2026',
        client_elapsed_ms: 1000
      }
    });
    assert.strictEqual(firstLoginRes.statusCode, 200);
    assert.strictEqual(firstLoginRes.body.status, 'otp_required', 'Existing Email-OTP account must require existing Email OTP first');
    assert.strictEqual(firstLoginRes.body.method, 'email');
    assert.strictEqual(firstLoginRes.body.totp_enrollment_after_otp, true, 'Must signal TOTP enrollment only after Email OTP succeeds');
    assert.strictEqual(Boolean(firstLoginRes.body.totp_enrollment_required), false, 'Password-only login must NOT trigger TOTP QR enrollment');
    assert.strictEqual(firstLoginRes.body.qr_svg, undefined, 'Password-only login must NOT return QR SVG');
    assert.strictEqual(firstLoginRes.body.manual_secret, undefined, 'Password-only login must NOT return TOTP secret');
    assert.strictEqual(firstLoginRes.body.otpauth_uri, undefined, 'Password-only login must NOT return otpauth URI');
    const pwdOnlyPreAuth = firstLoginRes.body.pre_auth_token;
    assert.ok(pwdOnlyPreAuth, 'Login challenge must issue pre_auth_token');
    const firstLoginCookie = String(firstLoginRes.headers['Set-Cookie'] || firstLoginRes.headers['set-cookie'] || '');
    assert.strictEqual(/apex_session=/i.test(firstLoginCookie), false, 'Password-only login must NOT issue apex_session');
    assert.ok(/apex_otp_challenge=/.test(firstLoginCookie), 'Login challenge must set HttpOnly apex_otp_challenge cookie');

    // Raw DB state after password alone must NOT have pending TOTP secret or enrollment marker
    const rawAfterPwdOnly = await db.getDoc('users', 'ext.firsttotp');
    assert.ok(!rawAfterPwdOnly.totp_pending_secret_enc, 'Password alone must NOT create totp_pending_secret_enc');
    assert.ok(!rawAfterPwdOnly.totp_enroll_verified_at, 'Password alone must NOT set totp_enroll_verified_at');

    // Calling enroll-first-login with password-only pre_auth_token MUST FAIL with 403 otp_verification_required
    const directEnrollBlocked = await invokeCiamReq('POST', '/api/auth/totp/enroll-first-login', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: { identifier: 'ext.firsttotp', totp_code: '123456', pre_auth_token: pwdOnlyPreAuth }
    });
    assert.strictEqual(directEnrollBlocked.statusCode, 403, 'Password-only token must be rejected from TOTP enrollment');
    assert.strictEqual(directEnrollBlocked.body.error, 'otp_verification_required');
    assert.strictEqual(/apex_session=/i.test(String(directEnrollBlocked.headers['Set-Cookie'] || directEnrollBlocked.headers['set-cookie'] || '')), false);
    assert.strictEqual(Boolean((await db.getDoc('users', 'ext.firsttotp')).totp_enabled), false);

    // 16c. Existing Email OTP succeeds -> rotates pre_auth_token -> issues TOTP QR (still NO apex_session!)
    const resendExistingOtp = await invokeCiamReq('POST', '/api/auth/otp/request', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: { identifier: 'ext.firsttotp', purpose: 'login_2fa', pre_auth_token: pwdOnlyPreAuth }
    });
    assert.strictEqual(resendExistingOtp.statusCode, 200, 'Existing Email-OTP user must be able to request Email OTP');

    const existingEmailOtp = await notifier.createAndSendOtpChallenge(await db.getDoc('users', 'ext.firsttotp'), 'login_2fa', '127.0.0.1');
    const verifyExistingOtpRes = await invokeCiamReq('POST', '/api/auth/otp/verify', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: {
        identifier: 'ext.firsttotp',
        otp_code: existingEmailOtp.otp_code,
        method: 'email',
        pre_auth_token: pwdOnlyPreAuth
      }
    });
    assert.strictEqual(verifyExistingOtpRes.statusCode, 200);
    assert.strictEqual(verifyExistingOtpRes.body.totp_enrollment_required, true, 'Email OTP verification must transition to TOTP enrollment');
    assert.strictEqual(verifyExistingOtpRes.body.email_otp_verified, true);
    assert.strictEqual(verifyExistingOtpRes.body.method, 'totp_enroll');
    assert.ok(verifyExistingOtpRes.body.qr_svg && verifyExistingOtpRes.body.qr_svg.startsWith('<svg '), 'Enrollment response must include QR SVG after Email OTP');
    assert.ok(verifyExistingOtpRes.body.manual_secret, 'Enrollment response must include manual secret after Email OTP');
    assert.ok(verifyExistingOtpRes.body.otpauth_uri.includes('issuer=APEX%20Window%20Asia'));
    const rotatedEnrollPreAuth = verifyExistingOtpRes.body.pre_auth_token;
    assert.ok(rotatedEnrollPreAuth && rotatedEnrollPreAuth !== pwdOnlyPreAuth, 'Email OTP step must rotate pre_auth_token');
    const afterEmailOtpCookie = String(verifyExistingOtpRes.headers['Set-Cookie'] || verifyExistingOtpRes.headers['set-cookie'] || '');
    assert.strictEqual(/apex_session=/i.test(afterEmailOtpCookie), false, 'No apex_session may be issued before TOTP enrollment completes');
    assert.ok(/apex_otp_challenge=/.test(afterEmailOtpCookie), 'Enrollment must rotate HttpOnly apex_otp_challenge cookie');

    // Sanitized user doc must never leak totp_pending_secret_enc, totp_secret_enc, or totp_enroll_verified_at
    const sanitizedPending = await invokeCollectionsRoute('GET', '/api/v1/db/users/ext.firsttotp', 'admin');
    assert.strictEqual(sanitizedPending.body.data.totp_pending_secret_enc, undefined, 'totp_pending_secret_enc must NEVER leak');
    assert.strictEqual(sanitizedPending.body.data.totp_secret_enc, undefined, 'totp_secret_enc must NEVER leak');
    assert.strictEqual(sanitizedPending.body.data.totp_enroll_verified_at, undefined, 'totp_enroll_verified_at must NEVER leak');

    // Old password-only pre_auth_token must be rejected after rotation
    const firstSecret = verifyExistingOtpRes.body.manual_secret.replace(/\s+/g, '');
    const firstCode = totpSec16.generateTotpCode(firstSecret);
    const oldTokenEnroll = await invokeCiamReq('POST', '/api/auth/totp/enroll-first-login', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: { identifier: 'ext.firsttotp', totp_code: firstCode, pre_auth_token: pwdOnlyPreAuth }
    });
    assert.strictEqual(oldTokenEnroll.statusCode, 403, 'Unrotated password-only token must fail after Email OTP rotation');

    // 16d. 2-client isolation, invalid code, valid TOTP activation & subsequent login
    const noTokenEnroll = await invokeCiamReq('POST', '/api/auth/totp/enroll-first-login', {
      headers: { 'x-forwarded-for': '203.0.113.77' },
      body: { identifier: 'ext.firsttotp', totp_code: firstCode }
    });
    assert.strictEqual(noTokenEnroll.statusCode, 403);
    assert.strictEqual(noTokenEnroll.body.error, 'password_verification_required');

    const forgedTokenEnroll = await invokeCiamReq('POST', '/api/auth/totp/enroll-first-login', {
      headers: { 'x-forwarded-for': '203.0.113.77' },
      body: { identifier: 'ext.firsttotp', totp_code: firstCode, pre_auth_token: 'forged_token_123456' }
    });
    assert.strictEqual(forgedTokenEnroll.statusCode, 403);
    assert.strictEqual(forgedTokenEnroll.body.error, 'password_verification_required');

    // Invalid TOTP code must return 401 and log OTP-FAIL
    const badCodeEnroll = await invokeCiamReq('POST', '/api/auth/totp/enroll-first-login', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: { identifier: 'ext.firsttotp', totp_code: firstCode === '000000' ? '111111' : '000000', pre_auth_token: rotatedEnrollPreAuth }
    });
    assert.strictEqual(badCodeEnroll.statusCode, 401);
    assert.strictEqual(badCodeEnroll.body.error, 'invalid_otp');

    // Valid TOTP code + rotated pre_auth_token must activate TOTP, clear markers, issue apex_session & log TOTP-ENROLL
    const okEnroll = await invokeCiamReq('POST', '/api/auth/totp/enroll-first-login', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: { identifier: 'ext.firsttotp', totp_code: firstCode, pre_auth_token: rotatedEnrollPreAuth }
    });
    assert.strictEqual(okEnroll.statusCode, 200);
    assert.strictEqual(okEnroll.body.totp_enabled, true);
    assert.strictEqual(okEnroll.body.preferred_2fa_method, 'totp');
    const enrollCookies = String(okEnroll.headers['Set-Cookie'] || okEnroll.headers['set-cookie'] || '');
    assert.ok(/apex_session=[^;]+/.test(enrollCookies), 'Successful TOTP enrollment after Email OTP must issue apex_session cookie');
    const rawAfterEnroll = await db.getDoc('users', 'ext.firsttotp');
    assert.strictEqual(rawAfterEnroll.totp_enroll_verified_at, null);
    assert.strictEqual(rawAfterEnroll.totp_enroll_verified_via, null);

    const enrollLogs = await db.getAuditLogs(30);
    assert.ok(enrollLogs.some(l => l.event_code === 'OTP-FAIL' && l.actor_id === 'ext.firsttotp'));
    assert.ok(enrollLogs.some(l => l.event_code === 'TOTP-ENROLL' && l.actor_id === 'ext.firsttotp' && l.details?.stage === 'first_login_forced' && l.details?.verified_via === 'email_otp'));

    // Subsequent login must use normal dual-channel TOTP challenge (NOT forced enrollment)
    const nextLogin = await invokeCiamReq('POST', '/api/auth/login', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: { username: 'ext.firsttotp', password: 'FirstTotp!2026', client_elapsed_ms: 1000 }
    });
    assert.strictEqual(nextLogin.statusCode, 200);
    assert.strictEqual(nextLogin.body.totp_enrollment_required, undefined);
    assert.strictEqual(nextLogin.body.method, 'totp');
    assert.deepStrictEqual(nextLogin.body.available_methods, ['totp', 'email']);

    // 16e. New account via Invite/Registration OTP can proceed straight to TOTP enrollment
    await db.updateSystemSettings({ login_otp_external: 'true', require_totp_first_login: 'true' }, 'admin');
    const regUserCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
      name: 'Reg First TOTP',
      username: 'ext.regtotp',
      email: 'regtotp@contractor.co.th',
      department: 'External Installers',
      role: 'contractor',
      kind: 'external',
      company: 'Reg TOTP Co',
      team: 'T01',
      projects: ['P2601'],
      use_ad_auth: false,
      send_invite: false
    });
    assert.strictEqual(regUserCreate.statusCode, 201);
    const regInvite = await invokeAdminCiamReq('POST', '/api/v1/users/ext.regtotp/send-invite');
    assert.strictEqual(regInvite.statusCode, 200);

    const regThenTotp = await invokeCiamReq('POST', '/api/auth/register-first-time', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: {
        identifier: 'ext.regtotp',
        token_or_otp: regInvite.body.invite_otp,
        new_password: 'RegTotpPass!2026',
        client_elapsed_ms: 1000
      }
    });
    assert.strictEqual(regThenTotp.statusCode, 200);
    assert.strictEqual(regThenTotp.body.registration_completed, true);
    assert.strictEqual(regThenTotp.body.totp_enrollment_required, true);
    const regTotpCookie = String(regThenTotp.headers['Set-Cookie'] || regThenTotp.headers['set-cookie'] || '');
    assert.strictEqual(/apex_session=/i.test(regTotpCookie), false, 'No apex_session before TOTP enrollment after register-first-time');

    const regSecret = regThenTotp.body.manual_secret.replace(/\s+/g, '');
    const regEnrollOk = await invokeCiamReq('POST', '/api/auth/totp/enroll-first-login', {
      headers: { 'x-forwarded-for': '127.0.0.1' },
      body: {
        identifier: 'ext.regtotp',
        totp_code: totpSec16.generateTotpCode(regSecret),
        pre_auth_token: regThenTotp.body.pre_auth_token
      }
    });
    assert.strictEqual(regEnrollOk.statusCode, 200);
    assert.strictEqual(regEnrollOk.body.totp_enabled, true);
    assert.ok(/apex_session=[^;]+/.test(String(regEnrollOk.headers['Set-Cookie'] || regEnrollOk.headers['set-cookie'] || '')));

    const regLogs = await db.getAuditLogs(20);
    assert.ok(regLogs.some(l => l.event_code === 'TOTP-ENROLL' && l.actor_id === 'ext.regtotp' && l.details?.verified_via === 'registration_invite_otp'));

    // 16f. POST /api/auth/totp/verify-setup revokes pre-existing trusted devices & GET /api/auth/2fa/status returns identity
    const crypto16 = require('crypto');
    const tdUser = await db.getDoc('users', 'ext.firsttotp');
    const tdId = crypto16.randomBytes(16).toString('hex');
    const tdRawToken = crypto16.randomBytes(32).toString('hex');
    await db.saveTrustedDevice({
      deviceId: tdId,
      userId: tdUser.id,
      uid: tdUser.uid || tdUser.id,
      username: tdUser.username || tdUser.id,
      email: tdUser.email || '',
      tokenHash: crypto16.createHash('sha256').update(tdRawToken).digest('hex'),
      deviceLabel: 'Chrome · Windows',
      userAgent: 'Mozilla/5.0 Chrome',
      ipAddress: '127.0.0.1',
      trustDays: 14,
      expiresAt: Date.now() + 14 * 86400 * 1000
    });
    assert.ok((await db.listUserTrustedDevices(tdUser)).length >= 1, 'Pre-existing trusted device must exist before verify-setup');

    const invokeAuthedCiam16 = (method, reqPath, userObj, body = null, extraHeaders = {}) =>
      new Promise(resolve => {
        const resHeaders = {};
        const req = {
          method,
          path: reqPath,
          url: reqPath,
          originalUrl: reqPath,
          query: {},
          headers: { 'x-forwarded-for': '127.0.0.1', host: 'apex.windowasia.com', ...extraHeaders },
          protocol: 'https',
          get(h) { return this.headers[String(h).toLowerCase()]; },
          body: body || {},
          apexAuthenticated: true,
          apexUser: userObj
        };
        const res = {
          statusCode: 200,
          headers: resHeaders,
          setHeader(k, v) { resHeaders[k] = v; },
          status(code) { this.statusCode = code; return this; },
          json(payload) { resolve({ statusCode: this.statusCode, headers: resHeaders, body: payload }); return this; }
        };
        ciamRouter.handle(req, res, () => resolve({ statusCode: res.statusCode, headers: resHeaders, body: null }));
      });

    const tdUserActor = { id: tdUser.id, uid: tdUser.uid || tdUser.id, username: tdUser.username || tdUser.id, role: tdUser.role, email: tdUser.email || '' };
    const status2faRes = await invokeAuthedCiam16('GET', '/api/auth/2fa/status', tdUserActor);
    assert.strictEqual(status2faRes.statusCode, 200);
    assert.strictEqual(status2faRes.body.username, 'ext.firsttotp', 'GET /api/auth/2fa/status must return username');
    assert.strictEqual(status2faRes.body.name, 'First Login TOTP User', 'GET /api/auth/2fa/status must return name');

    const setupTotpRes = await invokeAuthedCiam16('POST', '/api/auth/totp/setup', tdUserActor);
    assert.strictEqual(setupTotpRes.statusCode, 200);
    const verifyTotpCode = totpSec16.generateTotpCode(setupTotpRes.body.manual_secret.replace(/\s+/g, ''));
    const beforeFailedRevoke = await db.getDoc('users', tdUser.id);
    const originalDeleteTrustedDevices = db.deleteUserTrustedDevices;
    try {
      db.deleteUserTrustedDevices = async () => { throw new Error('simulated trusted-device revocation failure'); };
      const failedRevokeRes = await invokeAuthedCiam16(
        'POST',
        '/api/auth/totp/verify-setup',
        tdUserActor,
        { totp_code: verifyTotpCode }
      );
      assert.strictEqual(failedRevokeRes.statusCode, 500, 'Revocation failure must reject TOTP setup');
      assert.notStrictEqual(failedRevokeRes.body.trusted_devices_revoked, true);
      const afterFailedRevoke = await db.getDoc('users', tdUser.id);
      assert.strictEqual(afterFailedRevoke.totp_secret_enc, beforeFailedRevoke.totp_secret_enc, 'Failed revocation must not activate the new secret');
      assert.strictEqual(afterFailedRevoke.totp_pending_secret_enc, beforeFailedRevoke.totp_pending_secret_enc, 'Pending setup must remain available for retry');
    } finally {
      db.deleteUserTrustedDevices = originalDeleteTrustedDevices;
    }
    const verifySetupRes = await invokeAuthedCiam16(
      'POST',
      '/api/auth/totp/verify-setup',
      tdUserActor,
      { totp_code: verifyTotpCode },
      { cookie: `apex_trusted_device=${tdId}.${tdRawToken}` }
    );
    assert.strictEqual(verifySetupRes.statusCode, 200);
    assert.strictEqual(verifySetupRes.body.trusted_devices_revoked, true, 'verify-setup must report trusted_devices_revoked=true');
    const clearTdHdr = String(verifySetupRes.headers['Set-Cookie'] || verifySetupRes.headers['set-cookie'] || '');
    assert.ok(clearTdHdr.includes('apex_trusted_device=;') && clearTdHdr.includes('Max-Age=0'), 'verify-setup must clear apex_trusted_device cookie');
    assert.strictEqual((await db.listUserTrustedDevices(tdUser)).length, 0, 'verify-setup must delete all trusted_devices for user');
    const revokeLogs = await db.getAuditLogs(10);
    assert.ok(revokeLogs.some(l => l.event_code === 'TOTP-ENROLL' && l.actor_id === 'ext.firsttotp' && l.details?.trusted_devices_revoked === true));

    // 16g. Primary admin authenticated via system_settings.admin_password_hash (no users/admin.password_hash) must pass 2FA OTP
    const origAdminDoc = await db.getDoc('users', 'admin');
    const origAdminHashSetting = (await db.getSystemSettings()).admin_password_hash || '';
    try {
      const testAdminPwd = 'AdminSysSetting!2026';
      await db.updateSystemSettings(
        { admin_password_hash: db.hashPassword(testAdminPwd), require_totp_first_login: 'false' },
        'admin'
      );
      await db.updateDoc(
        'users',
        'admin',
        {
          password_hash: null,
          otp_enabled: true,
          totp_enabled: false,
          totp_secret_enc: null,
          email: origAdminDoc?.email || 'admin@windowasia.com'
        },
        'admin'
      );
      const adminChallenge = await invokeCiamReq('POST', '/api/auth/login', {
        headers: { 'x-forwarded-for': '127.0.0.1' },
        body: { username: 'admin', password: testAdminPwd, client_elapsed_ms: 1000 }
      });
      assert.strictEqual(adminChallenge.statusCode, 200);
      assert.strictEqual(adminChallenge.body.status, 'otp_required');
      const adminOtpReq = await invokeCiamReq('POST', '/api/auth/otp/request', {
        headers: { 'x-forwarded-for': '127.0.0.1' },
        body: { identifier: 'admin', purpose: 'login_2fa', pre_auth_token: adminChallenge.body.pre_auth_token }
      });
      assert.strictEqual(adminOtpReq.statusCode, 200, 'Primary admin using admin_password_hash must pass otp/request');
      const adminOtp = await notifier.createAndSendOtpChallenge(await db.getDoc('users', 'admin'), 'login_2fa', '127.0.0.1');
      const adminOtpVerify = await invokeCiamReq('POST', '/api/auth/otp/verify', {
        headers: { 'x-forwarded-for': '127.0.0.1' },
        body: { identifier: 'admin', otp_code: adminOtp.otp_code, method: 'email', pre_auth_token: adminChallenge.body.pre_auth_token }
      });
      assert.strictEqual(adminOtpVerify.statusCode, 200, 'Primary admin using admin_password_hash must pass otp/verify');
      assert.ok(/apex_session=[^;]+/.test(String(adminOtpVerify.headers['Set-Cookie'] || adminOtpVerify.headers['set-cookie'] || '')));
    } finally {
      await db.updateSystemSettings({ admin_password_hash: origAdminHashSetting, require_totp_first_login: origSettings16.require_totp_first_login || 'true' }, 'admin');
      if (origAdminDoc) {
        await db.updateDoc(
          'users',
          'admin',
          {
            password_hash: origAdminDoc.password_hash ?? null,
            otp_enabled: origAdminDoc.otp_enabled ?? false,
            totp_enabled: origAdminDoc.totp_enabled ?? false,
            totp_secret_enc: origAdminDoc.totp_secret_enc ?? null,
            otp_code_hash: null,
            otp_expires_at: null,
            otp_attempts: 0,
            otp_purpose: null,
            otp_password_verified_at: null,
            otp_password_verified_until: null,
            otp_challenge_token_hash: null
          },
          'admin'
        );
      }
    }

    // 16h. External Account Safe Delete + Active-Project Guard + Transaction Evidence Preservation
    const prevProjAct = await db.getDoc('projects', 'P_EXT_ACT');
    const prevProjDone = await db.getDoc('projects', 'P_EXT_DONE');
    const prevOpAct = await db.getDoc('openings', 'P_EXT_ACT-A-01-W-001');
    const prevNcrDel = await db.getDoc('ncrs', 'NCR_EXT_DELTEST');
    try {
      await db.setDoc('projects', 'P_EXT_ACT', { id: 'P_EXT_ACT', code: 'P_EXT_ACT', name: 'Active Ext Project' }, 'admin');
      await db.setDoc('openings', 'P_EXT_ACT-A-01-W-001', { id: 'P_EXT_ACT-A-01-W-001', code: 'P_EXT_ACT-A-01-W-001', project: 'P_EXT_ACT', stage: 3 }, 'admin');
      await db.setDoc('projects', 'P_EXT_DONE', { id: 'P_EXT_DONE', code: 'P_EXT_DONE', name: 'Closed Ext Project', closedAt: '2026-10-01' }, 'admin');

      const delExtCreate = await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
        name: 'External Delete Candidate',
        username: 'ext.deltest',
        email: 'deltest@contractor.co.th',
        role: 'contractor',
        kind: 'external',
        company: 'DelTest Co',
        team: 'T01',
        projects: ['P_EXT_ACT'],
        use_ad_auth: false,
        password: 'DelTestPass!2026',
        active: true
      });
      assert.strictEqual(delExtCreate.statusCode, 201);

      await db.insertAuditLog({
        eventCode: 'SSO-01',
        actorId: 'ext.deltest',
        actorEmail: 'deltest@contractor.co.th',
        actorRole: 'contractor',
        ipAddress: '203.0.113.55',
        targetResource: '/api/auth/login',
        details: { auth_method: 'local_credentials', test_marker: 'preserve_me' },
        skipCiamShip: true
      });
      await db.setDoc('ncrs', 'NCR_EXT_DELTEST', {
        id: 'NCR_EXT_DELTEST',
        project: 'P_EXT_ACT',
        opening: 'P_EXT_ACT-A-01-W-001',
        openedBy: 'ext.deltest',
        desc: 'Historical NCR evidence'
      }, 'ext.deltest');

      const strictAdminActor = { id: 'admin', realUserId: 'admin', uid: 'admin', username: 'admin', role: 'admin', email: 'admin@windowasia.com', permissions: ['users'] };
      const nonAdminActor = { id: 'ext.deltest', realUserId: 'ext.deltest', role: 'contractor', permissions: ['view.proj'] };

      // Active account linked to active project -> 409 active_project_linked
      const blockedDel = await invokeAuthedCiam16('DELETE', '/api/v1/users/ext.deltest', strictAdminActor);
      assert.strictEqual(blockedDel.statusCode, 409, 'Active external account linked to active project must be blocked with 409');
      assert.strictEqual(blockedDel.body.error, 'active_project_linked');
      assert.ok(blockedDel.body.active_projects.includes('P_EXT_ACT'));
      assert.ok(await db.getDoc('users', 'ext.deltest'), 'Blocked delete must keep user document');

      // Internal AD user -> 403 external_account_only
      const internalDel = await invokeAuthedCiam16('DELETE', '/api/v1/users/Patinun.T', strictAdminActor);
      assert.strictEqual(internalDel.statusCode, 403, 'Internal AD user must not be deletable via external delete endpoint');
      assert.strictEqual(internalDel.body.error, 'external_account_only');

      // Non-admin -> 403 forbidden
      const nonAdminDel = await invokeAuthedCiam16('DELETE', '/api/v1/users/ext.deltest', nonAdminActor);
      assert.strictEqual(nonAdminDel.statusCode, 403, 'Non-admin must be denied external user deletion');

      // Move to completed project -> 200 delete succeeds AND preserves all evidence
      await db.updateDoc('users', 'ext.deltest', { projects: ['P_EXT_DONE'] }, 'admin');
      const reviewedDeleteUser = await db.getDoc('users', 'ext.deltest');
      const staleDelete = await db.deleteExternalUserWithAudit(
        { ...reviewedDeleteUser, name: 'stale snapshot' },
        { eventCode: 'USER-DELETE', actorId: 'admin', targetResource: 'users/ext.deltest', skipCiamShip: true }
      );
      assert.strictEqual(staleDelete, false, 'Changed user snapshot must fail closed');
      assert.ok(await db.getDoc('users', 'ext.deltest'), 'Stale snapshot must not delete account');

      // Force a failure during audit serialization; the account must survive.
      await assert.rejects(
        db.deleteExternalUserWithAudit(reviewedDeleteUser, {
          eventCode: 'USER-DELETE',
          actorId: 'admin',
          targetResource: 'users/ext.deltest',
          details: { get fault() { throw new Error('simulated audit persistence failure'); } },
          skipCiamShip: true
        }),
        /simulated audit persistence failure/
      );
      assert.ok(await db.getDoc('users', 'ext.deltest'), 'Failed audit must not delete the account');

      const origRevokeDelete = db.deleteUserTrustedDevices;
      try {
        db.deleteUserTrustedDevices = async () => { throw new Error('simulated trusted device revoke failure'); };
        const failedDel = await invokeAuthedCiam16('DELETE', '/api/v1/users/ext.deltest', strictAdminActor);
        assert.strictEqual(failedDel.statusCode, 500, 'Failed revoke must block external account deletion');
        assert.ok(await db.getDoc('users', 'ext.deltest'), 'Account must remain if revoke fails');
      } finally {
        db.deleteUserTrustedDevices = origRevokeDelete;
      }
      const okDel = await invokeAuthedCiam16('DELETE', '/api/v1/users/ext.deltest', strictAdminActor);
      assert.strictEqual(okDel.statusCode, 200, 'External account with no active projects must be deletable');
      assert.strictEqual(okDel.body.evidence_preserved, true);
      assert.ok(okDel.body.historical_audit_log_count >= 1, 'Must count historical audit logs');
      assert.ok(okDel.body.historical_business_tx_count >= 1, 'Must count historical business transactions');
      assert.strictEqual(await db.getDoc('users', 'ext.deltest'), null, 'Deleted user doc must be removed');

      const allLogsAfterDel = await db.getAuditLogs(100);
      assert.ok(
        allLogsAfterDel.some(l => l.event_code === 'SSO-01' && l.actor_id === 'ext.deltest' && l.details?.test_marker === 'preserve_me'),
        'Historical SSO-01 transaction log must remain intact after external user delete'
      );
      const delAuditEntry = allLogsAfterDel.find(l => l.event_code === 'USER-DELETE' && l.target_resource === 'users/ext.deltest');
      assert.ok(delAuditEntry, 'Permanent USER-DELETE audit log must be recorded');
      assert.strictEqual(delAuditEntry.event_id, 4726, 'USER-DELETE must map to Windows Event ID 4726');
      assert.strictEqual(delAuditEntry.details?.evidence_preserved, true);
      assert.strictEqual(delAuditEntry.details?.deleted_account_snapshot?.username, 'ext.deltest');
      assert.strictEqual(delAuditEntry.details?.deleted_account_snapshot?.password_hash, undefined);
      assert.strictEqual(delAuditEntry.details?.deleted_account_snapshot?.totp_secret_enc, undefined);
      assert.ok(await db.getDoc('ncrs', 'NCR_EXT_DELTEST'), 'Historical business NCR doc must remain intact after external user delete');

      // Suspended external user assigned to active project -> 200 delete allowed
      await invokeCollectionsRoute('POST', '/api/v1/db/users', 'admin', {
        name: 'Suspended External User',
        username: 'ext.delsusp',
        email: 'delsusp@contractor.co.th',
        role: 'contractor',
        kind: 'external',
        company: 'DelTest Co',
        team: 'T01',
        projects: ['P_EXT_ACT'],
        use_ad_auth: false,
        password: 'DelSuspPass!2026',
        active: false
      });
      const suspDel = await invokeAuthedCiam16('DELETE', '/api/v1/users/ext.delsusp', strictAdminActor);
      assert.strictEqual(suspDel.statusCode, 200, 'Suspended external account must be deletable');
      assert.strictEqual(await db.getDoc('users', 'ext.delsusp'), null);
      const suspAudit = (await db.getAuditLogs(20)).find(l => l.event_code === 'USER-DELETE' && l.target_resource === 'users/ext.delsusp');
      assert.strictEqual(suspAudit?.details?.deletion_eligibility, 'account_suspended');

      // 16i. Zero DB Engine Disclosure on /api/auth/session for unauthenticated & non-admin callers
      const unauthSess16 = await invokeCiamReq('GET', '/api/auth/session');
      assert.strictEqual(unauthSess16.statusCode, 200);
      assert.strictEqual(unauthSess16.body.database_mode, undefined, 'Unauthenticated /api/auth/session must NOT disclose database_mode');

      const nonAdminSess16 = await invokeAuthedCiam16('GET', '/api/auth/session', nonAdminActor);
      assert.strictEqual(nonAdminSess16.statusCode, 200);
      assert.strictEqual(nonAdminSess16.body.database_mode, undefined, 'Non-admin /api/auth/session must NOT disclose database_mode');

      const adminSess16 = await invokeAuthedCiam16('GET', '/api/auth/session', strictAdminActor);
      assert.strictEqual(adminSess16.statusCode, 200);
      assert.ok(adminSess16.body.database_mode === 'postgresql' || adminSess16.body.database_mode === 'local-fallback', 'Strict admin /api/auth/session must still include database_mode');
    } finally {
      if (prevProjAct) await db.setDoc('projects', 'P_EXT_ACT', prevProjAct, 'admin');
      else await db.deleteDoc('projects', 'P_EXT_ACT').catch(() => {});
      if (prevProjDone) await db.setDoc('projects', 'P_EXT_DONE', prevProjDone, 'admin');
      else await db.deleteDoc('projects', 'P_EXT_DONE').catch(() => {});
      if (prevOpAct) await db.setDoc('openings', 'P_EXT_ACT-A-01-W-001', prevOpAct, 'admin');
      else await db.deleteDoc('openings', 'P_EXT_ACT-A-01-W-001').catch(() => {});
      if (prevNcrDel) await db.setDoc('ncrs', 'NCR_EXT_DELTEST', prevNcrDel, 'admin');
      else await db.deleteDoc('ncrs', 'NCR_EXT_DELTEST').catch(() => {});
    }

    console.log(' [OK] Forced First-Login Google Authenticator (Existing Email OTP Gate + Invite Onboarding + %20 URI + Trusted-Device Revoke + Admin 2FA + Safe External Delete + Zero DB Leakage) verified');
  } finally {
    await db.updateSystemSettings(
      {
        login_otp_external: origSettings16.login_otp_external || 'false',
        require_totp_first_login: origSettings16.require_totp_first_login || 'true',
        trusted_device_enabled: origSettings16.trusted_device_enabled || 'false'
      },
      'admin'
    );
  }

  // 17. CIAM Framework v2.20.0 & OWASP API Top 10 Baseline Verification
  const auditTax = require('../app/src/security/audit-taxonomy');
  const logShipper = require('../app/src/security/log-shipper');
  const headersMod17 = require('../app/src/security/headers');
  const origSettings17 = await db.getSystemSettings();
  try {
    // 17a. Framework version 2.20.0
    assert.strictEqual(ciamRouter.CIAM_FRAMEWORK_VERSION, '2.20.0');

    // 17b. Strict Admin-Only Settings Visibility & RBAC (§17.1)
    async function invokeRouterWithUser(targetRouter, method, reqPath, { user = null, headers = {}, body = null, query = {} } = {}) {
      return new Promise(resolve => {
        const resHeaders = {};
        const req = {
          method,
          path: reqPath,
          url: reqPath,
          originalUrl: reqPath,
          headers: { 'x-forwarded-for': '127.0.0.1', ...headers },
          body: body || {},
          query,
          socket: { remoteAddress: '127.0.0.1' },
          apexAuthenticated: Boolean(user),
          apexUser: user
        };
        const res = {
          statusCode: 200,
          headers: resHeaders,
          setHeader(k, v) { resHeaders[k] = v; },
          redirect(target) { resolve({ statusCode: 302, headers: resHeaders, body: { redirect: target } }); },
          status(code) { this.statusCode = code; return this; },
          json(payload) { resolve({ statusCode: this.statusCode, headers: resHeaders, body: payload }); },
          send(payload) { resolve({ statusCode: this.statusCode, headers: resHeaders, body: payload }); }
        };
        targetRouter.handle(req, res, () => resolve({ statusCode: res.statusCode, headers: resHeaders, body: null }));
      });
    }

    const nonAdminUsers = [
      { id: 'c1', role: 'contractor', permissions: ['view.proj'] },
      { id: 'f1', role: 'foreman', permissions: ['view.proj', 's4'] },
      { id: 'v1', role: 'viewer', permissions: ['view.proj'] },
      { id: 'a1', role: 'auditor', permissions: ['view.proj'] }
    ];
    for (const u of nonAdminUsers) {
      assert.strictEqual((await invokeRouterWithUser(ciamRouter, 'GET', '/api/settings/ciam-sso', { user: u })).statusCode, 403, `${u.role} must be denied GET /api/settings/ciam-sso`);
      assert.strictEqual((await invokeRouterWithUser(ciamRouter, 'POST', '/api/settings/ciam-sso', { user: u, body: {} })).statusCode, 403, `${u.role} must be denied POST /api/settings/ciam-sso`);
      assert.strictEqual((await invokeRouterWithUser(ciamRouter, 'POST', '/api/settings/ciam-sso/test', { user: u, body: {} })).statusCode, 403, `${u.role} must be denied POST /api/settings/ciam-sso/test`);
      assert.strictEqual((await invokeRouterWithUser(ciamRouter, 'POST', '/api/settings/ciam-sso/test-connection', { user: u, body: {} })).statusCode, 403, `${u.role} must be denied POST /api/settings/ciam-sso/test-connection`);
      assert.strictEqual((await invokeRouterWithUser(copilot.router, 'GET', '/api/settings/ai', { user: u })).statusCode, 403, `${u.role} must be denied GET /api/settings/ai`);
      assert.strictEqual((await invokeRouterWithUser(copilot.router, 'PUT', '/api/settings/ai', { user: u, body: {} })).statusCode, 403, `${u.role} must be denied PUT /api/settings/ai`);
      assert.strictEqual((await invokeRouterWithUser(copilot.router, 'POST', '/api/settings/ai/test', { user: u, body: {} })).statusCode, 403, `${u.role} must be denied POST /api/settings/ai/test`);
    }

    // Auditor gets read-only access to Audit Logs & Blueprint; contractor/viewer get 403
    const auditorUser = { id: 'aud1', role: 'auditor', permissions: ['view.proj'] };
    const contractorUser = { id: 'con1', role: 'contractor', permissions: ['view.proj'] };
    assert.strictEqual((await invokeRouterWithUser(ciamRouter, 'GET', '/api/v1/audit-logs', { user: auditorUser })).statusCode, 200, 'Auditor must read /api/v1/audit-logs');
    assert.strictEqual((await invokeRouterWithUser(ciamRouter, 'GET', '/api/v1/audit-logs', { user: contractorUser })).statusCode, 403, 'Contractor must be denied /api/v1/audit-logs');
    assert.strictEqual((await invokeRouterWithUser(blueprintRouter, 'GET', '/api/v1/system/blueprint', { user: auditorUser })).statusCode, 200, 'Auditor must read System Blueprint');
    assert.strictEqual((await invokeRouterWithUser(blueprintRouter, 'GET', '/api/v1/system/blueprint', { user: contractorUser })).statusCode, 403, 'Contractor must be denied System Blueprint');

    // 17c. v2.17.0 §14.7.2 prompt=login & reason=idle_timeout forwarding
    await db.updateSystemSettings({ ciam_enabled: 'true', break_glass_enabled: 'false', ciam_issuer_url: 'https://ciam.windowasia.com' }, 'admin');
    const authStartIdle = await invokeRouterWithUser(ciamRouter, 'GET', '/auth/start', { query: { reason: 'idle_timeout' } });
    assert.strictEqual(authStartIdle.statusCode, 302);
    assert.ok(String(authStartIdle.body.redirect).includes('prompt=login') && String(authStartIdle.body.redirect).includes('reason=idle_timeout'), '/auth/start must preserve prompt=login&reason=idle_timeout');
    const ssoLoginIdle = await invokeRouterWithUser(ciamRouter, 'GET', '/api/auth/sso/login', { query: { prompt: 'login', reason: 'idle_timeout' } });
    assert.strictEqual(ssoLoginIdle.statusCode, 302);
    assert.ok(String(ssoLoginIdle.body.redirect).includes('prompt=login') && String(ssoLoginIdle.body.redirect).includes('reason=idle_timeout'), '/api/auth/sso/login must forward prompt=login&reason=idle_timeout');

    // 17d. SSRF Cloud Metadata Guard (OWASP API7)
    const adminActor17 = { id: 'admin', username: 'admin', role: 'admin', permissions: ['users'] };
    for (const badUrl of [
      'http://169.254.169.254/latest/meta-data/',
      'https://metadata.google.internal/computeMetadata/v1/',
      'https://user:pass@ciam.windowasia.com'
    ]) {
      assert.strictEqual(headersMod17.validateOutboundUrl(badUrl).ok, false, `SSRF URL must be blocked: ${badUrl}`);
      const ciamTestBad = await invokeRouterWithUser(ciamRouter, 'POST', '/api/settings/ciam-sso/test', { user: adminActor17, body: { ciam_issuer_url: badUrl } });
      assert.strictEqual(ciamTestBad.statusCode, 400);
      assert.strictEqual(ciamTestBad.body.error, 'invalid_url');
      const aiTestBad = await invokeRouterWithUser(copilot.router, 'POST', '/api/settings/ai/test', { user: adminActor17, body: { api_key: 'sk-test-123456', base_url: badUrl } });
      assert.strictEqual(aiTestBad.statusCode, 400);
      assert.strictEqual(aiTestBad.body.error, 'invalid_url');
    }

    // 17e. Security Headers (X-Frame-Options: DENY, Cache-Control: no-store) & 2MB Payload Cap (413)
    const hdrRes = {};
    headersMod17.securityHeadersMiddleware(
      { path: '/api/auth/login', originalUrl: '/api/auth/login' },
      { setHeader(k, v) { hdrRes[k] = v; } },
      () => {}
    );
    assert.strictEqual(hdrRes['X-Frame-Options'], 'DENY', 'X-Frame-Options must be DENY');
    assert.ok(String(hdrRes['Cache-Control'] || '').includes('no-store'), 'Auth endpoints must send Cache-Control: no-store');

    const bigBodyRes = await invokeRouterWithUser(ciamRouter, 'POST', '/api/settings/ciam-sso', {
      user: adminActor17,
      headers: { 'content-length': String(3 * 1024 * 1024) },
      body: { note: 'x' }
    });
    assert.strictEqual(bigBodyRes.statusCode, 413, 'Track A settings endpoint must enforce 2MB payload cap');

    // 17f. Windows-Aligned Numeric Event ID Taxonomy (§17.2)
    assert.strictEqual(auditTax.resolveAuditTaxonomy('SSO-01', { auth_method: 'local_credentials' }).event_id, 4624);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('SSO-01', { auth_method: 'ciam_sso' }).event_id, 4648);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('SSO-02').event_id, 4625);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('SSO-03').event_id, 4634);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('TO-01').event_id, 4647);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('CFG-01').event_id, 4719);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('PW_CHANGE').event_id, 4723);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('TOTP-ENROLL').event_id, 4738);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('IP_RATE_LIMITED').event_id, 4740);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('BG-01').event_id, 5601);
    assert.strictEqual(auditTax.resolveAuditTaxonomy('DATA-DELETE').event_id, 5603);

    // 17g. Non-Blocking Spoke Log Ingestion & Secret Redaction (§17.3)
    const capturedShips = [];
    logShipper.setShipFetchImpl(async (url, opts) => {
      capturedShips.push({ url, opts });
      return { status: 202 };
    });
    const savedTx = await db.insertAuditLog({
      eventCode: 'SSO-01',
      actorId: 'admin',
      actorEmail: 'admin@windowasia.com',
      actorRole: 'admin',
      ipAddress: '203.0.113.10',
      targetResource: '/api/auth/login',
      details: { auth_method: 'ciam_sso', password: 'plaintext_never_ship', api_key: 'sec_secret_999999' },
      skipCiamShip: true
    });
    assert.strictEqual(savedTx.event_id, 4648);
    assert.ok(String(savedTx.external_event_id || '').startsWith('apex-tx-'));
    assert.strictEqual(savedTx.details.password, '***REDACTED***');
    assert.strictEqual(savedTx.details.api_key, '***REDACTED***');

    const shipRes = await logShipper.shipLogEventToCiam(savedTx, {
      ciam_enabled: 'true',
      ciam_log_ingest_enabled: 'true',
      ciam_issuer_url: 'https://ciam.windowasia.com',
      ciam_management_api_key: 'm2m_test_key',
      app_code: 'apex'
    });
    assert.strictEqual(shipRes.shipped, true);
    assert.strictEqual(capturedShips.length, 1);
    assert.strictEqual(capturedShips[0].url, 'https://ciam.windowasia.com/api/v1/logs/ingest');
    assert.strictEqual(capturedShips[0].opts.headers['X-Spoke-App-Code'], 'apex');
    assert.strictEqual(capturedShips[0].opts.headers['X-Management-API-Key'], 'm2m_test_key');
    assert.strictEqual(capturedShips[0].opts.redirect, 'manual');
    const shippedBody = JSON.parse(capturedShips[0].opts.body);
    assert.strictEqual(shippedBody.events[0].event_id, 4648);
    assert.strictEqual(shippedBody.events[0].details.password, '***REDACTED***');

    // Network throw must NEVER crash or throw
    logShipper.setShipFetchImpl(async () => { throw new Error('CIAM unreachable simulation'); });
    const failShipRes = await logShipper.shipLogEventToCiam(savedTx, {
      ciam_enabled: 'true',
      ciam_log_ingest_enabled: 'true',
      ciam_issuer_url: 'https://ciam.windowasia.com',
      ciam_management_api_key: 'm2m_test_key',
      app_code: 'apex'
    });
    assert.strictEqual(failShipRes.shipped, false);
    logShipper.setShipFetchImpl(null);

    // 17h. Audit Log Filtering & Export (CSV / ECS 8.11 JSON / CEF)
    const filteredAuth = await invokeRouterWithUser(ciamRouter, 'GET', '/api/v1/audit-logs', {
      user: auditorUser,
      query: { event_id: '4648', category: 'AUTH' }
    });
    assert.strictEqual(filteredAuth.statusCode, 200);
    assert.ok(filteredAuth.body.logs.length >= 1 && filteredAuth.body.logs.every(l => Number(l.event_id) === 4648 && l.category === 'AUTH'));

    const expCsv = await invokeRouterWithUser(ciamRouter, 'GET', '/api/v1/audit-logs/export', { user: auditorUser, query: { format: 'csv' } });
    assert.strictEqual(expCsv.statusCode, 200);
    assert.ok(String(expCsv.body).includes('event_id,event_code,category,severity'));

    const expJson = await invokeRouterWithUser(ciamRouter, 'GET', '/api/v1/audit-logs/export', { user: auditorUser, query: { format: 'json' } });
    assert.strictEqual(expJson.statusCode, 200);
    assert.strictEqual(expJson.body.ecs_version, '8.11.0');
    assert.strictEqual(expJson.body.source_app, 'apex');

    const expCef = await invokeRouterWithUser(ciamRouter, 'GET', '/api/v1/audit-logs/export', { user: auditorUser, query: { format: 'cef' } });
    assert.strictEqual(expCef.statusCode, 200);
    assert.ok(String(expCef.body).startsWith('CEF:0|WindowAsia|APEX|2.20.0|'));

    // 17i. Frontend static checks (Admin-only settings visibility, prompt=login, expandable explorer)
    const panelSrc = fs.readFileSync(path.join(rootDir, 'app/public/js/ciam-admin-panel.js'), 'utf8');
    assert.ok(panelSrc.includes('isStrictAdminUser'), 'UI must guard Settings visibility with isStrictAdminUser');
    assert.ok(panelSrc.includes('prompt=login'), 'UI must forward prompt=login after idle timeout');
    assert.ok(panelSrc.includes('apex-audit-detail-row'), 'UI must render expandable audit detail rows');
    assert.ok(panelSrc.includes('/api/v1/audit-logs/export'), 'UI must expose audit export links');
    assert.strictEqual(panelSrc.includes('btnOpenFirstTimeRegister'), false, 'Login screen must NOT show manual registration link clutter');
    assert.strictEqual(panelSrc.includes('DB: ${'), false, 'Login screen must NOT disclose database engine');
    assert.strictEqual(panelSrc.includes('btnCopyFirstTotpKey'), false, 'First-login TOTP modal must NOT show manual Secret Key step');
    assert.strictEqual(panelSrc.includes('btnCopyTotpKey'), false, 'Self-service TOTP setup must NOT show manual Secret Key step');
    assert.ok(panelSrc.includes('data-udel-ext'), 'UI must inject external user delete button');

    console.log(' [OK] CIAM v2.20.0 (Admin-Only Settings, Windows Event IDs, Log Ingestion, SIEM Export & OWASP API Top 10) verified');
  } finally {
    logShipper.setShipFetchImpl(null);
    await db.updateSystemSettings(
      {
        ciam_enabled: origSettings17.ciam_enabled || 'false',
        break_glass_enabled: origSettings17.break_glass_enabled || 'false',
        ciam_issuer_url: origSettings17.ciam_issuer_url || 'https://ciam.windowasia.com'
      },
      'admin'
    );
  }

  console.log('=================================================================');
  console.log(' ✅ ALL LOCAL COMPILE & SECURITY/FINANCE CHECKS PASSED (0 ERRORS)');
  console.log('=================================================================');
}

runVerification().catch(err => {
  console.error('[VERIFY FAILED]', err);
  process.exit(1);
});
