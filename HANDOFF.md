# HANDOFF.md — Session Handoff & Synchronization Log (APEX)

> **คำแนะนำสำหรับ AI Agent และทีมพัฒนา (คุณ & CFO) เมื่อกลับมาทำงานครั้งต่อไป:**
> 1. **ตอนเริ่มงาน:** เปิดโปรเจกต์ที่โฟลเดอร์ **`D:\Python\APEX`** แล้วอ่านไฟล์ `HANDOFF.md`, `MEMORY.md`, `TASKS.md` (และ `TASK.md`), `PRD.md`, `AGENTS.md` ตามลำดับเสมอ
> 2. **ตอนจบงาน:** รัน `node scripts/verify-local.js` (ต้อง 0 Errors) และ `scripts/cleanup-cache.ps1` อัปเดตสถานะใน `TASKS.md` / `HANDOFF.md` แล้วสั่ง `git commit` & `git push` เข้า Branch ของตัวเองเสมอ

---

## Latest Handoff Status (จุดพักงานล่าสุด — พร้อมกลับมาทำต่อได้ทันที)

- **วันที่ / เวลาบันทึกส่งมอบ:** `2026-12-05 15:05 (+07:00)`
- **ผู้ส่งมอบงานล่าสุด:** Lead Security & Core Architect (คุณ — Track A ร่วมกับ Antigravity AI)
- **ชื่อโปรเจกต์หลัก:** **APEX** (`https://apex.windowasia.com` — ระบบควบคุมงานติดตั้งประตู-หน้าต่าง)
- **โฟลเดอร์หลักของโปรเจกต์บนเครื่อง Local (ทั้งเครื่องคุณและเครื่อง CFO):** **`D:\Python\APEX`**
- **โฟลเดอร์ Production บน Hostinger VPS:** **`/var/www/Apex`**
- **Git Remote ของบริษัท:** `https://github.com/ITWA-PCL/apex.git`
- **Git Branch & Commit ล่าสุด:**
  - Branch งาน Security ล่าสุดของคุณ (Track A): **`Sec1`** (เชื่อมกับ **Pull Request #8 (`https://github.com/ITWA-PCL/apex/pull/8`)** `Sec1` -> `main`, ซิงค์ `origin/main` ล่าสุดที่ `e1d1d5d` ไม่มี Conflict)
  - **แพตช์ล่าสุดบน `Sec1` (CIAM v2.16.0 Compliance, Canonical `Username = User ID` & `U01` → `admin`):**
    - **Canonical `Username = User ID` & `U01` → `admin` Migration:** ย้ายบัญชีผู้ดูแลระบบเดิม `U01` (รวมกรณีที่เคยถูกแก้เป็น `Patinun.T`) เป็นบัญชี Local Admin มาตรฐาน `admin` (`id = uid = username = 'admin'`, `use_ad_auth: false`) โดยคง `password_hash` เดิมไว้ใน [postgres.js](file:///d:/Python/APEX/app/src/db/postgres.js) เพื่อเปิดทางให้สร้างผู้ใช้ `Patinun.T` (`use_ad_auth: true`) แยกเป็นบัญชี AD ส่วนตัวได้โดยตรง และบังคับ `id = uid = username` ใน [collections-api.js](file:///d:/Python/APEX/app/src/workflow/collections-api.js), [ciam.js](file:///d:/Python/APEX/app/src/security/ciam.js), [index.html](file:///d:/Python/APEX/app/public/index.html) และ [apex-cloud-bridge.js](file:///d:/Python/APEX/app/public/js/apex-cloud-bridge.js)
    - **Clock-Skew-Proof HMAC Login Challenge (v2.16.0 หมวด F.4–F.5):** เพิ่ม `GET /api/v1/auth/login-challenge` (`Cache-Control: no-store`), ตรวจสอบ `delta >= 350ms` + หมดอายุ 24 ชม. (`X-Challenge-Expired: 1`) + Monotonic fallback `client_elapsed_ms` และตั้ง `id="username"` / `autocomplete="username"` & `current-password` ใน [ciam-admin-panel.js](file:///d:/Python/APEX/app/public/js/ciam-admin-panel.js)
    - **Configurable Per-App Idle Timeout (v2.14.0–v2.15.0 หมวด H):** เพิ่ม `ciam_idle_timeout_minutes` (default `30`), `ciam_idle_warning_seconds` (default `60`), คอลัมน์ `last_activity_at` ใน `active_sessions`, Middleware ตรวจสอบใน [rbac.js](file:///d:/Python/APEX/app/src/security/rbac.js) (`401` + `X-Session-Expired: idle_timeout` + Audit `TO-01`), `POST /api/auth/session/keepalive` และ Warning Countdown Modal 60 วินาที
    - **Framework Version `2.16.0`, Mandatory Audit IP & AI Copilot (v2.13.0–v2.15.0):** ส่ง `framework_version: "2.16.0"` + Header `X-CIAM-Framework-Version`, รองรับ `password` + `must_change_password` ใน `POST /api/v1/directory/accounts`, บังคับ `transaction_logs.ip_address NOT NULL` + `idx_tx_logs_ip`, และเพิ่ม `GET/PUT /api/settings/ai`, `POST /api/settings/ai/test`, `POST /api/ai/chat` + DLP Redaction ใน [copilot.js](file:///d:/Python/APEX/app/src/security/copilot.js)
    - **Mandatory In-App System Blueprint & Docs-as-Code (v2.16.0 หมวด I):** สร้าง `Docs/blueprint/` 5 ไฟล์ (`01-architecture.md`–`05-decisions-and-gotchas.md`) พร้อม Mermaid Diagrams & Zero Secrets, Mount เข้า [docker-compose.yml](file:///d:/Python/APEX/docker-compose.yml), เพิ่ม Admin-Only API [blueprint.js](file:///d:/Python/APEX/app/src/security/blueprint.js), แท็บ System Blueprint ใน `#v-settings`, และกฎ "No Doc, No Done" ใน [AGENTS.md](file:///d:/Python/APEX/AGENTS.md) และ [CLAUDE.md](file:///d:/Python/APEX/CLAUDE.md)
    - **`scripts/verify-local.js`:** เพิ่ม **Section 13** ทดสอบครอบคลุมทุกข้อกำหนด v2.16.0, `U01` → `admin`, `Username = User ID`, HMAC Challenge, Idle Timeout `TO-01`, System Blueprint RBAC และ DLP
  - **แพตช์ก่อนหน้าบน `Sec1` (PR #8 Hardening Round 2 — `fdb1980`):**
    - `app/src/security/ciam.js` & `app/public/js/ciam-admin-panel.js`: ผูก Password และ 2FA OTP เข้าด้วยกันระดับ Client/Transaction ผ่าน `pre_auth_token` (`otp_challenge_token_hash` + HttpOnly Cookie `apex_otp_challenge`) และ `notifier.js`: `redirect: 'manual'` ป้องกัน HTTPS `307`/`308` redirect ไปยัง `http://`
  - **แพตช์ก่อนหน้าบน `Sec1` & `main`:**
    - PR #8 Round 1 (`2e327ee` on `Sec1`): Password-First Window (`otp_password_verified_until`), Purpose Binding (`400 otp_purpose_mismatch` / `403 already_registered`), Mandatory SMTP TLS/STARTTLS (`sendSmtpMail`), และการบังคับ `https://` สำหรับ `email_webhook_url`
    - PR #7 (`4994ba9` -> Merged on `main` at `e1d1d5d`): มาตรฐานบัญชี 3 ประเภท (`Internal · AD Only`, `Internal · Local`, `External · Local`), First-Time Invite/Register OTP, 2FA Login OTP, และ Telegram Bot/Email/OTP Settings UI
    - PR #6 (`8cb2bd4` -> Merged on `main` at `0c93d48`): Enterprise User Management, Persistent Session Store, Responsive Login UX, และ CIAM Group C/D Sync
    - PR #5 (`8477d45` -> Merged on `main` at `0eb5de6`): แก้ปัญหา CIAM Origin IP และ Production SSO Flow (`Chaiwat.N`)
  - Branch ของ CFO (Track B): `feat/flow-cfo`
- **สถานะการทดสอบ (Local Compile & Verification บน Branch `Sec1`):**
  - `node scripts/verify-local.js`: **ผ่านครบถ้วน 100% (`0 Errors`, Exit Code 0)** (รวม Section 13: CIAM v2.16.0, `U01`→`admin`, `Username = User ID`, HMAC Challenge, Idle Timeout `TO-01`, System Blueprint และ DLP)

---

### 1. สรุปสิ่งที่ทำเสร็จสมบูรณ์แล้ว (Completed Track A Security Milestones)

1. **อัปเกรดและผสานระบบความปลอดภัยตาม Central IAM Spoke Spec v2.12.0 (PR #2 & PR #3 → `main`):**
   - โค้ดจาก PR #1 (`3099d6f`), PR #2 (`d68f371` — CIAM Spec v2.12.0 `fad31f3`), และ PR #3 (`4a92ab1` — CIAM Health Check Probe `27ad65d` + Docker Postgres Digest Pin `70d16e5`) ได้รับการ Merge เข้าสู่ `main` ครบถ้วนแล้ว
   - **Enterprise In-App Bot Defense 3 ชั้น (หมวด F):**
     - **Layer 1 (IP Rate Limiting):** `createAuthRateLimiter` ควบคุมความถี่เฉพาะ Auth Endpoints ไม่เกิน 10 requests / 60 วินาที ต่อ IP ยกเว้น Corporate Whitelist (`157.173.219.153`, `49.231.185.245`, `172.18.0.1`, `127.0.0.1`) พร้อม Header `Retry-After` และ Log `IP_RATE_LIMITED`
     - **Layer 2 (Decoy Honeypot Trap):** ฟิลด์ซ่อน `corporate_fax` และ `security_honey` หากบอทกรอกเข้ามาจะตอบ Silent Rejection (`401 Unauthorized`) และ Log `BOT_HONEYPOT_DETECTED`
     - **Layer 3 (Timing Velocity Guard):** ตรวจสอบ `form_render_ts` หากส่งข้อมูลเร็วกว่า 400ms ($< 0.4$ วินาที) ปฏิเสธด้วย `400 Bad Request` (`BOT_TIMING_VIOLATION`)
   - **Enterprise Local Password Policy & 90-Day Forced Password Rotation (หมวด G):**
     - **กฎเหล็กยกเว้น Active Directory (Strict AD Exclusion):** บังคับใช้เฉพาะบัญชีท้องถิ่น (`use_ad_auth: false` หรือ Local Admin) เท่านั้น **ข้าม AD Accounts (`use_ad_auth: true`) โดยเด็ดขาด 100%**
     - **Complexity 8–16 ตัวอักษร:** มีตัวพิมพ์ใหญ่ $\ge 1$, ตัวพิมพ์เล็ก $\ge 1$, ตัวเลข $\ge 1$, อักขระพิเศษ $\ge 1$, และห้ามมี Username ในรหัสผ่าน
     - **ระบบตรวจจับ 90 วัน & API เปลี่ยนรหัสผ่าน:** ตรวจสอบ `(now - password_changed_at) >= 90 วัน` และเพิ่ม API `POST /api/auth/local/change-password` บันทึกแฮชด้วย PBKDF2-SHA256 พร้อม Log `PW_CHANGE`
     - **Frontend Forced Password Change Modal:** หน้าต่าง Modal บังคับเปลี่ยนรหัสผ่านพร้อม Real-time Checklist 6 ข้อ เมื่อครบกำหนด 90 วัน
   - **CIAM Authority Lock (`is_status_locked`) & 1-Click Status API (หมวด C.3 & D.7):**
     - `PATCH /api/v1/directory/accounts/:username/status` ปฏิเสธการแก้สถานะด้วย `409 Conflict` (`status_locked`) หาก `is_status_locked == true` เว้นแต่จะมี `force_override: true` และล้าง Active Sessions ทันทีเมื่อระงับสิทธิ์ (`is_active: false`)
   - **Seamless Logout (ข้อ 5.3):**
     - ผู้ใช้ SSO เมื่อออกจากระบบจะ Redirect กลับสู่ **Central IAM Portal (`https://ciam.windowasia.com/portal`)** ส่วนผู้ใช้ Local จะกลับสู่ `/login` ของ APEX

2. **รองรับ CIAM Health Check & Pin PostgreSQL Image (`27ad65d`, `70d16e5`):**
   - เพิ่ม Public Endpoint `GET /api/auth/sso/config` ใน `app/src/security/ciam.js` และเพิ่มใน `PUBLIC_API_PATHS` ของ `app/src/security/rbac.js`
   - รองรับ Docker Bridge IP `172.18.0.1` ร่วมกับ `157.173.219.153` ใน `verifyCiamManagementAuth` และ `DEFAULT_SYSTEM_SETTINGS.ciam_allowed_ips` ของ `app/src/db/postgres.js`
   - Pin `services.postgres.image` ใน `docker-compose.yml` เป็น `postgres:16.16@sha256:30551eca978d79ccf49d037bc297b5670baea61a04ceca42ff7fd3100163d3ce`

3. **การตรวจสอบ Local & GitHub Actions CI:**
   - `node scripts/verify-local.js` ผ่านครบทุกหมวด (`0 Errors`) บน Commit `70d16e5`, `8477d45`, และล่าสุด `fdb1980`
   - PR #3 (`https://github.com/ITWA-PCL/apex/pull/3`) ผ่าน GitHub Actions CI (`1. Leaked Secret Scan`, `2. Dependency Vulnerability Scan`, `3. Verify Container Build`) ทั้ง 3 Jobs และ Merge เข้า `main` ที่ `4a92ab1` แล้ว

4. **แก้ไขปัญหา CIAM Origin IP & Production SSO Flow (PR #5 `0eb5de6` ← `393efef`, `8477d45`):**
   - **CIAM Origin IP Enforcement (`393efef`):** เพิ่ม `getCiamOriginIp(req)`, อนุญาต `157.173.219.153` และ `172.18.0.1` ใน M2M Whitelist, และบันทึก Origin IP `157.173.219.153` ใน Log ธุรกรรม SSO / M2M (พร้อมเก็บ IP เบราว์เซอร์ไว้ใน `details.client_ip`)
   - **SSO Identity (`Chaiwat.N`), Portal Direct Launch & Logout Redirect (`8477d45`):**
     - เพิ่ม `clearApexSessionCookie` ล้างคุกกี้/เซสชันเก่าของ `U01` (`u01@windowasia.co.th`) ทั้งใน `/auth/start`, `/api/auth/sso/login`, และ `handleSsoCallback`
     - แก้ OIDC Endpoints เป็น `/oauth/authorize`, `/api/v1/oauth/token`, `/api/v1/oauth/userinfo`, รองรับทั้ง `/api/auth/sso/callback`, `/auth/callback`, และ `forwardOAuthParamsToCallback` บน `GET /?code=...&state=...`
     - รองรับ Direct Launch จาก CIAM Portal (`state=ciam_launch_*`) และ JIT Auto-Provisioning (`DIR-PROVISION`) ให้ผู้ใช้ CIAM/AD เช่น `Chaiwat.N` (ห้าม Fallback กลับไป `U01`, เคารพ `active === false` -> `403`)
     - แก้ `#btnTopLogout` ใน `app/public/js/ciam-admin-panel.js` และ `handleSsoLogout` บน `POST/GET /api/auth/sso/logout` ให้ Redirect กลับ `https://ciam.windowasia.com/portal`, และ Bump Service Worker เป็น `apex-pwa-v2` (ไม่แคช `?code=`)

5. **ปรับปรุง User Management มาตรฐานสากล, Persistent Sessions, 3-Tier Accounts, Invite/OTP & Telegram/Email Notifications (PR #6 `0c93d48` & PR #7 `e1d1d5d`):**
   - **PR #6 (`8cb2bd4` -> `0c93d48` on `main`):** อัปเกรดระบบ User Management, Persistent Session Store, Responsive Login UX, และ CIAM Group C/D Sync
   - **PR #7 (`4994ba9` -> `e1d1d5d` on `main`):** จัดทำมาตรฐานบัญชี 3 ประเภท (`Internal · AD Only`, `Internal · Local`, `External · Local`), ระบบส่ง Invite และลงทะเบียนครั้งแรกด้วย OTP (`USER-INVITE`, `USER-REGISTER`), ระบบ 2FA Login OTP (`OTP-SEND`, `OTP-VERIFY`, `OTP-FAIL`), และหน้าตั้งค่าแจ้งเตือน Telegram Bot / Email / SMTP / Webhook (`NOTIFY-TELEGRAM`, `NOTIFY-EMAIL`) ครบวงจรใน `app/src/db/postgres.js`, `app/src/security/notifier.js`, `app/src/security/rbac.js`, `app/src/security/ciam.js`, `app/src/workflow/collections-api.js`, `app/public/js/ciam-admin-panel.js`, `app/public/index.html`, `scripts/verify-local.js`, `TASK.md`, `TASKS.md` และ `HANDOFF.md`

6. **แก้ไขช่องโหว่ Security จากการรีวิว PR #8 (`2e327ee` & `fdb1980` บน `Sec1`):**
   - **PR #8 Round 1 (`2e327ee`):** Fast-forward ซิงค์ `Sec1` กับ `origin/main` (`4994ba9..e1d1d5d`, 0 Conflicts); บังคับผ่าน Password ก่อนขอ/ใช้ 2FA OTP (`otp_password_verified_until`), ผูกวัตถุประสงค์ OTP อย่างเคร่งครัด (`400 otp_purpose_mismatch` ระหว่าง `'register'` กับ `'login_2fa'`, และ `403 already_registered` เมื่อบัญชีที่ Active แล้วขอ OTP ลงทะเบียน), บังคับ SMTP TLS/STARTTLS ก่อน `AUTH LOGIN`/`MAIL FROM`/`DATA` ใน `sendSmtpMail`, และบังคับให้ `email_webhook_url` ต้องเป็น `https://`
   - **PR #8 Round 2 (`fdb1980`):** ผูก Password Verification กับ 2FA OTP เข้ากับ Client/Transaction เดียวกันด้วย `pre_auth_token` สุ่ม 32-byte (`otp_challenge_token_hash` + HttpOnly Cookie `apex_otp_challenge` + `pre_auth_token` ใน JSON Response และ `renderLoginOtpModal`), ป้องกัน HTTPS Webhook Redirect แบบ `307`/`308` ฯลฯ ไปยัง `http://` ด้วย `redirect: 'manual'` ใน `sendEmailNotification` (`notifier.js`), ลบ `otp_challenge_token_hash` ออกจาก `sanitizeDocForResponse` (`rbac.js`), และเพิ่ม Integration Tests แยก 2 Clients (`Section 12c`) + ทดสอบ HTTPS `307`/`308` Redirect Leak Guard (`Section 12e`) ใน `scripts/verify-local.js`

---

### 2. ก้าวต่อไปเมื่อกลับมาพัฒนาต่อ (Next Steps When Resuming)

#### ส่วนของคุณ (Track A — Lead Security & Core Architect):
1. **ติดตามการตรวจและอนุมัติ Pull Request #8 (`Sec1` -> `main`) ที่ `https://github.com/ITWA-PCL/apex/pull/8`:**
   - รอผู้ตรวจ PR (พี่โอ๊ต / ทีมตรวจ) ตรวจสอบ Commit ล่าสุด **`fdb1980`** (`fdb19806658e6481ff6e36dea119d043a9fdaa88`) และผล GitHub Actions CI บน PR #8 แล้วอนุมัติ Merge เข้า `main` (**ห้าม Merge หรือ Deploy เองโดยไม่ได้รับคำสั่ง**)
   - หากมีไฟล์ `HANDOFF.md` บนเครื่อง Local ที่เพิ่งบันทึกไว้ใน Session นี้ ให้พิจารณา Commit/Push หรืออัปเดตตามแผนการทำงานรอบถัดไปเมื่อกลับมาเริ่ม Session ใหม่
2. **Deploy ขึ้น Hostinger VPS (`/var/www/Apex`) หลังได้รับอนุมัติและ Merge PR #8 เข้า `main`:**
   - รันคำสั่ง Deploy บน VPS `/var/www/Apex`:
     - หลัง Merge เข้า `main`: `cd /var/www/Apex` -> `git pull` -> `docker compose -p apex build apex-app` -> `docker compose -p apex up -d apex-app`
   - ฝั่ง **Central IAM (`/var/www/Ciam`)**: ตรวจสอบให้แน่ใจว่า **`web`** (`a10638c`) และ **`api`** (`051a7ac`) Deploy แล้วเช่นกัน
3. **ทดสอบ End-to-End Integration & Staging/Production Verification:**
   - ทดสอบ Flow SSO (`Chaiwat.N` via `https://ciam.windowasia.com/portal` และ Logout Redirect), Flow บัญชี 3 ประเภท (`Internal · AD Only`, `Internal · Local`, `External · Local`), First-Time Invite + Register OTP, 2FA Login OTP ข้ามเบราว์เซอร์/2 Clients, และการแจ้งเตือน Telegram Bot + SMTP STARTTLS + HTTPS Webhook บนระบบจริง (หมายเหตุ: ก่อนหน้านี้ผู้ตรวจแจ้งว่าได้ตรวจ Source และ CI บน `2e327ee` แล้ว แต่ยังไม่ได้รัน Integration Test กับระบบปลายทางจริง)

#### ส่วนของ CFO (Track B — Business Process Lead):
1. ทำงานต่อเนื่องบน Branch `feat/flow-cfo` ในส่วนของ Flow หน้างาน S1–S8, สูตรการเงิน POC / Cashflow และแบบฟอร์มพิมพ์ `F-00` ถึง `F-18` (อย่าลืมซิงค์กับ `origin/main` ล่าสุดหลัง PR #8 Merge แล้วก่อนดำเนินการ)

---

### 3. ข้อควรระวัง / สิ่งที่บล็อกอยู่ (Blockers & Warnings)
- **สถานะ PR #8:** โค้ดล่าสุด (รวม CIAM v2.16.0 & `U01`→`admin` / `Username = User ID`) Push ขึ้น `origin/Sec1` และอัปเดตบน PR #8 (`https://github.com/ITWA-PCL/apex/pull/8`) เรียบร้อยแล้ว **รอผู้ตรวจ PR ตรวจสอบและอนุมัติ Merge เข้า `main` ก่อน Deploy**
- **สถานะ Working Tree บนเครื่อง Local (`D:\Python\APEX`):**
  - มีไฟล์ **`Docs/TestQR-2026-10-29.xlsx`** ที่ยังเป็น Untracked File ใน Git (**ห้าม Stage หรือ Commit ไฟล์นี้**)
