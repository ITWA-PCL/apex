# 03. Functions & Modules Catalog — APEX

## 1. Security, IAM & Governance Modules (`app/src/security/`)

| Module / File | Key Functions / Endpoints | Purpose & Business / Security Rules |
| :--- | :--- | :--- |
| `app/src/security/headers.js` | `extractClientIp`, `securityHeadersMiddleware`, `createRateLimiter`, `createAuthRateLimiter` | Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Permissions-Policy`), sliding-window auth rate limiter (10 req/60s with Corporate Whitelist + `IP_RATE_LIMITED`) |
| `app/src/security/rbac.js` | `isPrimaryAdminUser`, `isAccountExpired`, `computeEffectivePermissions`, `resolveRequestUser`, `enforceApiAuthentication`, `canReadCollection`, `canWriteCollection`, `isDocInUserScope`, `sanitizeDocForResponse`, `revokeUserSessions` | Enforces 10 roles × 37 permissions, `EXT_DENY` 17 hard-denied permissions, Account Expiry (`ACCOUNT-EXPIRED`), Dual-Timer Idle Timeout (`TO-01`), preserves `req.apexExpiredSession` for logout, exposes `auth_method`/`launch_origin` on `req.apexUser`, collection/project/team scoping, and strips sensitive hashes/TOTP secrets from responses |
| `app/src/security/ciam.js` | `createLoginChallenge`, `verifyLoginChallenge`, `validatePasswordComplexity`, `checkPasswordExpiry90Days`, Groups A–D + Self-Service 2FA/TOTP & Trusted Device endpoints | OIDC/PKCE `S256`, RFC 9700 `/auth/start` (`launch=portal`), Launch-origin-aware & idle-timeout full SSO logout, `login-challenge` HMAC guard, 90-day local password policy (AD excluded), Dual-channel 2FA (TOTP + Email OTP) bound to `pre_auth_token`, Trusted Device (7–14d), Account Expiry guard, Group C M2M (`framework_version: 2.19.0`), Group D `sync-now` |
| `app/src/security/totp.js` | `generateTotpSecret`, `encryptTotpSecret`, `decryptTotpSecret`, `generateTotpCode`, `verifyTotpCode`, `buildOtpAuthUri`, `generateQrMatrix`, `generateQrSvg` | Zero-dependency RFC 6238 TOTP (HMAC-SHA1, replay-step guard), AES-256-GCM encrypted secrets, and pure-JS ISO/IEC 18004 QR SVG generator (Versions 1–10) |
| `app/src/security/notifier.js` | `sendTelegramNotification`, `sendEmailNotification`, `sendSmtpMail`, `createRegistrationInvite`, `createAndSendOtpChallenge` | Mandatory SMTP TLS/STARTTLS, HTTPS-only email webhook with `redirect: 'manual'` leak prevention, 24h registration invites, 6-digit purpose-bound OTP |
| `app/src/security/copilot.js` | `sanitizeContextForPrivacy`, `GET/PUT /api/settings/ai`, `POST /api/settings/ai/test`, `POST /api/ai/chat`, `/api/v1/ai/copilot/*` | 100% Read-Only & RBAC-scoped AI assistant, DLP secret/PII scrubbing, `ZERO_TRAINING_PRIVACY_HEADERS`, `"store": false` |
| `app/src/security/blueprint.js` | `GET /api/v1/system/blueprint`, `GET /api/v1/system/blueprint/export` (+ `/api/system/blueprint*`) | Admin-only System Blueprint reader & `.md` exporter (reporting dynamic `CIAM_FRAMEWORK_VERSION`) with `VIEW_SYSTEM_BLUEPRINT` / `EXPORT_SYSTEM_BLUEPRINT` audit logs |

## 2. Database & Persistence Layer (`app/src/db/postgres.js`)

| Function | Description & Invariants |
| :--- | :--- |
| `initDatabase()` | Creates/migrates `apex_documents`, `system_settings`, `transaction_logs` (`ip_address NOT NULL`, `idx_tx_logs_ip`), `active_sessions` (`last_activity_at`), and migrates legacy `U01` -> `admin` |
| `buildPrimaryAdminRecord` / `migrateLegacyU01UserMap` | Guarantees canonical Local Admin (`id = uid = username = 'admin'`, `use_ad_auth: false`) while preserving password hash |
| `getSystemSettings` / `updateSystemSettings` | Zero `.env` runtime configuration store with immediate cache invalidation |
| `insertAuditLog` / `getAuditLogs` | ISO 27001 audit writer guaranteeing non-empty `ip_address` (defaults to `'127.0.0.1 (SYSTEM)'`) |
| `saveSession` / `getSession` / `touchSessionActivity` / `deleteUserSessions` | Persistent session store tracking `launch_origin` (`portal`/`direct`), `last_activity_at`, and instant revocation |
| `saveTrustedDevice` / `getTrustedDevice` / `listUserTrustedDevices` / `touchTrustedDevice` / `deleteTrustedDevice` / `deleteUserTrustedDevices` | Persistent Trusted Device store (7–14 days) keyed by SHA-256 token hash |

## 3. Business Process & Financial Modules (`app/src/workflow/`)

| Module / File | Key Functions / Endpoints | Business Rules |
| :--- | :--- | :--- |
| `app/src/workflow/collections-api.js` | `/api/v1/bootstrap`, `/api/v1/seed`, `/api/v1/events` (SSE), `/api/v1/db/:collection*`, `prepareUserMutation` | Canonical `Username = User ID` (`id = uid = username`), protects `admin`, enforces `is_status_locked`, broadcasts SSE updates |
| `app/src/workflow/finance-engine.js` | `calculateContractorClaimWaterfall`, `calculateCustomerInvoice`, `allAccDate` | 8-step subcontractor claim waterfall (retention on full `workValue`), VAT-exempt delivery fee, `F-17` retention release date lock |

## 4. Frontend Modules (`app/public/`)

| File | Key Components |
| :--- | :--- |
| `app/public/js/ciam-admin-panel.js` | Responsive Login Gate (HMAC challenge + Google Password Manager attributes), Dual-Channel 2FA Login Modal (TOTP + Email OTP + Remember Device 7–14d), Self-Service 2FA/TOTP QR & Trusted Devices Modal, Dual-Timer Idle Countdown Modal (`idle_timeout` logout), Launch-origin-aware Topbar Logout & `401` Handler, `#v-settings` Admin Console, System Blueprint Viewer, AI Copilot Widget |
| `app/public/js/apex-cloud-bridge.js` | `window.claude` adapter connecting UI state to PostgreSQL & SSE with reason-aware `401` handling (`X-Session-Expired`) |
| `app/public/index.html` | 10 Business Views, 7 Setup Steps, `S1`–`S8` Opening Matrix, Users/Roles RBAC Matrix, Forms `F-00`–`F-18` |
