# 03. Functions & Modules Catalog — APEX

## 1. Security, IAM & Governance Modules (`app/src/security/`)

| Module / File | Key Functions / Endpoints | Purpose & Business / Security Rules |
| :--- | :--- | :--- |
| `app/src/security/headers.js` | `extractClientIp`, `validateOutboundUrl`, `securityHeadersMiddleware`, `createRateLimiter`, `createAuthRateLimiter`, `createEndpointRateLimiter`, `enforceJsonPayloadCap` | Security headers (`X-Frame-Options: DENY`, `Cache-Control: no-store` on Auth/Settings), SSRF Cloud Metadata guard (OWASP API7), per-endpoint rate limiters (API4), 2MB JSON payload cap on Track A APIs (leaves 25MB intact for Track B media), sliding-window auth rate limiter (10 req/60s) |
| `app/src/security/audit-taxonomy.js` | `EVENT_TAXONOMY_MAP`, `resolveAuditTaxonomy`, `redactSensitiveDetails`, `formatAuditLogsCsv`, `formatAuditLogsEcsJson`, `formatAuditLogsCef` | Windows-aligned numeric Event ID mapping (`4624`–`4740`, `5101`–`5603`), recursive secret redaction (`***REDACTED***`), CSV (formula-injection safe), Elastic Common Schema 8.11 JSON, and CEF exporters |
| `app/src/security/log-shipper.js` | `buildCiamIngestEvent`, `shipLogEventToCiam`, `enqueueLogShipToCiam` | Non-blocking fire-and-forget log shipping to Central IAM `POST /api/v1/logs/ingest` (`timeout: 2500ms`, `redirect: 'manual'`, idempotent `external_event_id`) — never disrupts login or business workflows |
| `app/src/security/rbac.js` | `isPrimaryAdminUser`, `isAccountExpired`, `computeEffectivePermissions`, `resolveRequestUser`, `enforceApiAuthentication`, `canReadCollection`, `canWriteCollection`, `isDocInUserScope`, `sanitizeDocForResponse`, `revokeUserSessions` | Enforces 10 roles × 37 permissions, `EXT_DENY` 17 hard-denied permissions, Account Expiry (`ACCOUNT-EXPIRED`), Dual-Timer Idle Timeout (`TO-01`), preserves `req.apexExpiredSession` for logout, exposes `auth_method`/`launch_origin` on `req.apexUser`, collection/project/team scoping, and strips sensitive hashes/TOTP secrets from responses |
| `app/src/security/ciam.js` | `createLoginChallenge`, `verifyLoginChallenge`, `validatePasswordComplexity`, `checkPasswordExpiry90Days`, `mustEnrollTotpBeforeEmail2fa`, `issueFirstLoginTotpEnrollment`, Groups A–D + First-Login TOTP Enrollment, Self-Service 2FA/Trusted Device & Audit Explorer/Export endpoints | OIDC/PKCE `S256`, RFC 9700 `/auth/start` (`launch=portal`, `prompt=login`, `reason=idle_timeout`), Launch-origin-aware & idle-timeout full SSO logout, strict admin-only settings (`admin`/`super_admin`), SSRF URL guards, `login-challenge` HMAC guard, 90-day local password policy (AD excluded), Forced first-login Google Authenticator enrollment (`require_totp_first_login`), Dual-channel 2FA (TOTP + Email OTP) bound to `pre_auth_token`, Trusted Device (7–14d), Account Expiry guard, Group C M2M (`framework_version: 2.20.0`), Group D `sync-now`, Audit filter & CSV/ECS/CEF export |
| `app/src/security/totp.js` | `generateTotpSecret`, `encryptTotpSecret`, `decryptTotpSecret`, `generateTotpCode`, `verifyTotpCode`, `buildOtpAuthUri`, `generateQrMatrix`, `generateQrSvg` | Zero-dependency RFC 6238 TOTP (HMAC-SHA1, replay-step guard), AES-256-GCM encrypted secrets, RFC 3986 `%20` `otpauth://` encoding for iOS/Android Google Authenticator, and pure-JS ISO/IEC 18004 QR SVG generator (Versions 1–10) |
| `app/src/security/notifier.js` | `sendTelegramNotification`, `sendEmailNotification`, `sendSmtpMail`, `createRegistrationInvite`, `createAndSendOtpChallenge` | Mandatory SMTP TLS/STARTTLS, HTTPS-only email webhook with `redirect: 'manual'` leak prevention, 24h registration invites, 6-digit purpose-bound OTP |
| `app/src/security/copilot.js` | `sanitizeContextForPrivacy`, `GET/PUT /api/settings/ai`, `POST /api/settings/ai/test`, `POST /api/ai/chat`, `/api/v1/ai/copilot/*` | 100% Read-Only & RBAC-scoped AI assistant, DLP secret/PII scrubbing, `ZERO_TRAINING_PRIVACY_HEADERS`, `"store": false` |
| `app/src/security/blueprint.js` | `GET /api/v1/system/blueprint`, `GET /api/v1/system/blueprint/export` (+ `/api/system/blueprint*`) | Admin-only System Blueprint reader & `.md` exporter (reporting dynamic `CIAM_FRAMEWORK_VERSION`) with `VIEW_SYSTEM_BLUEPRINT` / `EXPORT_SYSTEM_BLUEPRINT` audit logs |

## 2. Database & Persistence Layer (`app/src/db/postgres.js`)

| Function | Description & Invariants |
| :--- | :--- |
| `initDatabase()` | Creates/migrates `apex_documents`, `system_settings`, `transaction_logs` (`ip_address NOT NULL`, `idx_tx_logs_ip`), `active_sessions` (`last_activity_at`), and migrates legacy `U01` -> `admin` |
| `buildPrimaryAdminRecord` / `migrateLegacyU01UserMap` | Guarantees canonical Local Admin (`id = uid = username = 'admin'`, `use_ad_auth: false`) while preserving password hash |
| `getSystemSettings` / `updateSystemSettings` | Zero `.env` runtime configuration store with immediate cache invalidation |
| `insertAuditLog` / `getAuditLogs` | ISO 27001 / CIAM v2.20.0 audit writer with additive Windows Event IDs (`event_id`, `category`, `severity`, `status`, `external_event_id`), secret redaction, mandatory `ip_address`, parameterized filtering, and non-blocking CIAM log shipping |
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
| `app/public/js/ciam-admin-panel.js` | Responsive Login Gate (HMAC challenge + `prompt=login` after idle timeout + Google Password Manager attributes), Forced First-Login Google Authenticator Enrollment Modal (`totp_enrollment_required`), Dual-Channel 2FA Login Modal (TOTP + Email OTP + Remember Device 7–14d), Self-Service 2FA/TOTP QR & Trusted Devices Modal, Dual-Timer Idle Countdown Modal (`idle_timeout` logout), Launch-origin-aware Topbar Logout & `401` Handler, Admin-Only `#v-settings` Console (hidden from non-admins), Expandable Audit Log Explorer (Filters + CSV/ECS/CEF Export), System Blueprint Viewer, AI Copilot Widget |
| `app/public/js/apex-cloud-bridge.js` | `window.claude` adapter connecting UI state to PostgreSQL & SSE with reason-aware `401` handling (`X-Session-Expired`) |
| `app/public/index.html` | 10 Business Views, 7 Setup Steps, `S1`–`S8` Opening Matrix, Users/Roles RBAC Matrix, Forms `F-00`–`F-18` |
