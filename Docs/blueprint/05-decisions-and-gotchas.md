# 05. Architecture Decisions & Gotchas — APEX

## 1. Architecture Decision Records (ADRs)

1. **ADR-01: Zero `.env` Dependency for CIAM & AI Configuration**
   - All runtime auth/SSO/notification/AI keys live in PostgreSQL `system_settings` so configuration changes take effect immediately without container rebuilds or `.env` edits.
2. **ADR-02: Canonical `Username = User ID` & Primary Local Admin `admin`**
   - User documents use `username` as canonical `id` and `uid` (`id = uid = username`) so APEX identities align 1:1 with Active Directory `sAMAccountName` and Central IAM.
   - The legacy bootstrap account `U01` was migrated to canonical `admin` (`use_ad_auth: false`), freeing personal AD usernames (such as `Patinun.T`) to be provisioned cleanly as individual AD accounts.
3. **ADR-03: Clock-Skew-Proof HMAC Login Challenge (v2.16.0)**
   - Timing guard uses server-signed HMAC tokens (`GET /api/v1/auth/login-challenge`) comparing `server_now - signed_server_ts >= 350ms` instead of raw client `Date.now()`, eliminating false positives from client clock skew or browser password managers.
4. **ADR-04: Dual-Timer Idle Session Timeout (v2.15.0)**
   - Combines an absolute hard session TTL (`ciam_session_ttl_minutes`, default 480m) with a configurable sliding inactivity limit (`ciam_idle_timeout_minutes`, default 30m) enforced both in `rbac.js` (`TO-01`) and via a 60-second frontend warning modal.
5. **ADR-05: 2FA OTP Client Transaction Binding & Anti-Redirect Leak Guard**
   - Password verification issues a random 32-byte `pre_auth_token` bound to `otp_challenge_token_hash` + HttpOnly `apex_otp_challenge` cookie; SMTP requires TLS/STARTTLS; email webhooks require `https://` with `redirect: 'manual'` rejecting 3xx redirects.
6. **ADR-06: Track A vs Track B Modular Isolation**
   - Security/IAM upgrades live in `app/src/security/`, `app/src/db/postgres.js`, and `app/public/js/ciam-admin-panel.js`, preserving CFO business workflows (`app/src/workflow/`) and `install-tracker_26.html` UI fidelity.
7. **ADR-07: Dual-Channel 2FA (TOTP + Email OTP), Forced First-Login TOTP Enrollment, Account Expiry & Trusted Device (7–14 Days)**
   - External/Local users may enroll a zero-dependency RFC 6238 TOTP Authenticator (QR SVG generated locally, secret encrypted at rest with AES-256-GCM via `APP_MASTER_KEY`, `otpauth://` encoded with RFC 3986 `%20` for clean Google Authenticator display on iOS/Android) and switch freely between `totp` and `email` during login 2FA without extra dependencies or SMS fees.
   - When `system_settings.require_totp_first_login` is enabled (default `'true'`), any existing Non-AD account protected by Email OTP without TOTP enrolled **must first verify its existing Email OTP** (`POST /api/auth/otp/verify`), which rotates `pre_auth_token`, sets `totp_enroll_verified_at` (`verified_via: 'email_otp'`), and only then issues the QR Code; `POST /api/auth/totp/enroll-first-login` rejects password-only tokens with `403 otp_verification_required`. New accounts that already completed out-of-band Invite/Registration OTP (`POST /api/auth/register-first-time`) set `totp_enroll_verified_at` (`verified_via: 'registration_invite_otp'`) and proceed straight to TOTP enrollment before receiving an `apex_session`.
   - Contractor/External accounts support `account_expires_at` enforced on login, OTP, registration, SSO callback, and active session middleware (`ACCOUNT-EXPIRED`), automatically evicting sessions and trusted devices upon expiry.
   - Trusted Device cookies (`apex_trusted_device`, HttpOnly, SHA-256 hashed in `trusted_devices`, clamped 7–14 days) are **disabled by default (`trusted_device_enabled: 'false'`, fail-closed when unset)** and require explicit admin enablement before allowing 2FA bypass after password verification; devices automatically revoke on password change, TOTP enroll (`POST /api/auth/totp/verify-setup`, clearing cookie too), TOTP disable/reset, account expiry, or deactivation.
   - Pre-auth 2FA password-source checks (`otp/request`, `otp/verify`, `totp/enroll-first-login`) share `hasVerifiedPasswordSource(userRecord, settings)` so primary `admin` authenticated via `system_settings.admin_password_hash` behaves identically to regular local users.
   - Login screen (`ciam-admin-panel.js`) follows CIAM v2.20.0 §5.2 visual hierarchy: compact secondary SSO button, prominent primary blue local Sign In CTA, no manual registration link clutter (first-time accounts auto-open the password setup modal on `403 registration_required`), and no database engine disclosure on Login, Top Bar (non-admin), `/api/auth/session` (non-admin/unauthenticated), or external `/api/health`.
   - TOTP enrollment modals (`renderFirstLoginTotpEnrollModal` & `renderUserSecurityModal`) show QR Code scanning + 6-digit verification only (no manual Secret Key step) to simplify onboarding and support.
   - Safe External Account Deletion (`DELETE /api/v1/users/:id` & `/api/v1/db/users/:id`): strictly Admin-only (non-impersonating) and External-account-only (`contractor`/`customer`), blocks active accounts still linked to unfinished projects (`409 active_project_linked`), never deletes `transaction_logs` or business documents, revokes sessions/trusted devices, and writes a permanent `USER-DELETE` (`4726`) audit record with a secret-free `deleted_account_snapshot` and historical evidence counts.
   - Account expiry (`account_expires_at`) enforces strict calendar validation (rejecting non-existent dates such as `2027-02-29`), clamps issued session/trusted-device TTLs, tracks `sessions_invalidated_at`, and revokes ALL user sessions across all devices so pre-expiry or unused sessions cannot resurrect after renewal.
8. **ADR-08: CIAM v2.19.0 Launch-Origin-Aware Logout & Idle Timeout Full Logout**
   - Sessions persist `launch_origin` (`portal` vs `direct`) in `active_sessions` and `ssoSessions` across `/auth/start?launch=portal`, `/api/auth/sso/login`, and `handleSsoCallback` (`ciam_launch_*` portal direct launches always set `portal`).
   - Manual logout of an active SSO session routes to Central IAM `/api/v1/oauth/logout` with `return_to_portal=1` (when `launchOrigin === 'portal'`) or `full_logout=1` (when `launchOrigin === 'direct'`).
   - Idle timeout (`reason=idle_timeout`) on an active SSO session always performs `full_logout=1&reason=idle_timeout` returning to `${appDomain}/?reason=idle_timeout`; `rbac.js` preserves `req.apexExpiredSession` when evicting an expired session so `POST /api/auth/sso/logout` still detects SSO origin, while local/break-glass sessions always remain on APEX (`/` or `/?reason=idle_timeout`).
9. **ADR-09: CIAM v2.20.0 Admin-Only Settings, Windows Event IDs, Non-Blocking Log Ingestion & OWASP API Top 10 Baseline**
   - All settings UI controls (`#apex-nav-settings-btn`, `#btnTopOpenSettings`, `#v-settings`) and backend settings/test endpoints (including `/api/settings/ciam-sso/test*`) enforce strict `admin`/`super_admin` + `users` permission; `auditor` gets read-only access only to System Blueprint and Audit Logs.
   - `transaction_logs` uses strictly additive columns (`event_id`, `category`, `severity`, `status`, `external_event_id`) mapped centrally via `audit-taxonomy.js` (Windows Security Event IDs `4624`–`4740` & CIAM `5101`–`5603`) with recursive secret redaction, preserving 100% compatibility with Track B `DATA-DELETE` and existing callers.
   - Outbound log shipping (`log-shipper.js` -> `POST /api/v1/logs/ingest`) runs via `setImmediate` fire-and-forget with `timeout: 2500ms` and `redirect: 'manual'`, ensuring CIAM outages never interrupt login or CFO business workflows.
   - Global `25 MB` JSON body parser in `app/index.js` is preserved for Track B site photos/PDFs, while Track A routes (`/api/auth`, `/api/v1/auth`, `/api/settings`, `/api/ai`, `/api/v1/ai`) enforce a `2 MB` cap (`413`), SSRF Cloud Metadata guards (`validateOutboundUrl`), `X-Frame-Options: DENY`, `Cache-Control: no-store`, and dedicated endpoint rate limits.
   - SSO login button and `/auth/start` forward `prompt=login&reason=idle_timeout` after idle timeout (CIAM v2.17.0 §14.7.2).

## 2. Critical Operational Gotchas

- **Do NOT overwrite AD accounts with Local Password rotation:** `use_ad_auth === true` accounts must NEVER enter the 90-day local rotation or `register-first-time` flows.
- **Do NOT store secrets in `docs/blueprint/*.md`:** Only reference `system_settings` key names or env var names (ISO 27001 Zero-Secrets Rule).
- **Mandatory Client IP in `transaction_logs`:** Always extract the first IP from `X-Forwarded-For` via `extractClientIp(req)`, or `'127.0.0.1 (SYSTEM)'` for background/cron tasks.
- **Delivery Fee Tax Rule:** Construction delivery charges (`delivery` / `dlv`) are **always VAT 0% (exempt)**.
- **Retention Release (`F-17`):** Must lock against `allAccDate(project, team)` — never issue before 100% of a team's openings are accepted.
- **Non-Destructive Rollback Runbook & Ongoing Expiry Control:**
  1. **Roll back the entire PR #14** via the previous release image (`main` @ `b358950`) or full PR revert matching the actual merge strategy (`git revert -m 1 <merge_sha>` for merge commit, `git revert <squash_sha>` for squash, or reverting all commits of PR #14 in reverse order — **never** revert only a single follow-up commit such as `fa00fda`, which leaves earlier PR #14 changes active).
  2. **Preserve schema and data:** Do **not** drop `trusted_devices` or delete `system_settings` keys as a normal rollback step.
  3. **Read-Only Audit first (zero mutation):** Classify accounts having `account_expires_at` into `EXPIRED_NOW` (`<= NOW()`) vs `UPCOMING_EXPIRY` (`> NOW()`) and inspect their `active_sessions`.
  4. **Exact Same Target Set (`WITH expired_targets`) in one atomic transaction:** Deactivate (`active = false`, `is_active = false`) and delete `active_sessions` **only for the exact same `EXPIRED_NOW` accounts** (`(data->>'account_expires_at')::timestamptz <= NOW()`), leaving accounts whose `account_expires_at > NOW()` untouched.
  5. **Ongoing control while running old code:** Because older code does not enforce `account_expires_at`, run the same idempotent `expired_targets` sweep on a recurring schedule (e.g., hourly/daily cron or Admin check against `UPCOMING_EXPIRY`) until the fixed release is redeployed.

## 3. Pre-Commit & "No Doc, No Done" Checklist

- [ ] Read `docs/blueprint/*.md` before modifying routes, DB schemas, or workflows.
- [ ] Update affected `docs/blueprint/*.md` files whenever APIs, tables, or security flows change.
- [ ] Confirm zero secrets, tokens, or passwords appear in `docs/blueprint/*.md`.
- [ ] Run `node scripts/verify-local.js` and confirm **0 Errors** before committing or pushing.
