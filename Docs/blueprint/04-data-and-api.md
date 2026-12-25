# 04. Data Model, API Matrix & RBAC — APEX

## 1. Database ER Diagram

```mermaid
erDiagram
    APEX_DOCUMENTS {
        varchar collection PK
        varchar doc_id PK
        jsonb data
        timestamptz updated_at
        varchar updated_by
    }
    SYSTEM_SETTINGS {
        varchar setting_key PK
        text setting_value
        timestamptz updated_at
        varchar updated_by
    }
    ACTIVE_SESSIONS {
        varchar session_id PK
        varchar user_id
        varchar uid
        varchar username
        varchar email
        varchar auth_method
        varchar launch_origin
        boolean must_change_password
        timestamptz authenticated_at
        timestamptz last_activity_at
        timestamptz expires_at
    }
    TRUSTED_DEVICES {
        varchar device_id PK
        varchar user_id
        varchar uid
        varchar username
        varchar email
        varchar token_hash
        varchar device_label
        text user_agent
        varchar ip_address
        integer trust_days
        timestamptz created_at
        timestamptz last_used_at
        timestamptz expires_at
    }
    TRANSACTION_LOGS {
        serial id PK
        varchar event_code
        integer event_id
        varchar category
        varchar severity
        varchar status
        varchar external_event_id
        varchar actor_id
        varchar actor_email
        varchar actor_role
        varchar ip_address
        varchar target_resource
        jsonb details
        timestamptz created_at
    }
```

### 22+ Business Collections (`apex_documents`)
`projects`, `openings`, `bids`, `customers`, `sales`, `budgets`, `drawings`, `materials`, `labor`, `others`, `teams`, `engagements`, `claims`, `cinvoices`, `handovers`, `ncrs`, `issues`, `dailies`, `timesheets`, `users`, `roles`, `settings`, `assets`.

## 2. Standard API Matrix (API Inventory — OWASP API9)

| Group | Method & Path | Auth / RBAC | Status | Purpose |
| :--- | :--- | :--- | :---: | :--- |
| **Health** | `GET /api/health` | Public (DB field local/Admin only) | `ACTIVE` | Container & framework probe (`framework_version: 2.20.0`; `database` returned only for local probes or Admin) |
| **Group A** | `GET/PUT/POST /api/settings/ciam-sso` | Strict Admin (`admin`/`super_admin` + `users`) | `ACTIVE` | Read (masked) & update dynamic `system_settings` (`CFG-01`, SSRF validated, 2MB cap) |
| **Group A** | `POST /api/settings/ciam-sso/test` (`/test-connection`) | Strict Admin (`admin`/`super_admin` + `users`) | `ACTIVE` | OIDC discovery connectivity & latency check (SSRF guard, `redirect: manual`, 15/min) |
| **Group A** | `POST /api/settings/notifications/test-telegram`, `test-email` | Strict Admin (`admin`/`super_admin` + `users`) | `ACTIVE` | Test notification channels (15/min rate limit) |
| **Group B** | `GET /api/auth/sso/config`, `GET /api/auth/session` | Public (`database_mode` Admin only) | `ACTIVE` | Login UI & session capability flags (`framework_version: 2.20.0`; `database_mode` omitted for unauthenticated/non-admin callers) |
| **Group B** | `GET /api/v1/auth/login-challenge` | Public (`no-store`) | `ACTIVE` | Issue server-signed HMAC timing challenge |
| **Group B** | `POST /api/auth/login`, `POST /api/auth/otp/request`, `POST /api/auth/otp/verify`, `POST /api/auth/totp/enroll-first-login`, `POST /api/auth/register-first-time` | Public + 3-Layer Bot Defense + 2MB cap | `ACTIVE` | Credential/Break-Glass login, Forced first-login Google Authenticator enrollment (`require_totp_first_login`, bound to `pre_auth_token`), Dual-channel 2FA (`totp` / `email`) + Trusted Device (7–14d, default disabled), First-time onboarding |
| **Group B** | `GET /api/auth/2fa/status`, `POST /api/auth/totp/setup`, `POST /api/auth/totp/verify-setup`, `POST /api/auth/2fa/preference`, `POST /api/auth/totp/disable` | Authenticated (Non-AD) | `ACTIVE` | Self-service TOTP QR enrollment, primary 2FA channel selection (`totp` / `email`), TOTP removal |
| **Group B** | `GET /api/auth/trusted-devices`, `DELETE /api/auth/trusted-devices`, `DELETE /api/auth/trusted-devices/:deviceId` | Authenticated | `ACTIVE` | List and revoke remembered trusted devices (7–14 days) |
| **Group B** | `POST /api/v1/users/:id/reset-totp`, `POST /api/v1/users/:id/revoke-trusted-devices`, `DELETE /api/v1/users/:id` (+ `/api/v1/db/users/:id`) | Strict Admin (`users`, non-impersonating) | `ACTIVE` | Admin TOTP reset, trusted device revocation & safe external account deletion (blocks active projects with `409`, preserves all `transaction_logs` & business docs, records `USER-DELETE` `4726` snapshot) |
| **Group B** | `POST /api/auth/session/keepalive`, `POST /api/auth/local/change-password` | Authenticated | `ACTIVE` | Reset idle timer / 90-day local password rotation (`PW_CHANGE`, revokes trusted devices) |
| **Group B** | `GET /auth/start`, `GET /api/auth/sso/login`, `GET /api/auth/sso/callback`, `GET/POST /api/auth/sso/logout`, `POST /api/auth/sso/break-glass` | Public / Strict Admin | `ACTIVE` | OIDC + PKCE `S256` SSO (`launch=portal`, `prompt=login`, `reason=idle_timeout`), Launch-Origin-Aware & Idle-Timeout Full Logout (`return_to_portal=1` / `full_logout=1`), & Break-Glass toggle |
| **Group C** | `GET/POST /api/v1/directory/accounts` (+ `/api/directory/accounts`), `PUT .../accounts/:id`, `PATCH .../accounts/:username/status` | `X-Management-API-Key` + IP Whitelist | `ACTIVE` | Two-way M2M reconciliation, local password provisioning, 1-Click offboard |
| **Group D** | `POST /api/settings/ciam-sso/sync-now` | Strict Admin (`admin`/`super_admin` + `users`) | `ACTIVE` | Immediate outbound `FULL_SYNC` with CIAM Hub |
| **Group E** | `GET /api/v1/ai/copilot/status`, `POST /api/v1/ai/copilot/query`, `GET/PUT /api/settings/ai`, `POST /api/settings/ai/test`, `POST /api/ai/chat` | Strict Admin / Authenticated (30/min, 2MB cap) | `ACTIVE` | Read-Only Zero-Training AI Copilot (SSRF guard, `redirect: manual`) |
| **Group I** | `GET /api/v1/system/blueprint`, `GET /api/v1/system/blueprint/export` (+ `/api/system/blueprint*`) | Strict Admin / Auditor (`auditor` read-only) | `ACTIVE` | In-app System Blueprint Markdown + Mermaid viewer & export |
| **Group K** | `GET /api/v1/audit-logs` (+ `/api/v1/audit/logs`), `GET /api/v1/audit-logs/export` (+ `/api/v1/audit/logs/export`) | Strict Admin / Auditor (20/min export) | `ACTIVE` | Windows-aligned Audit Log Explorer filtering (`event_id`, `category`, `severity`, `status`, `search`, dates) & Export (`csv`, `json` ECS 8.11, `cef`) |
| **Track B** | `GET /api/v1/bootstrap`, `POST /api/v1/seed`, `GET /api/v1/events`, `/api/v1/db/:collection*`, `/api/v1/finance/verify-*` | Authenticated + Collection/Project/Team RBAC | `ACTIVE` | Business workflows & financial calculations (25MB body limit retained for media/PDF uploads) |

## 3. RBAC Matrix Summary (10 Roles × 37 Permissions)

- **Internal Roles (8):** `admin` (37/37), `exec`, `pm`, `qc`, `foreman`, `sales`, `acct`, `viewer`.
- **External Roles (2):** `contractor`, `customer` — always have the **17 `EXT_DENY` permissions** (`fin`, `users`, `cost.edit`, `view.poc`, `view.cash`, `bill`, `recv`, `claim.approve`, `claim.pay`, `retcert`, `view.bid`, `bid.edit`, `bid.win`, `team.edit`, `view.port`, `proj.edit`, `hours.edit`) stripped even if granted via overrides.
