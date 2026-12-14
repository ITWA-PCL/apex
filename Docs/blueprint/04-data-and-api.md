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

## 2. Standard API Matrix

| Group | Method & Path | Auth / RBAC | Purpose |
| :--- | :--- | :--- | :--- |
| **Health** | `GET /api/health` | Public | Container & DB mode probe (`framework_version: 2.19.0`) |
| **Group A** | `GET/PUT/POST /api/settings/ciam-sso` | Admin (`users`) | Read (masked) & update dynamic `system_settings` (`CFG-01`) |
| **Group A** | `POST /api/settings/ciam-sso/test` (`/test-connection`) | Authenticated | OIDC discovery connectivity & latency check |
| **Group A** | `POST /api/settings/notifications/test-telegram`, `test-email` | Admin (`users`) | Test notification channels |
| **Group B** | `GET /api/auth/sso/config`, `GET /api/auth/session` | Public | Login UI & session capability flags |
| **Group B** | `GET /api/v1/auth/login-challenge` | Public (`no-store`) | Issue server-signed HMAC timing challenge |
| **Group B** | `POST /api/auth/login`, `POST /api/auth/otp/request`, `POST /api/auth/otp/verify`, `POST /api/auth/register-first-time` | Public + 3-Layer Bot Defense | Credential/Break-Glass login, Dual-channel 2FA (`totp` / `email`) + Trusted Device (7–14d, default disabled), First-time onboarding |
| **Group B** | `GET /api/auth/2fa/status`, `POST /api/auth/totp/setup`, `POST /api/auth/totp/verify-setup`, `POST /api/auth/2fa/preference`, `POST /api/auth/totp/disable` | Authenticated (Non-AD) | Self-service TOTP QR enrollment, primary 2FA channel selection (`totp` / `email`), TOTP removal |
| **Group B** | `GET /api/auth/trusted-devices`, `DELETE /api/auth/trusted-devices`, `DELETE /api/auth/trusted-devices/:deviceId` | Authenticated | List and revoke remembered trusted devices (7–14 days) |
| **Group B** | `POST /api/v1/users/:id/reset-totp`, `POST /api/v1/users/:id/revoke-trusted-devices` | Admin (`users`) | Admin TOTP reset & trusted device revocation for any user |
| **Group B** | `POST /api/auth/session/keepalive`, `POST /api/auth/local/change-password` | Authenticated | Reset idle timer / 90-day local password rotation (`PW_CHANGE`, revokes trusted devices) |
| **Group B** | `GET /auth/start`, `GET /api/auth/sso/login`, `GET /api/auth/sso/callback`, `GET/POST /api/auth/sso/logout`, `POST /api/auth/sso/break-glass` | Public / Admin | OIDC + PKCE `S256` SSO (`launch=portal` tracking), Launch-Origin-Aware & Idle-Timeout Full Logout (`return_to_portal=1` / `full_logout=1`), & Break-Glass toggle |
| **Group C** | `GET/POST /api/v1/directory/accounts` (+ `/api/directory/accounts`), `PUT .../accounts/:id`, `PATCH .../accounts/:username/status` | `X-Management-API-Key` + IP Whitelist | Two-way M2M reconciliation, local password provisioning, 1-Click offboard |
| **Group D** | `POST /api/settings/ciam-sso/sync-now` | Admin (`users`) | Immediate outbound `FULL_SYNC` with CIAM Hub |
| **Group E** | `GET /api/v1/ai/copilot/status`, `POST /api/v1/ai/copilot/query`, `GET/PUT /api/settings/ai`, `POST /api/settings/ai/test`, `POST /api/ai/chat` | Admin / Authenticated | Read-Only Zero-Training AI Copilot |
| **Group I** | `GET /api/v1/system/blueprint`, `GET /api/v1/system/blueprint/export` (+ `/api/system/blueprint*`) | Admin (`role=admin` + `users`) | In-app System Blueprint Markdown + Mermaid viewer & export |
| **Track B** | `GET /api/v1/bootstrap`, `POST /api/v1/seed`, `GET /api/v1/events`, `/api/v1/db/:collection*`, `/api/v1/finance/verify-*` | Authenticated + Collection/Project/Team RBAC | Business workflows & financial calculations (users mutation enforces strict calendar `account_expires_at` + `sessions_invalidated_at`) |

## 3. RBAC Matrix Summary (10 Roles × 37 Permissions)

- **Internal Roles (8):** `admin` (37/37), `exec`, `pm`, `qc`, `foreman`, `sales`, `acct`, `viewer`.
- **External Roles (2):** `contractor`, `customer` — always have the **17 `EXT_DENY` permissions** (`fin`, `users`, `cost.edit`, `view.poc`, `view.cash`, `bill`, `recv`, `claim.approve`, `claim.pay`, `retcert`, `view.bid`, `bid.edit`, `bid.win`, `team.edit`, `view.port`, `proj.edit`, `hours.edit`) stripped even if granted via overrides.
