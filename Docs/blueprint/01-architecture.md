# 01. Architecture & System Topology — APEX

> **System:** APEX (`https://apex.windowasia.com`) — Door & Window Installation Control System
> **Organization:** Window Asia Public Company Limited
> **CIAM Compliance:** Enterprise Spoke Integration Spec v2.20.0 (Mode A: Cloud Two-Way)
> **Security Standard:** ISO/IEC 27001:2022

## 1. System Architecture Diagram

```mermaid
flowchart TD
    UserBrowser["User Browser / Mobile PWA"] -->|HTTPS TLS 1.3| Traefik["Traefik Reverse Proxy"]
    CIAMServer["Central IAM (ciam.windowasia.com)"] -->|OIDC Callback & Group C Push| Traefik
    Traefik -->|HTTP :3000| ApexApp["APEX Node.js + Express App"]
    ApexApp -->|OIDC / JWKS / Heartbeat| CIAMServer
    ApexApp -->|Non-blocking Log Ingest| CIAMServer
    ApexApp -->|Break-Glass Fallback| ADGateway["Internal AD Gateway"]
    ApexApp -->|SQL + JSONB + Sessions| Postgres["PostgreSQL 16 (apex-postgres)"]
    ApexApp -->|Alerts & 2FA OTP| Notifier["Telegram Bot / SMTP STARTTLS / HTTPS Webhook"]
    ApexApp -->|Read-Only Zero-Training| LLM["External Commercial LLM (Optional)"]
```

## 2. Tech Stack & Runtime Components

| Layer | Technology / Module | Responsibility |
| :--- | :--- | :--- |
| **Runtime & Web Server** | Node.js 20 Alpine + Express (`app/index.js`) | Serves PWA static shell + Track A Security APIs + Track B Collections APIs + SSE |
| **Database** | PostgreSQL 16 (`apex-postgres`, `app/src/db/postgres.js`) | Stores 22 business collections (`apex_documents`), `system_settings`, `transaction_logs`, `active_sessions` |
| **Local Dev Fallback** | JSON Store (`app/data/local-store.json`) | Automatic fallback when PostgreSQL is unavailable during local offline tests |
| **Reverse Proxy** | Traefik (`root_default` network) | TLS termination (`apex.windowasia.com`) forwarding `X-Forwarded-For` / `X-Forwarded-Proto` |
| **Frontend PWA Shell** | Vanilla JS + HTML5 (`app/public/index.html`, `sw.js`, `js/*.js`) | 10 Core Views, 7 Setup Steps, S1–S8 Matrix, Forms `F-00`–`F-18`, Login Gate & Idle Watcher |
| **Security & CIAM** | `app/src/security/` (`ciam.js`, `rbac.js`, `headers.js`, `audit-taxonomy.js`, `log-shipper.js`, `totp.js`, `notifier.js`, `copilot.js`, `blueprint.js`) | OIDC/PKCE `S256`, 3-Layer Bot Defense, 90-Day Rotation, Idle Timeout, `prompt=login`, Admin-Only Settings, Windows Event IDs + Non-blocking CIAM Log Ingestion, SSRF Guard, RBAC (10×37 + `EXT_DENY`), Audit Trail |
| **Business & Finance** | `app/src/workflow/` (`collections-api.js`, `finance-engine.js`) | 22-collection CRUD + SSE real-time sync, 8-step claim waterfall, VAT-exempt delivery, `F-17` guard |

## 3. Ports, Networks & Environment Keys (Zero `.env` Secrets Policy)

- **Container Port:** `3000` (internal `apex-network` + `root_default` for Traefik; zero direct public host ports in production).
- **Zero `.env` Dependency:** CIAM and AI configurations are stored dynamically in PostgreSQL table `system_settings` (never read `CIAM_*` or `AI_COPILOT_*` from `.env`).
- **Allowed Infrastructure Env Vars:** `PORT`, `DATABASE_URL`, `APP_MASTER_KEY`, `APEX_INITIAL_ADMIN_PASSWORD`, `TRUST_PROXY_AUTH_HEADERS`.

## 4. Team Ownership Boundaries

- **Track A (Security & Core Architect):** `app/src/security/`, `app/src/db/postgres.js`, `app/public/js/ciam-admin-panel.js`, `app/public/js/apex-cloud-bridge.js`, `docs/blueprint/`, `auth-proxy/`, `.github/workflows/`, `docker-compose.yml`, `scripts/`.
- **Track B (CFO — Business Process Lead):** `app/src/workflow/`, `app/public/index.html`.
