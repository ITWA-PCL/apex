# 02. Core Business & Security Flows — APEX

## 1. Central IAM SSO Flow (OIDC + PKCE `S256` & RFC 9700 Bounce)

```mermaid
sequenceDiagram
    actor User
    participant Browser as APEX Frontend
    participant Server as APEX Backend
    participant CIAM as Central IAM

    User->>Browser: Click SSO Login or Launch from Portal (/auth/start?launch=portal)
    Browser->>Server: GET /api/auth/sso/login (clears stale session cookie, stores launchOrigin)
    Server->>Server: Generate PKCE code_verifier, S256 code_challenge, state
    Server-->>Browser: 302 Redirect -> /oauth/authorize
    Browser->>CIAM: Authenticate AD / Local Portal User
    CIAM-->>Browser: 302 Redirect -> /api/auth/sso/callback?code=...&state=...
    Browser->>Server: GET /api/auth/sso/callback
    Server->>CIAM: POST /api/v1/oauth/token (with code_verifier if Spoke-initiated)
    CIAM-->>Server: access_token + id_token
    Server->>CIAM: GET /api/v1/oauth/userinfo
    CIAM-->>Server: preferred_username, email, roles, ciam_origin_ip
    Server->>Server: Resolve user by username/email (or JIT provision)
    alt active === false
        Server-->>Browser: 403 Forbidden (Log SSO-04, NEVER auto-enable)
    else active === true
        Server->>Server: Save active_sessions (with launch_origin) + Log SSO-01 + Set HttpOnly apex_session
        Server-->>Browser: 302 Redirect -> /
    end
```

### 1.1 Launch-Origin-Aware SSO Logout & Idle Timeout Full Logout (v2.19.0)

```mermaid
sequenceDiagram
    actor User
    participant UI as Topbar / Idle Watcher
    participant RBAC as rbac.js
    participant API as ciam.js (/api/auth/sso/logout)
    participant CIAM as Central IAM

    User->>UI: Manual Logout or Idle Timeout
    UI->>API: POST /api/auth/sso/logout { reason?: "idle_timeout" }
    RBAC-->>API: Preserve req.apexExpiredSession if session just expired
    API->>API: Clear apex_session + Log SSO-03 (reason, launch_origin, auth_method)
    alt reason === "idle_timeout" AND SSO active
        API-->>UI: { redirect_uri: "CIAM /api/v1/oauth/logout?full_logout=1&reason=idle_timeout&post_logout_redirect_uri=/?reason=idle_timeout" }
        UI->>CIAM: Full SSO Logout -> Redirect back to /?reason=idle_timeout
        Note over UI,CIAM: Re-login via SSO button forwards ?prompt=login&reason=idle_timeout (v2.17.0)
    else Manual Logout AND SSO active AND launchOrigin === "portal"
        API-->>UI: { redirect_uri: "CIAM /api/v1/oauth/logout?return_to_portal=1&post_logout_redirect_uri=/" }
        UI->>CIAM: End session & return to CIAM Portal
    else Manual Logout AND SSO active AND launchOrigin === "direct"
        API-->>UI: { redirect_uri: "CIAM /api/v1/oauth/logout?full_logout=1&post_logout_redirect_uri=/" }
        UI->>CIAM: Full SSO Logout -> Redirect back to /
    else Local Session or Break-Glass Active
        API-->>UI: { redirect_uri: "/" or "/?reason=idle_timeout" }
        UI->>UI: Reload Spoke Login Overlay locally
    end
```

## 2. Local Login, Account Expiry, Dual-Channel 2FA (TOTP + Email OTP) & Trusted Device (7–14d)

```mermaid
sequenceDiagram
    actor User
    participant UI as Login Overlay
    participant API as ciam.js
    participant DB as postgres.js
    participant TOTP as totp.js
    participant Notify as notifier.js

    UI->>API: GET /api/v1/auth/login-challenge (no-store)
    API-->>UI: { challenge_token: "ts.nonce.hmac", min_elapsed_ms: 350 }
    User->>UI: Submit username + password
    API->>API: Layer 1 IP Rate Limit -> Layer 2 Honeypot -> Layer 3 HMAC Timing (>= 350ms)
    API->>DB: Lookup user by username/uid/email (case-insensitive)
    alt active === false
        API-->>UI: 403 account_inactive (Log SSO-04)
    else account_expires_at <= NOW()
        API->>DB: Revoke sessions + trusted_devices -> Log ACCOUNT-EXPIRED
        API-->>UI: 403 account_expired
    else AD User while SSO active
        API-->>UI: 403 ad_sso_required (Log SSO-02)
    else Local/External User with 2FA (TOTP or Email OTP)
        alt Valid Trusted Device Cookie (apex_trusted_device, 7-14 days)
            API->>DB: Verify SHA-256 tokenHash + touchTrustedDevice
            API->>DB: Check 90-day password rotation -> issueSession (Log SSO-01)
        else TOTP Not Enrolled & require_totp_first_login === true
            API->>DB: Clear totp_pending_secret_enc + totp_enroll_verified_at
            API->>Notify: Dispatch existing 6-digit Email OTP (login_2fa)
            API-->>UI: 200 { otp_required: true, method: "email", totp_enrollment_after_otp: true, pre_auth_token }
            User->>UI: Verify existing Email OTP first
            UI->>API: POST /api/auth/otp/verify (pre_auth_token, otp_code, method: "email")
            API->>TOTP: Rotate pre_auth_token + set totp_enroll_verified_at + generate QR SVG (%20)
            API-->>UI: 200 { totp_enrollment_required: true, email_otp_verified: true, qr_svg, manual_secret, rotated pre_auth_token }
            User->>UI: Scan QR with Google Authenticator & submit 6-digit code
            UI->>API: POST /api/auth/totp/enroll-first-login (rotated pre_auth_token, totp_code, remember_device, trust_days)
            API->>TOTP: Require totp_enroll_verified_at & verify RFC 6238 code (replay step saved)
            API->>DB: Activate totp_enabled + clear enrollment markers + issueSession (Log TOTP-ENROLL)
        else New or Untrusted Device
            API->>DB: Store otp_challenge_token_hash + 10m verified window
            opt Active Method is email
                API->>Notify: Dispatch 6-digit OTP (Email TLS / Telegram)
            end
            API-->>UI: 200 { otp_required: true, method, available_methods: [totp, email], pre_auth_token } + HttpOnly apex_otp_challenge
            User->>UI: Choose Authenticator (TOTP) or Email OTP + optional "Remember Device (7-14 days)"
            UI->>API: POST /api/auth/otp/verify (pre_auth_token, otp_code, method, remember_device, trust_days)
            alt method === 'totp'
                API->>TOTP: Verify RFC 6238 code (AES-256-GCM secret + replay step guard)
            else method === 'email'
                API->>DB: Verify 6-digit Email OTP + purpose === 'login_2fa'
            end
            opt remember_device === true
                API->>DB: Save trusted_devices (7-14d) + Set HttpOnly apex_trusted_device
            end
            API->>DB: Issue session & clear challenge fields (Log OTP-VERIFY)
        end
    else Local User without 2FA
        API->>DB: Check 90-day rotation (password_changed_at) -> issueSession (Log SSO-01)
    end
```

## 3. Dual-Timer Idle Session Timeout Flow (ISO 27001 A.9.4.2)

```mermaid
sequenceDiagram
    participant UI as Idle Timeout Watcher
    participant API as rbac.js / ciam.js
    participant DB as active_sessions / transaction_logs

    Note over UI,DB: Configurable idle limit (default 30 min) + Hard TTL (default 480 min)
    UI->>UI: Listen passive user events (throttled 1.5s)
    alt Idle reaches (limit - 60s)
        UI->>UI: Show Warning Countdown Modal (60s)
        opt User clicks "Extend Session"
            UI->>API: POST /api/auth/session/keepalive
            API->>DB: Update last_activity_at = NOW()
        end
    else Idle exceeds limit (Backend Guard on every API request)
        API->>DB: Delete session + Log TO-01 (session_idle_timeout) with Client IP
        API-->>UI: 401 + Header X-Session-Expired: idle_timeout
        UI->>UI: Redirect to /?reason=idle_timeout
    end
```

## 4. Installation Stages (`S1`–`S8`) & 8-Step Contractor Claim Waterfall

```mermaid
flowchart LR
    S1["S1: Plan & Team"] --> S2["S2: Site Survey (Hold Point)"]
    S2 --> S3["S3: Delivery Inspection (Hold Point)"]
    S3 --> S4["S4: Frame & Sash Install"]
    S4 --> S5["S5: Hardware & Seal"]
    S5 --> S6["S6: Internal QC (Hold Point / NCR)"]
    S6 --> S7["S7: Customer Handover (Hold Point)"]
    S7 --> S8["S8: Project Closure (7 Checks + 6 Docs)"]
```

## 5. Centralized Audit Log Ingestion & SIEM Interoperability (v2.20.0)

```mermaid
flowchart LR
    Action["Security / Auth / Admin Event"] --> DB["postgres.js insertAuditLog()"]
    DB --> Tax["audit-taxonomy.js (Windows Event ID 4624-4740 / 5101-5603)"]
    Tax --> Redact["Recursive Secret Redaction (***REDACTED***)"]
    Redact --> PG["PostgreSQL transaction_logs (local source of truth)"]
    Redact -.->|setImmediate non-blocking 2.5s timeout| Ship["log-shipper.js -> POST /api/v1/logs/ingest"]
    PG --> Explorer["Expandable Audit Log Explorer & Export (CSV / ECS 8.11 JSON / CEF)"]
```
