# 02. Core Business & Security Flows — APEX

## 1. Central IAM SSO Flow (OIDC + PKCE `S256` & RFC 9700 Bounce)

```mermaid
sequenceDiagram
    actor User
    participant Browser as APEX Frontend
    participant Server as APEX Backend
    participant CIAM as Central IAM

    User->>Browser: Click SSO Login or Launch from Portal (/auth/start)
    Browser->>Server: GET /api/auth/sso/login (clears stale session cookie)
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
        Server->>Server: Save active_sessions + Log SSO-01 + Set HttpOnly apex_session
        Server-->>Browser: 302 Redirect -> /
    end
```

## 2. Local Login, Clock-Skew-Proof HMAC Challenge & 2FA OTP Flow

```mermaid
sequenceDiagram
    actor User
    participant UI as Login Overlay
    participant API as ciam.js
    participant DB as postgres.js
    participant Notify as notifier.js

    UI->>API: GET /api/v1/auth/login-challenge (no-store)
    API-->>UI: { challenge_token: "ts.nonce.hmac", min_elapsed_ms: 350 }
    User->>UI: Submit username + password
    UI->>API: POST /api/auth/login (username, password, honeypots, login_challenge)
    API->>API: Layer 1 IP Rate Limit -> Layer 2 Honeypot -> Layer 3 HMAC Timing (>= 350ms)
    API->>DB: Lookup user by username/uid/email (case-insensitive)
    alt AD User while SSO active
        API-->>UI: 403 ad_sso_required (Log SSO-02)
    else Local/External User with 2FA OTP enabled
        API->>DB: Store otp_challenge_token_hash + 10m verified window
        API->>Notify: Dispatch 6-digit OTP (Email TLS / Telegram)
        API-->>UI: 200 { otp_required: true, pre_auth_token } + HttpOnly apex_otp_challenge
        User->>UI: Enter 6-digit OTP
        UI->>API: POST /api/auth/otp/verify (pre_auth_token + otp_code)
        API->>DB: Issue session & clear challenge fields (Log OTP-VERIFY)
    else Local User without OTP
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
