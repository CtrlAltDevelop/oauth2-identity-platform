# OAuth2 Identity Platform — Complete Design & Execution Spec

> An identity and authorization platform (Authorization Server + OpenID Provider) built in Python, with sample microservices and demo clients.
> Goal: a portfolio project that demonstrates deep understanding of OAuth2/OIDC and modern token security (DPoP, PAR, PKCE, Token Exchange, Passkeys).

- **Document status:** v1.2 — final design, before implementation (v1.1 added App Lifecycle §28, Security Hardening §29, Platform Extensions §30; v1.2 adds the Admin Panel and API §31, the Client-Aware Login UI §32, and Limitations and Licensing §33, and closes the open decisions listed there)
- **Language:** English
- **Project name:** `oauth2-identity-platform` (short internal name: **IdP**)

---

## Table of Contents

1. [Vision and Goals](#1-vision-and-goals)
2. [Project Scope](#2-project-scope)
3. [Implemented Standards](#3-implemented-standards)
4. [Technology Stack](#4-technology-stack)
5. [Architecture](#5-architecture)
6. [Repository Layout](#6-repository-layout)
7. [Data Model](#7-data-model)
8. [Token Design](#8-token-design)
9. [Endpoints](#9-endpoints)
10. [Flows](#10-flows)
11. [Scope, Role and Audience Design](#11-scope-role-and-audience-design)
12. [Session Management](#12-session-management)
13. [Security](#13-security)
14. [Resource Servers](#14-resource-servers)
15. [Gateway](#15-gateway)
16. [Demo Clients](#16-demo-clients)
17. [Observability](#17-observability)
18. [Testing Strategy](#18-testing-strategy)
19. [CI/CD and Code Quality](#19-cicd-and-code-quality)
20. [Configuration and Deployment](#20-configuration-and-deployment)
21. [Phased Roadmap](#21-phased-roadmap)
22. [Demo Scenarios (Attack and Defense)](#22-demo-scenarios-attack-and-defense)
23. [Documentation and ADRs](#23-documentation-and-adrs)
24. [Portfolio Presentation Guide](#24-portfolio-presentation-guide)
25. [Risks](#25-risks)
26. [Glossary](#26-glossary)
27. [References](#27-references)
28. [Application Lifecycle (Add / Remove App)](#28-application-lifecycle-add--remove-app)
29. [Security Hardening (v1.1)](#29-security-hardening-v11)
30. [Platform Extensions (v1.1)](#30-platform-extensions-v11)
31. [Admin Panel and Admin API (v1.2)](#31-admin-panel-and-admin-api-v12)
32. [Client-Aware Login UI (v1.2)](#32-client-aware-login-ui-v12)
33. [Limitations, Licensing and Decisions (v1.2)](#33-limitations-licensing-and-decisions-v12)

---

## 1. Vision and Goals

### 1.1 Problem
Multiple applications and microservices need to:
- Authenticate users in one place (SSO).
- Restrict each app's access to each service with **scopes**.
- Make stolen or injected tokens useless.
- Make every login and every app session traceable and revocable.

### 1.2 Technical goals

| # | Goal | Success criterion |
|---|---|---|
| G1 | Authorization Server aligned with OAuth 2.1 / RFC 9700 | All flow tests green; PKCE mandatory |
| G2 | Complete OIDC Provider | Passes Basic/Config OP in the OpenID Conformance Suite |
| G3 | Sender-constrained tokens | DPoP works; "stolen token is rejected" demo |
| G4 | Multiple independent microservices with scope/audience | Each service accepts only tokens meant for it |
| G5 | Per-app and per-login sessions | Session list, revocation, Back-Channel Logout |
| G6 | MFA / Passkeys | WebAuthn and TOTP |
| G7 | One-command run | `docker compose up` and the demo is ready |
| G8 | Engineering quality | Test coverage ≥ 80%, CI, security scanning, ADRs |

### 1.3 Portfolio audience
Engineering managers and engineers who want to see that the author understands real authentication problems (rotation, replay, reuse detection, mix-up), not only "issuing JWTs".

---

## 2. Project Scope

### 2.1 In scope
- Authorization Server + OIDC Provider
- Grants: `authorization_code` (+PKCE), `client_credentials`, `refresh_token`, `device_code`, `token-exchange`
- DPoP, PAR, Resource Indicators, `iss` in authorization response, JWT Access Token Profile
- Registration/login, email verification, password recovery, MFA (TOTP + Passkeys)
- Consent, client and scope management through an **Admin API and an Admin Panel** (both core, see §31)
- **Client-aware login UI**: the login page shows which app (`client_id`) the user is signing in to, and a "sign in with a client ID" entry page (§32)
- Central session, client session, logout (RP-initiated + Back-Channel)
- RBAC via role claims; simple policy
- 2–3 sample Resource Servers, 2 demo clients
- Audit log, metrics, tracing, structured logs

### 2.2 Out of scope (deliberately)
- Kubernetes, service mesh, Kafka
- Full multi-tenancy (only an optional `tenant_id` in the last phase)
- SAML / LDAP
- Complex UI; login/consent pages are simple but decent (Jinja2 + light CSS)
- Implicit and Resource Owner Password grants (**intentionally omitted**; explained in an ADR)

---

## 3. Implemented Standards

| Standard | Topic | Phase |
|---|---|---|
| RFC 6749 | OAuth 2.0 Framework | 1 |
| RFC 6750 | Bearer Token Usage | 1 |
| RFC 7636 | PKCE | 2 |
| RFC 7519 / 7515 / 7517 | JWT / JWS / JWK | 1 |
| RFC 8414 | Authorization Server Metadata | 2 |
| RFC 7009 | Token Revocation | 3 |
| RFC 7662 | Token Introspection | 3 |
| RFC 9068 | JWT Profile for Access Tokens (`typ: at+jwt`) | 2 |
| OIDC Core 1.0 | id_token, userinfo, nonce, `acr`, `auth_time` | 4 |
| OIDC Discovery 1.0 | `/.well-known/openid-configuration` | 4 |
| OIDC Core §4 Third-Party Initiated Login (`initiate_login_uri`) | "Sign in with a client ID" entry page | 2 |
| OIDC RP-Initiated Logout 1.0 | | 5 |
| OIDC Back-Channel Logout 1.0 | | 5 |
| RFC 9449 | **DPoP** | 6 |
| RFC 9126 | **PAR** | 6 |
| RFC 9207 | `iss` in authorization response | 6 |
| RFC 8707 | Resource Indicators | 6 |
| RFC 8693 | Token Exchange | 7 |
| RFC 8628 | Device Authorization Grant | 7 |
| RFC 7591 | Dynamic Client Registration (optional) | 8 |
| RFC 7592 | Client Registration Management (update/delete an app) | 8 |
| RFC 9470 | Step-Up Authentication Challenge Protocol | 6 |
| RFC 9396 | Rich Authorization Requests (RAR) | 8 |
| RFC 9101 | JWT-Secured Authorization Request (JAR) | 8 |
| RFC 8725 | JWT Best Current Practices | 1 |
| RFC 8252 | OAuth 2.0 for Native Apps (loopback/claimed-HTTPS redirects) | 7 |
| OpenID Shared Signals (CAEP/RISC) | Session-revoked / credential-changed events | 8 |
| FAPI 2.0 Security Profile | Target profile for the "high-security" client class | 8 |
| RFC 8705 | mTLS-bound tokens (optional) | 8 |
| RFC 9700 | OAuth 2.0 Security Best Current Practice | all |
| RFC 6238 | TOTP | 4 |
| WebAuthn L2 | Passkeys | 4 |

---

## 4. Technology Stack

| Layer | Choice | Reason |
|---|---|---|
| Language | Python 3.12+ | Modern async, full typing |
| Web framework | **FastAPI** + Uvicorn | Async, automatic OpenAPI, dependency injection for scope checks |
| Validation | Pydantic v2 | Strict schemas at system boundaries |
| ORM | SQLAlchemy 2.x (async) + asyncpg | Standard, type-safe |
| Migrations | Alembic | Schema versioning |
| Database | PostgreSQL 16 | Strong transactions and constraints |
| Short-lived state | Redis 7 | jti replay, rate limit, denylist, nonce |
| JOSE | `joserfc` (or PyJWT + `cryptography`) | JWS/JWK/JWT, DPoP |
| Password hashing | `argon2-cffi` | PHC winner |
| TOTP | `pyotp` | RFC 6238 |
| WebAuthn | `webauthn` (py_webauthn) | Passkey registration/verification |
| Templates | Jinja2 | login/consent pages |
| HTTP client | `httpx` | JWKS fetch, back-channel logout, tests |
| Logging | `structlog` | JSON logs |
| Metrics | `prometheus-client` | |
| Tracing | OpenTelemetry (OTLP → Jaeger/Tempo) | |
| Testing | pytest, pytest-asyncio, testcontainers, hypothesis, respx | |
| Quality | ruff, mypy (strict), bandit, pip-audit, pre-commit | |
| Gateway | Traefik v3 | Label-based, simple |
| Containers | Docker + Docker Compose | |
| CI | GitHub Actions | |

> **Key decision:** implement the OAuth flows **ourselves** (to demonstrate protocol understanding) and use libraries only for cryptography/JOSE. ADR-001 records the comparison with Authlib.
> **Rule:** never write your own cryptographic algorithms.

---

## 5. Architecture

### 5.1 Overview

```mermaid
flowchart LR
  subgraph Clients
    W[Web App\nauthz code + PKCE + DPoP]
    B[Backend Job\nclient_credentials]
    T[CLI / TV\ndevice code]
  end

  subgraph Edge
    G[Traefik Gateway\nTLS, rate limit, routing]
  end

  subgraph Core
    IDP[idp-service\nAuthorization Server + OIDC]
    PG[(PostgreSQL)]
    R[(Redis)]
  end

  subgraph ResourceServers
    O[orders-api\naud=orders-api]
    U[users-api\naud=users-api]
    N[notify-api\naud=notify-api]
  end

  subgraph Observability
    P[Prometheus]
    GR[Grafana]
    J[Jaeger]
    L[Loki]
  end

  W --> G
  B --> G
  T --> G
  G --> IDP
  G --> O
  G --> U
  IDP --> PG
  IDP --> R
  O -. JWKS cache .-> IDP
  U -. JWKS cache .-> IDP
  N -. JWKS cache .-> IDP
  O -- token exchange --> IDP
  IDP -- back-channel logout --> W
  IDP --> P
  O --> P
  P --> GR
  IDP --> J
  IDP --> L
```

### 5.2 Services

| Service | Internal port | Responsibility |
|---|---|---|
| `idp-service` | 8000 | All OAuth/OIDC endpoints, login/consent UI, Admin API |
| `orders-api` | 8001 | Sample Resource Server (scopes: `orders:read`, `orders:write`) |
| `users-api` | 8002 | Sample Resource Server (scopes: `users:read`, `users:write`) |
| `notify-api` | 8003 | Token Exchange target (optional) |
| `demo-web` | 3000 | Web client (authz code + PKCE + DPoP) |
| `demo-worker` | — | Service-to-service client (client_credentials) |
| `postgres` | 5432 | |
| `redis` | 6379 | |
| `traefik` | 80/443 | |
| `prometheus/grafana/jaeger/loki` | — | Observability |

### 5.3 Architectural principles
1. **Stateless Resource Servers:** verify tokens using only a cached JWKS.
2. **State only in the IdP:** sessions, codes, refresh tokens, consent.
3. **Fail closed:** any validation error ⇒ request rejected.
4. **Least privilege:** minimal scope, explicit audience, short lifetime.
5. **Defense in depth:** multiple layers (PKCE + DPoP + rotation + rate limit).
6. **Layered code:** `api → service → repository` with no reverse dependencies; protocol logic is decoupled from FastAPI (testable without HTTP).

### 5.4 Layering inside `idp-service`

```
HTTP layer (routers)        ← parse/validate/serialize only
  └─ Application services   ← flow logic (AuthorizeService, TokenService, SessionService, ...)
       └─ Domain            ← entities, value objects, domain errors (no I/O)
       └─ Infrastructure    ← repositories, redis, keystore, email, webauthn
```

---

## 6. Repository Layout

```
oauth2-identity-platform/
├── PROJECT_SPEC.md
├── LICENSE                        # AGPL-3.0-only (§33.2, ADR-0015)
├── README.md
├── AGENTS.md                      # project instructions for coding agents
├── docker-compose.yml
├── docker-compose.observability.yml
├── Makefile
├── .env.example
├── .pre-commit-config.yaml
├── pyproject.toml                 # (workspace: shared ruff/mypy/pytest config)
├── .github/workflows/
│   ├── ci.yml
│   └── security.yml
├── docs/
│   ├── architecture.md
│   ├── flows/                     # sequence diagram per flow
│   ├── threat-model.md            # STRIDE
│   ├── adr/                       # 0001-*.md ...
│   ├── api/openapi.json
│   └── demo-attack-defense.md
├── services/
│   ├── idp/
│   │   ├── pyproject.toml
│   │   ├── Dockerfile
│   │   ├── alembic/
│   │   ├── src/idp/
│   │   │   ├── main.py
│   │   │   ├── config.py          # pydantic-settings
│   │   │   ├── api/               # routers: authorize, token, jwks, userinfo,
│   │   │   │                      #   revoke, introspect, par, device, logout,
│   │   │   │                      #   discovery, account, admin
│   │   │   ├── services/          # authorize, token, session, consent, mfa, ...
│   │   │   ├── domain/            # entities, errors, enums
│   │   │   ├── infra/
│   │   │   │   ├── db/            # models, repositories, uow
│   │   │   │   ├── redis/         # jti store, denylist, rate limiter
│   │   │   │   ├── crypto/        # keystore, jwt, dpop, hashing
│   │   │   │   └── email/
│   │   │   ├── web/               # templates, static
│   │   │   │   ├── public/        #   client-aware login, consent, client-ID entry (§32)
│   │   │   │   └── admin/         #   admin panel pages + htmx partials (§31)
│   │   │   └── observability/     # logging, metrics, tracing
│   │   └── tests/
│   │       ├── unit/
│   │       ├── integration/
│   │       ├── security/          # attack scenarios
│   │       └── e2e/
│   ├── orders_api/
│   ├── users_api/
│   └── notify_api/
├── libs/
│   └── resource_guard/            # shared package: verify JWT + DPoP + scope dependency
├── clients/
│   ├── demo_web/
│   └── demo_worker/
├── deploy/
│   ├── traefik/
│   ├── prometheus/
│   ├── grafana/dashboards/
│   └── scripts/                   # seed, key generation, reset
└── tests_e2e/                     # end-to-end tests of the whole platform
```

> `libs/resource_guard` is deliberately a separate library: every Resource Server uses it, so verification logic lives in one place (DRY).

---

## 7. Data Model

### 7.1 Tables (PostgreSQL)

> General rules: PKs are UUIDv7 (or UUIDv4); `created_at/updated_at` everywhere (timestamptz); no raw secret is ever stored; opaque tokens are stored only as a **hash (SHA-256)**.

**users**
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| email | citext unique | |
| email_verified | bool | |
| password_hash | text null | argon2id (null for passkey-only users) |
| display_name | text | |
| status | enum(`active`,`locked`,`disabled`) | |
| failed_login_count | int | |
| locked_until | timestamptz null | |
| mfa_required | bool | |
| created_at / updated_at | timestamptz | |

**totp_credentials**: `id, user_id FK, secret_enc (AES-GCM encrypted), confirmed_at, last_used_step`
**webauthn_credentials**: `id, user_id FK, credential_id (bytea unique), public_key (bytea), sign_count, transports, name, created_at, last_used_at`
**recovery_codes**: `id, user_id, code_hash, used_at`
**email_tokens**: `id, user_id, purpose(verify|reset), token_hash, expires_at, used_at`

**roles**: `id, name unique`
**user_roles**: `user_id, role_id` (composite PK)

**resources** (APIs = audiences)
| Column | Notes |
|---|---|
| id | |
| identifier | e.g. `orders-api` or full URI (the `aud` value) |
| name | |
| access_token_ttl | seconds, overridable |

**scopes**: `id, name unique (orders:read), resource_id FK, description, requires_consent bool, is_sensitive bool`
**roles_scopes** (optional): role → allowed scope mapping

**clients**
| Column | Notes |
|---|---|
| id | uuid |
| client_id | unique public string |
| name, logo_uri, homepage_uri | shown on the login and consent pages (§32) |
| tos_uri, policy_uri | optional links on login/consent |
| brand_color | optional `#RRGGBB` accent (validated; no custom CSS/HTML) |
| initiate_login_uri | https URL the IdP may send users to from the client-ID entry page (OIDC Core §4); optional |
| contacts | text[] of owner emails (shown only in the admin panel) |
| client_type | `public` / `confidential` |
| token_endpoint_auth_method | `none`, `client_secret_basic`, `private_key_jwt`, `tls_client_auth` |
| secret_hash | argon2 (confidential clients) |
| jwks / jwks_uri | for `private_key_jwt` |
| grant_types | text[] |
| response_types | text[] |
| require_pkce | bool (default true; cannot be disabled for public clients) |
| require_dpop | bool |
| require_par | bool |
| backchannel_logout_uri | |
| backchannel_logout_session_required | bool |
| post_logout_redirect_uris | text[] |
| access_token_format | `jwt` |
| first_party | bool (skip consent?) |
| status | enum(`pending`,`active`,`suspended`,`deleting`,`deleted`) — see §28 |
| owner_user_id | FK users (who may manage this app) |
| registration_access_token_hash | RFC 7592 management token (hash) |
| created_by / deleted_by, deleted_at | audit of lifecycle actions (soft delete) |

**client_secrets** (rotation with grace period): `id, client_id FK, secret_hash (argon2), created_at, expires_at, revoked_at` — at most 2 non-revoked rows per client
**client_redirect_uris**: `client_id FK, uri` (exact string match)
**client_scopes**: `client_id, scope_id` (ceiling of scopes allowed per client)

**signing_keys**
| Column | Notes |
|---|---|
| kid | |
| alg | `ES256` (default) / `RS256` |
| public_jwk | json |
| private_key_enc | encrypted with master key |
| status | `active`, `next`, `retired`, `revoked` |
| not_before / not_after | |

**sessions** (SSO session)
| Column | Notes |
|---|---|
| id (sid) | |
| user_id | |
| auth_time | authentication time |
| amr | text[] (`pwd`,`otp`,`hwk`) |
| acr | assurance level |
| ip, user_agent, device_label | |
| dpop_jkt null | binding to a device key |
| created_at, last_seen_at, expires_at, idle_expires_at | |
| revoked_at, revoked_reason | |

**client_sessions**: `id, session_id FK, client_id FK, created_at, last_seen_at, revoked_at`
**consents**: `user_id, client_id, scopes text[], granted_at, revoked_at`

**authorization_codes**
`code_hash PK, client_id, user_id, session_id, redirect_uri, scopes, resource, code_challenge, code_challenge_method, nonce, dpop_jkt (DPoP-bound code), auth_time, acr, expires_at (≈60s), consumed_at`

**refresh_tokens**
`id, token_hash unique, family_id, client_session_id, user_id, client_id, scopes, resource, dpop_jkt null, parent_id null, created_at, expires_at, used_at, revoked_at`
> `family_id` enables reuse detection; each rotation creates a new row with `parent_id`.

**par_requests**: `request_uri_hash, client_id, params jsonb, expires_at (≈90s), consumed_at`
**device_codes**: `device_code_hash, user_code, client_id, scopes, status(pending|approved|denied), user_id, interval, expires_at, last_polled_at`
**exchange_policies**: `actor_client_id, allowed_audience, allowed_scopes` (who may exchange for what)
**audit_log** (append-only): `id, ts, actor_type, actor_id, action, target_type, target_id, client_id, session_id, ip, user_agent, outcome, details jsonb, prev_hash, hash`
> `hash` is chained (hash chain) to detect tampering.

### 7.2 Redis data

| Key | Content | TTL |
|---|---|---|
| `dpop:jti:{jkt}:{jti}` | Prevents DPoP proof replay | 120 s |
| `dpop:nonce:{current/prev}` | Server nonce | rotating, 5 min |
| `deny:sid:{sid}` | Revoked session | until the longest access token expires |
| `deny:jti:{jti}` | Individually revoked token | until token `exp` |
| `rl:{scope}:{key}` | Rate limit (sliding window) | |
| `login_fail:{email}` / `{ip}` | Failure counters | |
| `jwks:cache` | (Resource Server side) | 10 min |
| `webauthn:challenge:{id}` | Registration/login challenge | 5 min |

### 7.3 Important indexes and constraints
- `UNIQUE(refresh_tokens.token_hash)`, `INDEX(refresh_tokens.family_id)`
- `INDEX(sessions.user_id) WHERE revoked_at IS NULL`
- `UNIQUE(client_redirect_uris.client_id, uri)`
- `CHECK` so that `public` clients use method `none` and mandatory PKCE.
- Periodic cleanup job for expired codes, tokens and sessions.

---

## 8. Token Design

### 8.1 Access Token (JWT, RFC 9068)

Header:
```json
{ "typ": "at+jwt", "alg": "ES256", "kid": "2026-11-key-1" }
```
Payload:
```json
{
  "iss": "https://idp.localhost",
  "sub": "0190f3c2-…-user-id",
  "aud": "orders-api",
  "client_id": "demo-web",
  "scope": "orders:read orders:write",
  "iat": 1795000000,
  "nbf": 1795000000,
  "exp": 1795000600,
  "jti": "b1d3…",
  "sid": "sess_01HX…",
  "auth_time": 1794999900,
  "acr": "urn:idp:acr:mfa",
  "amr": ["pwd", "otp"],
  "roles": ["customer"],
  "cnf": { "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" }
}
```
- **TTL:** 5 minutes (configurable up to 15).
- `cnf.jkt` only when DPoP is active.
- `typ=at+jwt` is mandatory; prevents substituting an id_token for an access token.
- For client_credentials, `sub` equals `client_id` and `sub_type: "client"` is added (distinguishes machine tokens from user tokens).

### 8.2 ID Token (OIDC)
`iss, sub, aud=client_id, exp, iat, auth_time, nonce, at_hash, sid, acr, amr` + profile claims by scope (`email`, `profile`).

### 8.3 Refresh Token
- **Opaque**, 256-bit random (`secrets.token_urlsafe(32)`), stored as a hash.
- **Mandatory rotation:** each use ⇒ new token + old one marked `used_at`.
- **Reuse detection:** reusing a `used` token ⇒ the whole `family_id` is revoked + the related session is revoked + security log entry.
- Absolute TTL (e.g. 30 days) + idle TTL (e.g. 7 days).
- Public clients: must be DPoP-bound (otherwise rotation is mandatory and lifetime shorter).

### 8.4 Authorization Code
- Opaque, ≥ 128 bits, **single-use**, TTL ≤ 60 seconds.
- Bound to `code_challenge`, `redirect_uri`, `client_id` and (with DPoP) `dpop_jkt`.
- Reuse ⇒ rejected + all tokens issued from that code are revoked.

### 8.5 Key management
- Default algorithm: **ES256** (small and fast); RS256 supported for compatibility.
- Private keys stored encrypted (AES-256-GCM) with a master key from env/secret manager.
- Rotation states: `next → active → retired`. `retired` stays in the JWKS until the last token it signed expires.
- JWKS served with `Cache-Control: max-age=600`; Resource Servers cache it and refresh on unknown `kid` (rate-limited).

---

## 9. Endpoints

### 9.1 Protocol (OAuth/OIDC)

| Method | Path | Description | Standard |
|---|---|---|---|
| GET | `/.well-known/openid-configuration` | Discovery | OIDC |
| GET | `/.well-known/oauth-authorization-server` | AS metadata | RFC 8414 |
| GET | `/jwks.json` | Public keys | RFC 7517 |
| GET/POST | `/authorize` | Start the flow | RFC 6749 + PAR |
| POST | `/par` | Pushed Authorization Request | RFC 9126 |
| POST | `/token` | Exchange code/refresh/client_credentials/device/exchange | |
| POST | `/revoke` | Revoke a token | RFC 7009 |
| POST | `/introspect` | Inspect a token (authorized RSs only) | RFC 7662 |
| GET/POST | `/userinfo` | User claims | OIDC |
| POST | `/device_authorization` | Start device flow | RFC 8628 |
| GET/POST | `/device` | Page to enter `user_code` | |
| GET/POST | `/logout` | RP-initiated logout | OIDC |
| POST | `/register` | Dynamic registration (optional) | RFC 7591 |

### 9.2 UI and account pages

| Path | Description |
|---|---|
| `/` | "Sign in with a client ID" entry page (§32.2) |
| `/login`, `/register`, `/verify-email`, `/forgot-password`, `/reset-password` | |
| `/mfa/totp`, `/mfa/webauthn` | |
| `/consent` | Consent page |
| `/account/sessions` | List and revoke sessions |
| `/account/security` | Manage password, TOTP, passkeys, recovery codes |
| `/account/apps` | Authorized apps and consent revocation |

### 9.3 Admin API (summary; the full contract is §31)
- CRUD for `clients`, `resources`, `scopes`, `roles`
- **App lifecycle** (full detail in §28): `POST /admin/clients` (add app), `POST /admin/clients/{id}/approve|suspend|resume`, `POST /admin/clients/{id}/secret/rotate`, `DELETE /admin/clients/{id}` (remove app), `POST /admin/clients/{id}/restore`
- `GET /admin/audit?…` audit search
- `POST /admin/keys/rotate`
- `POST /admin/sessions/{sid}/revoke`, `POST /admin/users/{id}/lock`

### 9.4 Error contract
- OAuth errors per RFC 6749 §5.2: `{"error": "...", "error_description": "..."}` with `Cache-Control: no-store`.
- Resource Server errors per RFC 6750/9449: `WWW-Authenticate: DPoP error="invalid_token", algs="ES256"` or `Bearer ...`.
- Never leak internals (stack traces, whether a user exists).
- All sensitive responses: `Cache-Control: no-store`, `Pragma: no-cache`.

---

## 10. Flows

### 10.1 Authorization Code + PKCE (+ PAR + DPoP)

```mermaid
sequenceDiagram
  autonumber
  participant U as User/Browser
  participant C as Client (demo-web)
  participant I as IdP
  participant R as orders-api

  C->>C: Create code_verifier / code_challenge(S256), state, nonce, DPoP keypair
  C->>I: POST /par (client auth + params + dpop_jkt)
  I-->>C: request_uri, expires_in
  C->>U: redirect → /authorize?client_id&request_uri
  U->>I: GET /authorize
  I->>U: login (+MFA) if no session
  I->>U: consent (if needed)
  I-->>U: redirect → redirect_uri?code&state&iss
  U->>C: callback
  C->>C: Check state and iss
  C->>I: POST /token (code, code_verifier, DPoP proof)
  I->>I: Verify PKCE, consume code, check DPoP
  I-->>C: access_token(cnf.jkt), refresh_token, id_token, token_type=DPoP
  C->>R: GET /orders (Authorization: DPoP <at>, DPoP: <proof>)
  R->>R: Verify JWT, aud, scope, proof (htm/htu/ath/jti/iat)
  R-->>C: 200
```

**`/authorize` rules:**
1. Valid `client_id`; `redirect_uri` **exactly equal** to a registered one (on error ⇒ **no redirect**, show an error page).
2. `response_type=code` only.
3. `code_challenge` with `S256` mandatory (`plain` rejected).
4. `state` ≥ 8 characters for web clients; `nonce` for OIDC.
5. scope ⊆ client's allowed scopes; unknown scope removed or rejected (configurable).
6. `resource` (RFC 8707) ⇒ token `aud`.
7. If `require_par=true` ⇒ only `request_uri` is accepted.
8. Support `prompt=none|login|consent`, `max_age`, `acr_values`, `login_hint`.
9. Response includes `iss` (RFC 9207).

**`/token` rules (code):**
1. Authenticate the client (per `token_endpoint_auth_method`).
2. Look up the code by hash; consume it **atomically** (`UPDATE … WHERE consumed_at IS NULL RETURNING`).
3. If already consumed ⇒ `invalid_grant` + revoke derived tokens + audit.
4. `redirect_uri` and `client_id` match; `code_verifier` ⇒ `BASE64URL(SHA256(verifier)) == challenge` (constant-time compare).
5. With DPoP: `proof.jkt == code.dpop_jkt` (if sent in PAR/authorize).

### 10.2 Client Credentials (service to service)
- Authentication: `private_key_jwt` (preferred) or `client_secret_basic`, optionally mTLS.
- No refresh token and no id_token.
- Scope must not exceed `client_scopes`; `resource` mandatory.
- Short TTL (5 minutes).

### 10.3 Refresh Token with Rotation and Reuse Detection

```mermaid
flowchart TD
  A[POST /token grant=refresh_token] --> B{token_hash exists?}
  B -- no --> X[invalid_grant]
  B -- yes --> C{revoked or expired?}
  C -- yes --> X
  C -- no --> D{used_at set?}
  D -- yes: REUSE --> E[Revoke whole family + session + audit + alert] --> X
  D -- no --> F{DPoP matches?}
  F -- no --> X
  F -- yes --> G[Mark used_at, issue new refresh with parent_id]
  G --> H[Issue new access_token]
```
- Scope on refresh may only be **equal or narrower**.
- Check session status (revoked?) before issuing.

### 10.4 Device Authorization (CLI/TV)
1. Client calls `POST /device_authorization` ⇒ `device_code`, `user_code`, `verification_uri`, `interval`.
2. The user enters the code in a browser, logs in and approves.
3. Client polls `/token` respecting `interval` (`slow_down` on violation).
4. `user_code` uses an alphabet without ambiguous characters; attempts are rate-limited.

### 10.5 Token Exchange (RFC 8693) — delegation between services
- `orders-api` sends `subject_token` (the user's token) and `audience=notify-api`.
- The IdP checks: is client `orders-api` allowed to exchange? (`exchange_policies` table)
- Output token: `aud=notify-api`, **intersected**/narrower scope, `act: { "sub": "orders-api" }` (delegation chain), short lifetime.
- Recorded in the audit log.

### 10.6 DPoP (RFC 9449)

**Proof (JWT)**
Header: `typ=dpop+jwt`, `alg=ES256`, `jwk=<public key>`
Payload: `jti`, `htm`, `htu`, `iat`, (`ath` = hash of the token for RS calls), (`nonce`)

**IdP checks at `/token`:**
1. `typ`, allowed `alg`, signature verified with the header `jwk`.
2. `htm == POST`, `htu` equals the exact endpoint URL (no query/fragment).
3. `iat` within ±60 seconds.
4. `jti` is fresh (Redis `SET NX EX`) ⇒ prevents replay.
5. If enabled, server `nonce`; when missing ⇒ `400 use_dpop_nonce` + `DPoP-Nonce` header.
6. `jkt = SHA256(thumbprint(jwk))` is recorded in the access token's `cnf.jkt` and on the refresh token.

**Resource Server checks:**
1. `Authorization: DPoP <token>` (not Bearer).
2. Valid token with `cnf.jkt` present.
3. Proof: same checks + `htm/htu` equal the current request + `ath == base64url(sha256(access_token))` + `proof.jkt == cnf.jkt`.
4. `jti` fresh in Redis (or a short-lived local cache).

### 10.7 Logout
- **RP-Initiated:** `/logout?id_token_hint&post_logout_redirect_uri&state` ⇒ confirm ⇒ revoke the SSO session.
- **Back-Channel:** for each `client_session` with `backchannel_logout_uri` ⇒ `POST logout_token` (JWT with `events`, `sid`) ⇒ the client closes its local session.
- Revoking a session ⇒ revoke related refresh tokens + `deny:sid` in Redis.
- Global logout and per-device/per-app logout.

### 10.8 Login, MFA and Step-up
- Password: argon2id (OWASP parameters), constant-time comparison, equalized response time for nonexistent users.
- After 5 failures: progressive lockout (exponential backoff) + email alert.
- TOTP: ±1 step window; prevent reuse of the same step.
- Passkeys: register and sign in with `user_verification=preferred`; check `sign_count`.
- **Step-up:** request with `acr_values=urn:idp:acr:mfa` or `max_age` ⇒ re-authenticate; `acr/auth_time/amr` in the token.
- One-time recovery codes.

---

## 11. Scope, Role and Audience Design

### 11.1 Distinguishing the concepts
| Concept | Answers | Example |
|---|---|---|
| **Audience (`aud`)** | Which API is this token for? | `orders-api` |
| **Scope** | What may the **app** do **on behalf of the user**? | `orders:read` |
| **Role** | What is the **user** inherently allowed to do? | `customer`, `support`, `admin` |
| **Effective permission** | scope ∩ role (and policy) | |

### 11.2 Naming rules
`<resource>:<action>` — actions: `read`, `write`, `delete`, `admin`. Examples: `orders:read`, `users:write`, `idp:admin`. Standard OIDC scopes: `openid`, `profile`, `email`, `offline_access`.

### 11.3 Sample table
| scope | resource | sensitive? | consent |
|---|---|---|---|
| `orders:read` | orders-api | no | yes |
| `orders:write` | orders-api | yes | yes |
| `users:read` | users-api | no | yes |
| `users:write` | users-api | yes | yes + step-up MFA |
| `notify:send` | notify-api | no | only via Token Exchange |
| `idp:admin` | idp | yes | first-party clients only |

### 11.4 Enforcement in a Resource Server
1. Verify the token (signature, `iss`, `aud`, `exp`, `nbf`, `typ`).
2. Check the endpoint's required scope.
3. Check role/policy for sensitive resources (e.g. ownership: `order.owner_id == sub`).
4. Object ownership (**BOLA/IDOR**) is always checked in the service; scope alone is not enough.

### 11.5 Step-up for sensitive scopes
If a sensitive scope is requested and the session/token `acr` is insufficient ⇒ respond `insufficient_user_authentication` (`WWW-Authenticate` with `acr_values`) and the client repeats the flow with step-up.

---

## 12. Session Management

### 12.1 Three levels
| Level | Key | Lifetime | Location |
|---|---|---|---|
| SSO Session | `sid` | idle: 30 min — absolute: 8 h | `sessions` table + cookie `HttpOnly; Secure; SameSite=Lax` (`__Host-` prefix) |
| Client Session | `(sid, client_id)` | until refresh ends | `client_sessions` |
| Token Family | `family_id` | refresh TTL | `refresh_tokens` |

### 12.2 Data kept per session
IP, User-Agent, device label, login/last-activity time, `amr/acr`, `dpop_jkt`, list of connected apps.

### 12.3 Capabilities
- Session list at `/account/sessions` (with a "this device" marker).
- Revoke one session / one app / all.
- Anomaly detection: sudden IP/UA change or refresh reuse ⇒ revoke + alert email.
- `sid` in all tokens and logs (correlation).
- Session fixation: the session ID is **regenerated** after login.

### 12.3.1 Revocation and stateless tokens
| Method | Effect delay | Cost |
|---|---|---|
| Short access-token lifetime | up to 5–15 minutes | none |
| `deny:sid` in Redis, checked by RS | immediate | one Redis lookup |
| Introspection | immediate | one network call |
| (Default) | short lifetime + optional denylist for sensitive endpoints | |

> `resource_guard` setting: `revocation_check = none | redis | introspection` — compared in the README.

---

## 13. Security

### 13.1 Control ↔ Threat matrix

| Threat | Control |
|---|---|
| Access token theft | Short lifetime, **DPoP**, TLS, `no-store` |
| Refresh token theft | Rotation + reuse detection + DPoP + hashed in DB |
| Authorization code interception | **PKCE S256**, single-use, short TTL, bound to redirect_uri |
| Open redirect / redirect manipulation | Exact `redirect_uri` match, **PAR** |
| CSRF on callback | `state`, PKCE |
| IdP mix-up attack | `iss` in response (RFC 9207), per-IdP endpoints |
| Token substitution (id_token ↔ access) | `typ=at+jwt`, strict `aud` |
| Token injection / confused deputy between services | Dedicated `aud`, Resource Indicators, Token Exchange instead of passing tokens through |
| Replay | `jti` + Redis, `iat` window, nonce |
| Algorithm confusion | `alg` allowlist, reject `none`, key from JWKS by `kid` |
| Brute force / credential stuffing | Rate limit, progressive lockout, HIBP, optional CAPTCHA |
| Session fixation/hijack | Regenerate sid, `__Host-` cookie, optional DPoP binding |
| Clickjacking | `X-Frame-Options: DENY`, `frame-ancestors 'none'` |
| XSS on IdP pages | Strict CSP, Jinja2 auto-escape |
| SSRF (JWKS/back-channel) | Domain allowlist, reject private IPs, timeouts |
| User enumeration | Identical response and timing |
| IDOR/BOLA | Ownership checks in RS |
| Secret leak | env/secret manager, `gitleaks`, rotation |
| Supply chain | `pip-audit`, pinned dependencies, Dependabot |
| Audit log tampering | Hash chain, append-only access |
| Orphaned/zombie app keeps working after "removal" | Two-phase delete: revoke all tokens/sessions/consents first, then soft delete (§28.4) |
| Malicious or typosquatted app registered | Admin approval, name/domain checks, unverified-app warning on consent (§28.2) |
| Leaked client secret | Rotation with grace period, expiry, secret scanning (§28.3, §29) |
| Stolen DCR management token | Hashed, single-purpose, rotated on every update (§28.5) |
| Privileged-action CSRF / clickjacking on admin panel | Anti-CSRF tokens, `SameSite`, re-auth + step-up for destructive actions (§29) |
| Insider abuse of admin power | Two-person approval for deleting apps with active users; every admin action audited (§29) |
| Signing-key compromise | Key rotation, emergency revoke, KMS/HSM-backed keys option (§29) |

### 13.2 OAuth Security BCP checklist (RFC 9700)
- [ ] PKCE for **all** clients, S256 only
- [ ] Exact redirect URI matching
- [ ] Implicit and ROPC disabled
- [ ] Refresh rotation or sender-constrained tokens
- [ ] Short-lived access tokens restricted to an audience
- [ ] `iss` in authorization response
- [ ] No tokens in URLs, logs or Referer
- [ ] CORS controlled on `/token` and `/userinfo`
- [ ] TLS 1.2+ and HSTS
- [ ] Input size limits

### 13.3 Cryptography
- Passwords: argon2id (`m≥64MiB, t≥3, p=1` or benchmarked); rehash on login if parameters are outdated.
- Client secrets: ≥ 256 random bits, stored hashed, shown once.
- TOTP secrets in DB encrypted with AES-256-GCM (key separate from the signing master key).
- Comparisons: `hmac.compare_digest`.
- Randomness: `secrets` only.

### 13.4 Security headers (HTML responses)
```
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; form-action 'self'
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cross-Origin-Opener-Policy: same-origin
```

### 13.5 Rate limiting (sample)
| Endpoint | Key | Limit |
|---|---|---|
| `/login` | email + IP | 5/min and progressive lockout |
| `/token` | client_id + IP | 60/min |
| `/authorize` | IP | 120/min |
| `/device` (user_code) | IP | 10/min |
| `/forgot-password` | email + IP | 3/hour |

### 13.6 Threat model
Write `docs/threat-model.md` using **STRIDE** and a level-1 DFD: trust boundaries (Browser | Client | Gateway | IdP | DB/Redis | RS), list of threats, controls and residual risk.

---

## 14. Resource Servers

### 14.1 Shared library `resource_guard`
Capabilities:
- Fetch and cache JWKS (TTL, refresh on unknown `kid` with backoff)
- JWT verification: `alg` allowlist, `iss`, `aud`, `exp`, `nbf`, `typ=at+jwt`, clock skew ≤ 30 s
- DPoP validation (when `cnf.jkt` is present) + `jti` storage
- FastAPI dependencies: `require_scopes("orders:read")`, `require_roles(...)`, `current_principal()`
- Revocation modes: `none | redis | introspection`
- Standard errors with `WWW-Authenticate`
- `Principal` object: `sub, client_id, scopes, roles, sid, acr, is_machine`

### 14.2 `orders-api`
- `GET /orders` (`orders:read`), `GET /orders/{id}`, `POST /orders` (`orders:write`), `DELETE /orders/{id}` (`orders:write` + role)
- Ownership: users see only their own orders; `support` may read.
- After an order is created, it uses **Token Exchange** to get a `notify-api` token and sends a notification.

### 14.3 `users-api`
- `GET /users/me` (`users:read`), `PATCH /users/me` (`users:write` + step-up MFA)
- `GET /users` only for role `admin`.

### 14.4 `notify-api`
- `POST /notify` (`notify:send`) — only tokens obtained via Token Exchange (the `act` claim must exist).

### 14.5 Shared rules
- All services expose unauthenticated `/healthz` and `/readyz`.
- OpenAPI documents `securitySchemes` (OAuth2 + DPoP).
- Errors ⇒ only standard `401`/`403`; no extra information leaks.

---

## 15. Gateway

- **Traefik:** TLS termination (self-signed/mkcert in dev), host/path-based routing.
- Edge rate limiting and security headers.
- **Note:** the gateway does **not replace** validation in the Resource Server (Zero Trust); each service verifies on its own.
- Optional: simple forward-auth to quickly reject invalid tokens.
- Local domains: `idp.localhost`, `orders.localhost`, `users.localhost`, `web.localhost`.

---

## 16. Demo Clients

### 16.1 `demo-web`
- Simple web app (FastAPI + Jinja or a small SPA) with the full flow: PAR → authorize → callback → token (DPoP) → call `orders-api`.
- Shows decoded tokens and the session for teaching purposes (`/debug`).
- Endpoint receiving Back-Channel Logout.
- A "simulate token theft" button for the attack demo.

### 16.2 `demo-worker`
- `client_credentials` with `private_key_jwt` + DPoP; calls `users-api`.

### 16.3 `demo-cli` (optional)
- Device Flow.

---

## 17. Observability

### 17.1 Logging
- Structured JSON with `structlog`: `ts, level, service, trace_id, request_id, sid, client_id, sub(hash), event`.
- **Never** log tokens, secrets, passwords or codes; a central masking filter.
- Security events at a separate level: `login_failed`, `refresh_reuse_detected`, `code_replay`, `dpop_replay`, `invalid_redirect_uri`, `rate_limited`.

### 17.2 Audit
Append-only table with hash chain; admin endpoint for search; a `verify-audit-chain` tool to check integrity.

### 17.3 Metrics (Prometheus)
- `idp_token_issued_total{grant,client}`
- `idp_token_errors_total{error,grant}`
- `idp_login_total{result}`, `idp_mfa_total{method,result}`
- `idp_refresh_reuse_total`, `idp_dpop_replay_total`
- `idp_active_sessions`
- `http_request_duration_seconds` (histogram)
- `rs_token_verify_total{result}`, `rs_jwks_refresh_total`

### 17.4 Dashboards (Grafana)
1) Login rate and errors 2) Tokens issued by grant/client 3) Security events 4) `/token` latency p50/p95/p99 5) Active sessions.

### 17.5 Tracing
OpenTelemetry on FastAPI/SQLAlchemy/Redis/httpx; propagate `traceparent` between services; view in Jaeger.

### 17.6 Alerts (examples)
`refresh_reuse_total > 0`, high `login_failed` rate, `5xx > 1%`, `/token` p95 latency > 500 ms.

---

## 18. Testing Strategy

### 18.1 Test pyramid

| Level | Goal | Tools | Share |
|---|---|---|---|
| Unit | Pure logic: PKCE, DPoP verify, scope, rotation, hashing | pytest, hypothesis | ~60% |
| Integration | Router + real DB + Redis | testcontainers, httpx.AsyncClient | ~30% |
| E2E | Whole platform via docker compose | pytest + Playwright (for UI) | ~10% |
| Security | Attack scenarios | pytest (`security/` folder) | separate |
| Conformance | OpenID Conformance Suite | official docker suite | periodic |
| Load | `/token` and RS verification | k6 / locust | benchmark |

**Target:** line coverage ≥ 80% (≥ 90% for `domain` and `crypto`); optional mutation testing on sensitive modules (`mutmut`).

### 18.2 Method: TDD (RED → GREEN → IMPROVE)
Before each flow write the test, watch it fail, write the minimal code, then refactor.

### 18.3 Mandatory security scenarios (`tests/security`)

**Authorization/PKCE**
- Invalid/near-match redirect_uri (prefix, extra query, case) ⇒ rejected without redirect
- Missing/wrong `code_challenge`, method `plain` ⇒ rejected
- Wrong `code_verifier` ⇒ `invalid_grant`
- Code used twice ⇒ rejected + derived tokens revoked
- Expired code ⇒ rejected
- Code of one client used by another ⇒ rejected
- Mismatched `state` (demo-client side)
- Missing / wrong `iss` ⇒ demo client rejects (mix-up)

**Token**
- Tampered signature, `alg=none`, swapped `alg` (HS256 with public key) ⇒ rejected
- Wrong `aud`, wrong `iss`, past `exp`, future `nbf` ⇒ rejected
- `typ` other than `at+jwt` (id_token as access token) ⇒ rejected
- Insufficient scope ⇒ `403 insufficient_scope`
- Service A's token on service B ⇒ `401`

**Refresh**
- Reusing an old refresh token ⇒ family + session revoked
- Refresh with broader scope ⇒ rejected
- Refresh with revoked token / revoked session ⇒ rejected

**DPoP**
- Bearer use of a DPoP-bound token ⇒ rejected
- Proof signed with another key ⇒ rejected
- Replay of the same proof (`jti`) ⇒ rejected
- Wrong `htm/htu`, stale `iat`, wrong `ath` ⇒ rejected
- Missing nonce when required ⇒ `use_dpop_nonce`

**Session/Login**
- Session fixation: sid differs before and after login
- Brute force ⇒ lockout
- Enumeration: identical timing/messages
- Session revocation ⇒ tokens rejected immediately in `redis/introspection` modes

**Client auth**
- Wrong secret, `private_key_jwt` with repeated `aud/jti` ⇒ rejected

**Input**
- Huge bodies, odd Unicode, SQL/NoSQL meta-characters, header injection

**App lifecycle** (see §28)
- Token issued to a deleted/suspended app ⇒ rejected at RS (denylist) and at `/token`
- Removing an app revokes all its refresh tokens, client sessions and consents; none usable afterwards
- Old secret works during grace period only; after expiry ⇒ `invalid_client`
- Non-owner / non-admin cannot update or delete an app (BOLA test)
- Deleting an app does not delete users or other apps' data
- Redirect URIs with wildcards, `http://` (non-loopback), fragments, or userinfo ⇒ rejected at registration
- Re-registering a deleted `client_id` is refused (no ID reuse)

### 18.4 Property-based tests (hypothesis)
- Any valid `code_verifier` ⇒ correct challenge; any other verifier ⇒ rejected.
- Scope mapping: output ⊆ input ∩ client-allowed.

### 18.5 Contract tests
- Response schemas of `/token`, `/userinfo`, discovery against OpenAPI/JSON-schema.
- `resource_guard` against a real IdP in integration tests.

### 18.6 Conformance
Run the OpenID Conformance Suite for the Basic OP + Config OP profiles; store results in `docs/conformance/`.
- **Where:** the suite's Docker image run locally against `docker compose` (no public tunnel needed); the hosted suite at `certification.openid.net` is optional.
- **When:** first full run at the end of Phase 4 (gate for that phase), re-run at the end of Phase 5 (logout) and Phase 9 (release). A regression fails the release checklist.
- **Output:** plan config JSON + exported result logs per run, committed with the date and git SHA.
- Formal certification is out of scope (it is paid and not needed for the portfolio goal); the README says "passes the conformance suite", never "certified".

---

## 19. CI/CD and Code Quality

### 19.1 pre-commit
`ruff` (lint+format), `mypy --strict`, `gitleaks`, `check-yaml/json`, `end-of-file-fixer`, `detect-private-key`.

### 19.2 GitHub Actions (`ci.yml`)
| Job | Steps |
|---|---|
| lint | ruff, mypy |
| test | postgres/redis services, pytest with coverage, upload report, fail if < 80% |
| security | bandit, pip-audit, gitleaks, `trivy` on images |
| build | Build images (cached), SBOM (syft) |
| e2e | `docker compose up` + e2e tests (on main / labeled PRs) |
| docs | Generate OpenAPI and check doc links |

### 19.3 Code standards
- Immutability: frozen dataclasses / frozen Pydantic for value objects; never mutate inputs.
- Functions < 50 lines, files < 800 lines (target 200–400), nesting ≤ 4.
- No magic numbers: named constants in `config`/`constants`.
- Explicit, typed errors; no `except: pass`.
- Validation at boundaries with Pydantic.
- Commits: `<emoji> <type>(<scope>): <subject>` (see `docs/GIT_COMMIT_CONVENTIONS.md`).

### 19.4 Definition of Done (per phase)
- [ ] Tests written and green, coverage ≥ 80%
- [ ] mypy/ruff/bandit clean
- [ ] Phase-relevant security tests added
- [ ] Flow docs / ADRs updated
- [ ] Related logs/metrics added
- [ ] `docker compose up` runs without errors
- [ ] Code review done (and security review for auth code)

---

## 20. Configuration and Deployment

### 20.1 Environment variables (`.env.example`)

```
# Core
IDP_ISSUER=https://idp.localhost
IDP_ENV=dev                       # dev|prod
IDP_SECRET_KEY_FILE=/run/secrets/master_key
IDP_DATABASE_URL=postgresql+asyncpg://idp:idp@postgres:5432/idp
IDP_REDIS_URL=redis://redis:6379/0

# Tokens
IDP_ACCESS_TOKEN_TTL=300
IDP_REFRESH_TOKEN_TTL=2592000
IDP_REFRESH_IDLE_TTL=604800
IDP_AUTH_CODE_TTL=60
IDP_SIGNING_ALG=ES256

# Sessions
IDP_SESSION_IDLE_TTL=1800
IDP_SESSION_ABSOLUTE_TTL=28800

# Security
IDP_REQUIRE_PKCE=true
IDP_DPOP_NONCE_REQUIRED=false
IDP_DPOP_IAT_LEEWAY=60
IDP_PASSWORD_MIN_LENGTH=12
IDP_HIBP_CHECK=false

# Email (dev)
IDP_SMTP_HOST=mailpit
IDP_SMTP_PORT=1025

# Observability
OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4317
```

### 20.2 Docker Compose
- Services: `traefik, idp, orders-api, users-api, notify-api, demo-web, demo-worker, postgres, redis, mailpit` + an `observability` profile.
- Healthchecks everywhere; `depends_on: condition: service_healthy`.
- Images: multi-stage, non-root user, `read_only` filesystem where possible, no shell in the final stage.
- Secrets from `secrets:` files, not env.

### 20.3 Makefile targets
`make up`, `make down`, `make seed`, `make test`, `make test-security`, `make lint`, `make migrate`, `make keys-rotate`, `make demo-attack`, `make docs`.

### 20.4 Seed data
- Users: `alice@example.test` (customer), `bob@example.test` (support), `admin@example.test` (admin) — passwords live in `deploy/scripts/seed.py`, dev only.
- Clients: `demo-web` (public + PKCE + DPoP), `demo-worker` (confidential + private_key_jwt), `orders-api` (RS with Token Exchange permission).
- Resources and scopes per §11.

### 20.5 Real deployment (optional)
A VPS with Docker Compose + Let's Encrypt (Traefik ACME); run an online demo (with fake data, rate limits and no real information).

---

## 21. Phased Roadmap

> Estimate for one person, roughly 10–14 part-time weeks. Each phase has a runnable, demonstrable output.

### Phase 0 — Foundation (week 1) — DONE
- [x] Repository, folder structure, `pyproject`, ruff/mypy, pre-commit
- [x] Base Docker Compose (postgres, redis)
- [x] Initial CI (lint + test)
- [x] ADR-001 (manual implementation vs Authlib), ADR-002 (ES256), ADR-003 (dropping Implicit/ROPC)
- [x] `idp-service` skeleton with `/healthz`, config, logging
**Output:** `make up` starts an empty service and CI is green.

### Phase 1 — Token core (week 2) — DONE
- [x] Models and migrations: users, clients, scopes, resources, signing_keys
- [x] Keystore: key generation, JWKS, signing
- [x] `/token` with `client_credentials` + `/jwks.json`
- [x] `resource_guard` v1 (verify, aud, scope) + `orders-api`
- [x] Tests: valid/invalid tokens, alg confusion, scope
**Output:** service-to-service works; demo with curl. (Built with `client_secret_basic` **and** `private_key_jwt`, lite SQLite mode and a Postgres integration suite; see ADRs 0004, 0012, 0013.)

### Phase 2 — Users and Authorization Code + PKCE (weeks 3–4) — DONE
- [x] Registration/login (argon2), session, secure cookie
- [x] `/authorize`, login/consent page, `/token` (authorization_code)
- [x] Client-aware login page + `/` client-ID entry page (§32), minimal Admin API for clients/resources/scopes (§31, stage A)
- [x] Mandatory PKCE S256, single-use code, redirect_uri matching
- [x] Discovery metadata (RFC 8414), `typ=at+jwt`
- [x] `demo-web` with the complete flow
- [x] Security tests for authorize/PKCE/code (`test_authorize_and_ops`, `test_refresh_and_codes`)
**Output:** user login from `demo-web` and a call to `orders-api`.
**Built:** open registration, identifier-first client-aware login (§32), consent for third-party clients only, PKCE S256, RFC 9207 `iss`, RFC 8414 metadata, `/` client-ID entry page (`initiate_login_uri`), Admin API stage A (`/admin/clients|resources|scopes`, bearer `idp:admin:*`), `demo-web` (FastAPI + Jinja). Verified only by a one-off smoke run so far.

### Phase 3 — Refresh, Revoke, Introspect (week 5) — DONE
- [x] Refresh token with rotation + reuse detection (family)
- [x] `/revoke`, `/introspect`
- [x] Redis denylist (`jti`, `sid`, `client`) and revocation modes in `resource_guard` (`none | denylist | introspect`)
- [x] Cleanup job
**Output:** refresh-theft demo ⇒ family revoked (`make demo-attack N=5`).

### Phase 4 — OIDC and MFA (weeks 6–7) — DONE except the conformance run
- [x] id_token, `/userinfo`, `openid-configuration`, `nonce`, `acr/amr/auth_time`
- [x] TOTP + recovery codes
- [x] WebAuthn/Passkeys (registration and login)
- [x] Email verification and password recovery (Mailpit)
- [x] Progressive lockout, rate limiting
- [ ] Run OpenID Conformance (Basic OP): **official suite not run** (needs public https; `docs/conformance/README.md`). Independent strict-RP evidence exists (`test_independent_rp.py`)
**Output:** OIDC Provider + MFA; conformance still to be run.

### Phase 5 — Session, Consent and Logout (week 8) — DONE
- [x] Client Session, `/account/sessions` and `/account/apps` pages
- [x] Stored, revocable consent
- [x] RP-Initiated + Back-Channel Logout
- [x] Simple anomaly detection + alert email (new device)
- [x] Admin Panel v1 (§31, stage B): bootstrap admin, clients list/detail, sessions, audit viewer
**Output:** SSO across `demo-web` and `demo-partner` and Single Logout.

### Phase 6 — Advanced security: DPoP, PAR, RFC 9207, Resource Indicators (weeks 9–10) — DONE
- [x] DPoP in `/token`, refresh and `resource_guard` + nonce + replay store
- [x] PAR, `iss` in response, `resource` ⇒ `aud`
- [x] Per-client `require_dpop/require_par`
- [x] DPoP tests (replay, htm/htu, ath, jkt) in `services/idp/tests/security/test_dpop_and_par.py`, plus an independent RP library's DPoP client against our server
- [x] **Attack/defense demo** (§22): D1, D2, D5 scripted; see `docs/demo-attack-defense.md`
**Output:** a stolen token is useless (`make demo-attack N=1`); recorded in `docs/media/demo.gif` and `demo.webm`.

### Phase 7 — Token Exchange and Device Flow (week 11) — DONE
- [x] RFC 8693 with policy and `act`
- [x] `notify-api` and the delegation chain
- [x] RFC 8628 + `demo-cli`
**Output:** three services with delegation, plus a CLI.

### Phase 8 — Operations and polish (weeks 12–13) — DONE
- [x] Observability: metrics, dashboard, traces, audit chain (Prometheus, Grafana, Jaeger in the dev stack)
- [x] Admin API and Panel complete (§31, stage C): keys, users, exchange policies, two-person approvals, step-up on destructive actions (`ETag`/`If-Match` on PATCH, `Idempotency-Key` on client create)
- [x] **App lifecycle (§28):** add app, approve/suspend, secret rotation, two-phase remove, user-side "remove access"
- [x] Security hardening from §29: admin step-up, two-person actions, CSRF + Origin check, admin host/IP limits, secret scanning (gitleaks in CI); KMS option **not built**
- [x] Dynamic Client Registration (+RFC 7592) at `/oidc/register` (initial access token = admin bearer; new clients start `pending`)
- [x] mTLS client auth (RFC 8705, pinned thumbprints behind a trusted proxy) with certificate-bound tokens
- [x] `tenant_id` scoping on users and clients (not full multi-tenancy, see ADR 0014)
- [x] KMS option: Vault Transit keystore backend (`IDP_KEYSTORE=vault`; verified against a real Vault dev server)
- [x] §30 extensions built: RAR (E1), JAR + `fapi2` profile subset (E2), webhooks (E5), upstream social login (E6, mock only), risk-based sign-in (E7), privacy export/erasure (E8), SDKs (E9), Helm/Terraform examples (E10, unvalidated). Not built: nothing left from E1 to E10 except what ADR 0014 lists as limits
- [x] Load test and benchmark (`docs/benchmark.md`)
- [x] Threat model, all ADRs (0001–0013)

### Phase 9 — Portfolio packaging (week 14) — DONE except the hosted demo
- [x] Final README (quick start, standards table, honest limitations); diagrams are Mermaid in `docs/`
- [x] Demo recording: `docs/media/demo.gif` and `demo.webm` (52 s: sign-in, SSO, single logout, live attack demos). Shorter than the 3-5 minutes the plan asked for
- [ ] Deploy an online demo (optional): needs your hosting account and domain; the checklist is `docs/deploy-online.md`
- [x] Article draft (`docs/article.md`)
- [x] Security review pass: static review done, HIGH findings fixed, open items in `docs/threat-model.md`
**Output:** repository is presentable; recording, hosting and the automated test suite remain.

### Phase dependency matrix
`0 → 1 → 2 → 3 → (4 ∥ 5) → 6 → 7 → 8 → 9` (phases 4 and 5 are partly parallelizable).

---

## 22. Demo Scenarios (Attack and Defense)

For each scenario: a script (`make demo-attack N`), a video/GIF, and a write-up in `docs/demo-attack-defense.md`.

| # | Attack | Without defense | With defense |
|---|---|---|---|
| D1 | **Access token theft** and use from another device | Succeeds (Bearer) | Rejected (DPoP: proof with another key) |
| D2 | **Replay** of the same request + proof | Succeeds | Rejected (`jti`) |
| D3 | **Code interception** and exchange by an attacker | Succeeds without PKCE | Rejected (`code_verifier`) |
| D4 | **Reusing a code** | — | Rejected + tokens revoked |
| D5 | **Refresh token theft** (attacker uses it first) | — | Reuse detected ⇒ family/session revoked |
| D6 | **Token injection between services** (orders token on users) | — | Rejected (`aud`) |
| D7 | **Algorithm confusion** (`alg=none`/HS256) | — | Rejected |
| D8 | **Open redirect** via manipulated `redirect_uri` | — | Rejected, no redirect |
| D9 | **Mix-up attack** | — | Client rejects via `iss` |
| D10 | **Brute force** on login | — | Progressive lockout + rate limit |
| D11 | **Session hijack** and global revocation | — | Revocation ⇒ immediate effect (denylist) |
| D12 | **Step-up bypass** for a sensitive scope | — | `insufficient_user_authentication` |
| D13 | **Zombie app**: removed app keeps using its old tokens | Works until expiry | Rejected immediately (app denylist + token revocation) |
| D14 | **Leaked client secret** | Attacker mints tokens indefinitely | Rotated; old secret dies after grace period; alert on use of old secret |
| D15 | **Rogue app registration** (phishing-style name/redirect) | Silently accepted | Held `pending`; consent page warns "unverified app" |

Each "without defense" demo is enabled by a feature flag (`DEMO_INSECURE_MODE=true`) available only in dev, so the difference can be shown.

---

## 23. Documentation and ADRs

### 23.1 Documentation list
- `README.md`: intro, architecture diagram, quick start, demo link
- `docs/architecture.md`: decisions and diagrams
- `docs/flows/*.md`: sequence diagram per flow
- `docs/threat-model.md`
- `docs/api/openapi.json` + Swagger/Redoc page
- `docs/demo-attack-defense.md`
- `docs/operations.md`: key rotation, backup, incident runbook
- `docs/conformance/`: results

### 23.2 Proposed ADRs
| # | Title |
|---|---|
| 0001 | Implement flows manually instead of Authlib |
| 0002 | ES256 as the default algorithm |
| 0003 | Dropping Implicit and ROPC |
| 0004 | Access token = short-lived JWT; Refresh = opaque |
| 0005 | DPoP rather than mTLS for public clients |
| 0006 | Revocation strategy: short lifetime + optional denylist |
| 0007 | Three-level session (SSO / Client / Family) |
| 0008 | Redis for short-lived state |
| 0009 | Key rotation and JWKS |
| 0010 | Token Exchange for delegation instead of passing tokens through |
| 0011 | Audit format with hash chain |
| 0012 | Monorepo layout and the `resource_guard` library |
| 0013 | Lite mode (SQLite + in-memory replay) and two compose files |

ADR template: `Context → Decision → Alternatives → Consequences → Status`.

---

## 24. Portfolio Presentation Guide

1. **A strong README:** architecture image, 30-second demo GIF, "what I built and why" section, table of implemented standards.
2. **Quick start ≤ 3 commands:** `git clone` ⇒ `make up` ⇒ `make demo`.
3. **"Security decisions" section:** for every control, state which attack it prevents and where its test lives.
4. **Badges:** CI, coverage, Python version, license.
5. **Short video:** token theft ⇒ rejected with DPoP.
6. **Be honest:** include a "Limitations and non-production notes" section (e.g. "for production use Keycloak/Authentik; this project is educational/demonstrative"). Honesty builds credibility.
7. **Clean commit history:** small conventional commits; phase PRs with descriptions.
8. **Publish:** write a post or article on "why Bearer tokens are not enough and how DPoP works".
9. **Add a second language README** only if you want a localized audience; English remains the primary language.

---

## 25. Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Scope creep | High | High | Stick to phases; phases 7–8 optional; "small but deep" |
| DPoP/WebAuthn complexity | Medium | Medium | Test-driven; use JOSE/WebAuthn libraries |
| Subtle security bug | Medium | High | Attack tests, Conformance Suite, security review |
| Lack of time | Medium | Medium | Each phase is a standalone deliverable; can publish after phase 6 |
| Confusion between scope and role | Medium | Low | §11 and tests |
| Unstable dependencies | Low | Low | Pin versions, Dependabot |

**Minimum publishable point (portfolio MVP): end of Phase 6.**

---

## 26. Glossary

| Term | Meaning |
|---|---|
| **AS** | Authorization Server; issues tokens |
| **RS** | Resource Server; the protected API |
| **RP / Client** | Application that obtains tokens from the IdP |
| **OP / IdP** | OpenID Provider / Identity Provider |
| **PKCE** | Proof of code possession via `code_verifier` |
| **DPoP** | Proof of key possession by the token sender |
| **PAR** | Sending authorize parameters over the back channel |
| **JWKS** | Set of public keys used for verification |
| **jkt** | JWK thumbprint |
| **`cnf`** | Confirmation claim binding a token to a key |
| **`sid`** | Session identifier |
| **`acr/amr`** | Authentication level and methods |
| **BOLA/IDOR** | Accessing others' objects by tampering with identifiers |
| **Reuse Detection** | Detecting reuse of an old refresh token |
| **Token Exchange** | Converting a token into another token for a different service |

---

## 27. References

- RFC 6749, 6750, 7009, 7515–7519, 7591, 7636, 7662, 8414, 8628, 8693, 8705, 8707, 9068, 9126, 9207, 9449, **9700** (OAuth 2.0 Security BCP)
- OAuth 2.1 (draft) — IETF OAuth WG
- OpenID Connect Core / Discovery / RP-Initiated Logout / Back-Channel Logout 1.0
- WebAuthn Level 2 (W3C) and FIDO2
- RFC 6238 (TOTP)
- OWASP: ASVS, Cheat Sheets (Authentication, Session Management, JWT, Password Storage)
- OpenID Conformance Suite: https://openid.net/certification/
- Docs: FastAPI, SQLAlchemy 2.0, joserfc, py_webauthn, OpenTelemetry

---

## 28. Application Lifecycle (Add / Remove App)

"App" = an OAuth client (§7 `clients`). Two different actions are both called "remove" and must not be confused:

| Action | Who | Effect |
|---|---|---|
| **Deregister app** | Owner / admin | The app stops existing for everyone |
| **Remove access** | End user | The app loses *this user's* grant; the app still exists |

### 28.1 State machine

```mermaid
stateDiagram-v2
  [*] --> pending: add app
  pending --> active: admin approves (or auto, first_party=false + policy)
  pending --> deleted: rejected
  active --> suspended: admin / anomaly / owner request
  suspended --> active: resume
  active --> deleting: remove app
  suspended --> deleting: remove app
  deleting --> deleted: cleanup finished
  deleted --> [*]
```

- Only `active` apps can use `/authorize`, `/par`, `/token`, `/device_authorization`.
- `suspended` is reversible and blocks **new** tokens; existing tokens are revoked immediately (kill switch).
- `deleted` is terminal: the `client_id` is **never reused** (prevents token/consent confusion with a future app).

### 28.2 Add app
1. `POST /admin/clients` (Admin API) or the simple panel; optional RFC 7591 `POST /register` (off by default, §28.5).
2. **Validate at the boundary (Pydantic, fail closed):**
   - `redirect_uris`: absolute, `https` only (loopback `http://127.0.0.1:port` / `[::1]` allowed for native apps, RFC 8252), no wildcards, no fragments, no userinfo, ≤ 10 URIs, exact-match semantics.
   - `grant_types` ⊆ allowed set (no implicit / ROPC); public client ⇒ `token_endpoint_auth_method=none` + PKCE forced.
   - `scopes` ⊆ registered scopes; sensitive scopes require admin approval and `first_party=true`.
   - `jwks_uri` / `backchannel_logout_uri`: https, SSRF-checked (no private/link-local IPs, DNS-rebinding-safe resolve-then-connect, 3 s timeout, size cap).
   - Name / logo / homepage: length limits, no HTML, logo fetched through a proxy or stored (never hot-linked).
3. Create with `status=pending`; generate `client_id` (random, non-guessable) and, for confidential clients, a ≥ 256-bit secret **shown once**, stored as argon2 hash in `client_secrets`.
4. Admin **approval** moves it to `active` (self-service apps can never self-approve). Consent screen shows an **"unverified app"** warning until the app is marked `verified`.
5. Audit: `client.created`, `client.approved` with actor, IP, diff.

### 28.3 Update and secret rotation
- `POST /admin/clients/{id}/secret/rotate` creates a new secret; the old one stays valid for a **grace period** (default 24 h, max 7 d) then expires. Use of an old secret during grace emits a `client_old_secret_used` security event.
- Optional secret expiry (`secret_expires_at`); expiring-soon email to the owner.
- Redirect-URI changes on an app with active users require re-approval (prevents "approve once, redirect later").
- `private_key_jwt` apps rotate keys via `jwks`/`jwks_uri` with overlapping `kid`s.

### 28.4 Remove app — two-phase delete (the secure part)
**Phase 1 — Kill access (synchronous, in one DB transaction + Redis):**
1. Set `status=deleting` (blocks `/authorize`, `/par`, `/token`, device flow immediately).
2. Revoke all `refresh_tokens` of the client (all families), all `client_sessions`, pending `authorization_codes`, `par_requests`, `device_codes`.
3. Write `deny:client:{client_id}` to Redis (TTL = longest access-token TTL) so Resource Servers reject already-issued access tokens (`resource_guard` checks it in `redis`/`introspection` modes; in `none` mode tokens die within ≤ 5 min).
4. Revoke all `consents` for the client.
5. Send **Back-Channel Logout** to the app (best effort) and notify affected users by email (optional).

**Phase 2 — Cleanup (background job, idempotent):**
- Delete redirect URIs, secrets, scope links; keep a **tombstone** row (`client_id`, `deleted_at`, `deleted_by`, reason) and all audit rows (audit is append-only and never deleted).
- Set `status=deleted`.

**Safeguards**
- Requires owner or `idp:admin`, **fresh re-authentication / step-up MFA** (`max_age ≤ 300 s`) and typing the `client_id` to confirm (UI).
- **Two-person rule** (configurable) when the app has > N active users or is `first_party`.
- `?dry_run=true` returns how many tokens/sessions/consents would be revoked.
- Restore within a retention window (default 30 d) only from `suspended`, never from `deleted` after cleanup.
- Idempotent: repeating `DELETE` returns the same result.
- `demo-web` / `demo-worker` / Resource Server clients are protected by a `system=true` flag that blocks deletion (prevents bricking the platform).

### 28.5 Dynamic Client Registration (optional, Phase 8)
- Off by default; if enabled: requires an **initial access token** (admin-issued, single-use or short-lived) and enforces the §28.2 validation.
- RFC 7592 management: `GET/PUT/DELETE /register/{client_id}` with a `registration_access_token` (opaque, hashed, rotated on every PUT). `DELETE` runs the same two-phase delete.
- Rate-limited per IP and per initial-access-token; software statements optional.

### 28.6 End-user "remove access" (`/account/apps`)
- Lists authorized apps: name, verified badge, scopes granted, first/last used, active sessions.
- **Remove access** ⇒ revoke that user's consent for the app, all refresh-token families for `(user, client)`, `client_sessions`, and `deny:sid`-style denylist entries; send Back-Channel Logout to that app for those `sid`s.
- Granular: revoke a single scope instead of the whole app (optional).
- Always available, even if the app is suspended.

### 28.7 Endpoints summary

| Method | Path | Who | Notes |
|---|---|---|---|
| POST | `/admin/clients` | admin / owner | add app (`pending`) |
| GET/PATCH | `/admin/clients/{id}` | admin / owner | update (BOLA-checked) |
| POST | `/admin/clients/{id}/approve` | admin | `pending → active` |
| POST | `/admin/clients/{id}/suspend` · `/resume` | admin | kill switch |
| POST | `/admin/clients/{id}/secret/rotate` | admin / owner | grace period |
| DELETE | `/admin/clients/{id}` | admin / owner + step-up | two-phase delete, `?dry_run` |
| POST | `/admin/clients/{id}/restore` | admin | within retention window |
| POST/GET/PUT/DELETE | `/register`, `/register/{id}` | DCR (optional) | RFC 7591 / 7592 |
| GET/DELETE | `/account/apps`, `/account/apps/{client_id}` | user | remove access |

### 28.8 Metrics and audit
`idp_clients{status}`, `idp_client_delete_total{phase}`, `idp_client_secret_rotations_total`, `idp_client_old_secret_used_total`; audit actions: `client.created|approved|updated|suspended|resumed|secret_rotated|deleted|restored`, `consent.revoked_by_user`.

---

## 29. Security Hardening (v1.1)

Additions on top of §13. Each item has an owner phase and a test.

### 29.1 Admin plane
- Admin API and panel on a **separate listener/host** (`admin.idp.localhost`), optional IP allowlist, not exposed through the public gateway route.
- Admin login always requires MFA (`acr=mfa`); destructive actions require **step-up** (`max_age ≤ 300 s`).
- Anti-CSRF token on every state-changing HTML form; `SameSite=Lax` + `Origin`/`Referer` check; admin pages `frame-ancestors 'none'`.
- Every admin action ⇒ audit with before/after diff; **two-person approval** for deleting `first_party` apps, rotating signing keys, and changing exchange policies.
- Fine-grained admin roles: `idp:admin:read`, `idp:admin:clients`, `idp:admin:keys`, `idp:admin:users` (least privilege instead of one all-powerful scope).

### 29.2 Keys and secrets
- Pluggable keystore backend: `file+master-key` (default) or **KMS/HSM** (AWS KMS / Vault Transit / PKCS#11) so private signing keys never leave the module.
- **Emergency key revoke** runbook: mark `revoked`, drop from JWKS, force re-auth; tabletop-tested in `docs/operations.md`.
- Master-key rotation procedure (re-encrypt `signing_keys` and TOTP secrets); envelope encryption with a per-row data key.
- Secret scanning in CI (`gitleaks`) and client-secret **prefix** (`idp_cs_…`) so leaked secrets are detectable by scanners; optional GitHub secret-scanning partner pattern.

### 29.3 Token and protocol
- **Refresh-token binding for confidential clients** too (`dpop_jkt` or mTLS), not only public ones.
- Enforce `RFC 8725` JWT BCP: explicit `alg` allowlist, `typ` checks, `crit` rejected unless understood, max token size, `kid` required, no `jku`/`x5u` header trust.
- Authorization-code, refresh, and DPoP-nonce values are **never** logged; log redaction test asserts it.
- `private_key_jwt` assertions: `aud` must be the exact token-endpoint URL (or issuer), `exp ≤ 60 s`, `jti` replay-protected.
- Scope downgrade on consent: user may deselect optional scopes; token carries only granted scopes.
- Per-client **token budget / anomaly alert** (sudden spike in `/token` or refresh volume ⇒ auto-suspend candidate).

### 29.4 Accounts and sessions
- Breached-password check (HIBP k-anonymity) **on by default in prod**; password-strength policy by length, not composition.
- Passkey-first UX; passwords optional per user; recovery codes shown once, hashed.
- New-device / new-location login email; "this wasn't me" link ⇒ revoke session + force password reset.
- Account-recovery abuse protection: delayed recovery for MFA-enrolled accounts, notify all channels.
- Shared Signals (CAEP): emit `session-revoked`, `credential-change` events to subscribed apps.

### 29.5 Infrastructure
- Default-deny network policy in Compose (internal network for postgres/redis; only gateway exposed).
- Redis `requirepass` + TLS in prod profile; Postgres roles split: `idp_app` (DML only), `idp_migrator` (DDL), `idp_audit` (insert-only on `audit_log`, enforced by DB grants/triggers).
- Images signed with `cosign`, SBOM attached, `trivy` gate on High/Critical, base images pinned by digest; `SLSA` provenance in CI (optional).
- Request-size, header-size, and timeout limits at gateway and app; `uvicorn --limit-concurrency`.
- Backup + restore drill documented; audit-chain verification run nightly and alerting on break.

### 29.6 Verification
- New `tests/security/` modules for §28 and §29 items; `bandit`, `semgrep` (OAuth/JWT rulesets), and a **fuzz** job (`schemathesis` against OpenAPI) in CI.
- Annual-style checklist: ASVS L2 mapping table in `docs/asvs-mapping.md`.

---

## 30. Platform Extensions (v1.1)

Optional, ordered by value. None blocks the Phase 6 MVP.

| # | Extension | Why it makes the project "bigger" |
|---|---|---|
| E1 | **Rich Authorization Requests (RFC 9396)** | Fine-grained, per-transaction permissions (e.g. "pay 20 EUR to X") beyond flat scopes |
| E2 | **JAR (RFC 9101) + FAPI 2.0 profile** | Signed request objects; a "high-security" client class |
| E3 | ~~Admin console UI~~ | **Promoted to core in v1.2, see §31** |
| E4 | **Multi-tenancy (`tenant_id`)** | Per-tenant clients, users, branding, keys; row-level security in Postgres |
| E5 | **Webhooks / event stream** | `user.created`, `client.deleted`, `session.revoked` signed (HMAC/JWS) with retries |
| E6 | **Social / upstream IdP login** | Federation (Google/GitHub OIDC) with account linking and takeover protection |
| E7 | **Risk-based authentication** | Score by IP reputation, device, velocity ⇒ step-up or block |
| E8 | **Privacy tooling** | User data export and erasure (GDPR), consent receipts, retention jobs |
| E9 | **SDKs** | Small Python and TypeScript client libraries (PKCE + DPoP + PAR helpers) |
| E10 | **Terraform/Helm examples** | Deployment references without making Kubernetes a requirement |

---

## 31. Admin Panel and Admin API (v1.2)

### 31.1 Decision
Both exist and are core (not optional). **One set of application services, two front doors:** the Admin API (JSON) and the Admin Panel (server-rendered Jinja2 + htmx) call the same `services/admin/*` code, so the panel never has logic the API lacks and every rule (BOLA checks, audit, two-person approval) is enforced once.

| | Admin API | Admin Panel |
|---|---|---|
| For | automation, CI, scripts, tests | humans |
| Auth | access token (DPoP-bound), admin scopes below | SSO session cookie of a user with an admin role; `acr=mfa` mandatory |
| Transport | `admin.idp.localhost` listener only (§29.1) | same listener |
| Errors | `application/problem+json` (RFC 9457) | inline form errors + toast |

The panel is its own first-party client (`idp-admin`, authorization code + PKCE) so the platform dogfoods its own flows.

### 31.2 Roles and scopes (least privilege, from §29.1)

| Admin scope | Allows |
|---|---|
| `idp:admin:read` | all GET endpoints, audit search |
| `idp:admin:clients` | client/resource/scope lifecycle (§28) |
| `idp:admin:keys` | list keys, rotate, emergency revoke |
| `idp:admin:users` | lock/unlock, force logout, reset MFA, assign roles |
| `idp:admin:approve` | approve a pending two-person action (never your own request) |

### 31.3 Admin API contract
Conventions: JSON, `limit`/`cursor` pagination (max 100), filters as query params, `ETag` + `If-Match` on PATCH/PUT (lost-update protection), `Idempotency-Key` on POST, `?dry_run=true` on destructive calls, secrets returned **once** in the create/rotate response and never again.

| Method | Path | Scope | Notes |
|---|---|---|---|
| GET/POST | `/admin/clients` | read / clients | list (filter `status`, `owner`, `q`), create (`pending`) |
| GET/PATCH/DELETE | `/admin/clients/{id}` | read / clients | DELETE = two-phase (§28.4) |
| POST | `/admin/clients/{id}/approve` · `suspend` · `resume` · `restore` | clients | state machine §28.1 |
| POST | `/admin/clients/{id}/secret/rotate` | clients | grace period §28.3 |
| GET/POST/PATCH/DELETE | `/admin/resources`, `/admin/resources/{id}` | read / clients | audiences |
| GET/POST/PATCH/DELETE | `/admin/scopes`, `/admin/scopes/{id}` | read / clients | `<resource>:<action>` naming enforced |
| GET/POST/DELETE | `/admin/roles`, `/admin/users/{id}/roles` | read / users | RBAC |
| GET | `/admin/users`, `/admin/users/{id}` | read | no password hash or secrets ever serialized |
| POST | `/admin/users/{id}/lock` · `unlock` · `logout` · `mfa/reset` | users | `mfa/reset` is two-person |
| GET | `/admin/sessions`, `/admin/sessions/{sid}` | read | filter by user/client |
| POST | `/admin/sessions/{sid}/revoke` | users | also revokes refresh families, writes `deny:sid` |
| GET/POST | `/admin/exchange-policies` | read / clients | create/delete are two-person (§29.1) |
| GET | `/admin/keys` | read | status, `kid`, `not_before/after`; no private material |
| POST | `/admin/keys/rotate` · `/admin/keys/{kid}/revoke` | keys | rotate and revoke are two-person |
| GET | `/admin/audit` | read | filters: actor, action, target, client, time range; `GET /admin/audit/verify` checks the hash chain |
| GET | `/admin/approvals`, POST `/admin/approvals/{id}/approve` · `reject` | approve | pending two-person actions; requester ≠ approver, expiry 24 h |
| GET | `/admin/stats` | read | counts by client status, active sessions, 24 h token volume |

The OpenAPI document for this API is published separately (`docs/api/admin-openapi.json`) and fuzzed in CI (§29.6).

### 31.4 Admin Panel pages

| Page | Purpose |
|---|---|
| Dashboard | stats, pending approvals, recent security events, key status badge |
| Apps (clients) | table with status filter; detail tabs: Settings, Redirect URIs, Scopes, Secrets, Sessions, Audit; actions: approve, suspend/resume, rotate secret, delete (dry-run preview then confirm) |
| Resources and Scopes | create/edit APIs and scopes, sensitivity and consent flags |
| Users | search, lock/unlock, force logout, role assignment, MFA reset request |
| Sessions | live list, revoke one / all for a user or app |
| Approvals | queue for two-person actions with the diff to be applied |
| Keys | state timeline (`next → active → retired`), rotate, emergency revoke |
| Audit | search + chain-verify button, export CSV/JSON |

UI rules: confirmation dialog states the blast radius ("revokes 14 sessions and 3 refresh families"); step-up prompt when `max_age > 300 s`; before/after diff shown on save; secrets displayed once with a copy button and a "I stored it" checkbox; keyboard accessible, WCAG 2.2 AA; no inline scripts (CSP nonce), htmx only for partial updates.

### 31.5 Bootstrap
No default credentials. First admin is created by `make create-admin` (CLI calls the user service directly, prompts for email, prints a one-time enrollment link that forces TOTP/passkey setup). After the first admin exists the command refuses unless `--force` plus a typed confirmation is given; the action is audited.

### 31.6 Delivery stages
- **A (Phase 2):** minimal API: clients, resources, scopes CRUD so demo apps can be registered without raw SQL.
- **B (Phase 5):** panel v1 (login with MFA, apps list/detail, sessions, audit viewer) + approvals engine.
- **C (Phase 8):** keys, users, exchange policies, two-person actions, stats, full hardening.

### 31.7 Tests (in `tests/security/` and `tests/e2e/`)
Each scope grants only its endpoints (matrix test); non-admin user and plain client token get 403 on every route; panel CSRF rejection; requester cannot approve own action; `If-Match` conflict returns 412; secrets never appear in any response after creation, log, or audit `details`; Playwright run: create app, approve, log in via it, suspend it, confirm tokens rejected.

---

## 32. Client-Aware Login UI (v1.2)

### 32.1 Principle
The login page always runs **in the context of one client**, and tells the user which one. The context is the validated authorization request stored server-side (`auth_req_id` in a short-lived, `HttpOnly` cookie-bound record). The login form never accepts `client_id` or `redirect_uri` from the form or query string, so they cannot be tampered with after `/authorize` validated them.

### 32.2 Entry points
1. **Normal:** client redirects to `/authorize` ⇒ validation ⇒ `/login` (identifier-first screen below).
2. **Client-ID entry page `/`:** user types a `client_id` ⇒ IdP looks up an `active` client. If it has `initiate_login_uri`, show the app card (name, logo) and a **Continue** button that redirects the browser to that URI with `iss` (and optional `login_hint`, `target_link_uri`), per OIDC Core §4 third-party initiated login; the client then starts a normal PKCE flow. The IdP never builds an authorization request itself on the client's behalf and never redirects to an unregistered URL.
   - Unknown, suspended, deleted or no-`initiate_login_uri` client ⇒ the **same** neutral message ("We can't open that app from here"), same timing, rate-limited per IP.
3. **Direct `/login` without context:** redirect to `/`. Signing in to manage one's own account uses the first-party client `idp-account`, so `/account/*` follows the same flow.

### 32.3 Login screen content (client card)
- Client **name**, **logo** (fetched server-side once, validated as PNG/SVG-sanitized/WebP ≤ 256 KB, cached and served from the IdP origin so the user's IP is not leaked to the client and CSP stays `img-src 'self'`), optional accent `brand_color`.
- Text: "Sign in to **{name}**"; small footer "client_id: `{client_id}`" and links to the client's `tos_uri`/`policy_uri` when set, plus the IdP's own links.
- Trust badge: `first_party` apps show "Verified app"; third-party apps show a one-line notice ("{name} is not operated by {IdP}").
- Requested-scope summary appears on the **consent** screen (not login), human-readable from `scopes.description`, sensitive scopes highlighted.
- All client-supplied strings are plain text, HTML-escaped by Jinja2 autoescape; no client-provided HTML, CSS or JS ever.

### 32.4 Screens

| Screen | Path | Notes |
|---|---|---|
| Client-ID entry | `/` | §32.2(2) |
| Identifier-first login | `/login` | step 1 email; step 2 passkey (conditional-UI autofill) or password |
| MFA | `/mfa/totp`, `/mfa/webauthn` | keeps the client card |
| Consent | `/consent` | per-scope checkboxes for optional scopes, Deny button |
| Device code | `/device` | shows client card after the user code is accepted |
| Error | `/error` | **no redirect** to the client when `client_id`/`redirect_uri` is invalid; generic text, error id for support |
| Signed out | `/logged-out` | after RP-initiated logout, shows client name if `id_token_hint` valid |

### 32.5 Rules
- No user enumeration: same response and timing for unknown email vs wrong password; lockout notices do not reveal account existence.
- `Cache-Control: no-store`; CSP `default-src 'self'; frame-ancestors 'none'; form-action 'self'`; CSRF token on every form; `__Host-` cookies.
- WCAG 2.2 AA: labels, visible focus, error summary with `aria-live`, works without JS (passkey conditional UI is progressive enhancement), responsive down to 320 px.
- Only limited branding (logo, name, accent) so a malicious client cannot craft a convincing phishing page on the IdP origin.
- Suspended/deleted client mid-flow ⇒ the next step shows the neutral error and the pending auth request is discarded.

### 32.6 Tests
Playwright e2e: login shows the right client name/logo for two different clients; `/` flow works for a client with `initiate_login_uri` and gives the neutral message otherwise (identical body for unknown vs suspended); tampering with `client_id` on the login POST is ignored; XSS payload in client name is escaped; remote logo is proxied, oversize/invalid image falls back to a default icon; axe-core accessibility scan has no serious violations.

---

## 33. Limitations, Licensing and Decisions (v1.2)

### 33.1 Known limitations (seed for the README's honest section)
- Educational/demonstrative; not audited or certified (OpenID certification not pursued). For production use a maintained IdP (Keycloak, Authentik, etc.).
- Single region, single Postgres, single Redis; no HA or multi-region key distribution.
- No SAML, LDAP/AD sync, or SCIM.
- Email delivery is Mailpit in dev; production SMTP deliverability is not covered.
- Risk scoring and anomaly detection are simple heuristics, not ML.
- Admin panel is functional rather than polished; English only.
- KMS/HSM keystore is an optional backend, not exercised in default CI.
- Performance numbers come from a single-machine Compose load test, not production traffic.

### 33.2 License
**AGPL-3.0-only** (network copyleft: whoever runs a modified copy as a service must offer its source; see ADR-0015, which replaced the original Apache-2.0 choice). `LICENSE` at the repo root in Phase 0; SPDX identifier in `pyproject.toml`; third-party license report generated in CI (`pip-licenses`) and checked for incompatible licenses.

### 33.3 Decisions closed in v1.2
| Question | Decision |
|---|---|
| Admin: API only or panel too? | Both; same services behind each (§31) |
| Admin panel tech | Jinja2 + htmx, no SPA build step |
| Panel auth | Own first-party OIDC client with MFA, not a separate password system |
| Where conformance runs | Local Docker suite; phases 4, 5, 9 (§18.6) |
| License | AGPL-3.0-only (changed from Apache-2.0, ADR-0015) |
| Login context source | Server-side validated auth request, never form fields (§32.1) |
| "Login with client ID" meaning | OIDC third-party initiated login via `initiate_login_uri` (§32.2) |

---

### Appendix A — Final pre-release checklist

- [x] All tests green; coverage ≥ 80% (294 default tests at 90.8%, 12 browser tests, 299 on Postgres)
- [x] No secrets in the repo/history (gitleaks over all commits; three reviewed false positives in `.gitleaksignore`)
- [x] `pip-audit` shows no known High/Critical vulnerabilities (re-run on each release commit)
- [x] All scenarios D1–D15 covered by automated tests; D1, D2, D5 also scripted (`docs/demo-attack-defense.md`)
- [x] App add/remove lifecycle (§28) verified end to end: removed app's tokens rejected immediately (`test_admin_plane`)
- [x] Admin plane hardening (§29.1) in place; audit chain verifies (`test_admin_plane`, `test_panel_and_account`)
- [x] README, diagrams, demo GIF
- [x] ADRs and Threat Model complete (0001–0014; threat model lists open items)
- [x] `docker compose up` works from scratch (built and run with a fresh project; `make test-stack` passes)
- [x] Honest "Limitations" section written (README, `docs/testing.md`, ADR 0014)
- [x] `LICENSE` file added (AGPL-3.0-only, §33.2) and referenced in the README and `pyproject.toml`
- [x] Admin Panel + API (§31) and client-aware login (§32) acceptance tests green (Playwright in real Chrome for §32, axe scans included)
- [ ] Conformance Suite re-run on the release commit: official suite not run; independent-RP evidence in `docs/conformance/`

### Appendix B — First practical steps (day one)

1. `git init` and create the folder structure from §6.
2. `pyproject.toml` + ruff + mypy + pytest + pre-commit.
3. `docker-compose.yml` with postgres and redis.
4. FastAPI skeleton for `idp` with `/healthz`.
5. Write the **first red test**: "`/jwks.json` returns a valid ES256 key".
6. Implement the Keystore until the test is green.
7. Commit: `feat: add keystore and jwks endpoint`.
