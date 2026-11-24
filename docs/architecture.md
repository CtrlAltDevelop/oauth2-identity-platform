# Architecture

```mermaid
flowchart LR
  B[Browser] -->|authorize, login, consent| IDP
  APP[Client app<br/>demo-web / demo-cli] -->|/token /par /device_authorization| IDP
  APP -->|Bearer or DPoP| ORD[orders-api]
  ORD -->|token exchange| IDP
  ORD -->|exchanged token, act| NOT[notify-api]
  ORD & NOT -->|JWKS, introspect, deny keys| IDP
  IDP[(idp)] --> PG[(Postgres)]
  IDP --> RD[(Redis)]
  IDP -->|back-channel logout| APP
  IDP --> MAIL[Mailpit / SMTP]
  OP[Operator] -->|/panel /admin| IDP
```

## Layers
`api → services → domain/infra`, never the reverse. Protocol logic lives in `services/` and is
testable without HTTP. FastAPI routers only parse, call a service and render.

| Layer | Contents |
|---|---|
| `idp/api` | routers: protocol endpoints, HTML flows, account, admin API, panel |
| `idp/services` | authorize, token, exchange, device, revocation, sessions, audit, mfa, passkeys, admin actions |
| `idp/domain` | frozen dataclasses and the OAuth error contract |
| `idp/infra` | SQLAlchemy models and repositories, denylist, challenges, replay, rate limit, mailer, metrics |
| `libs/resource_guard` | token and DPoP verification and revocation checks shared by every API |

## Request paths worth knowing
- **Browser sign-in:** `/authorize` validates and parks the request server-side (cookie holds
  only a handle) → identifier → password → optional MFA → consent → code → `/token`.
- **Refresh:** `/token` rotates; a spent token replayed revokes the family and the session.
- **Logout:** `/logout` (RP-initiated) ends the SSO session, writes `deny:sid`, posts a
  back-channel `logout_token` to each app.
- **Admin:** panel and API call the same `AdminActions`; two-person actions park in `approvals`.

Flow diagrams per grant: `docs/flows/`.
