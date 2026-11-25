# oauth2-identity-platform

An OAuth 2.0 / OpenID Connect authorization server (IdP) built in Python to show how modern
token security fits together: PKCE, DPoP, PAR, refresh rotation with reuse detection, token
exchange, device flow, passkeys and MFA, back-channel logout, and an audited admin plane.
It comes with two sample resource servers, a shared verification library and demo clients.

> **Educational project.** Not audited, not certified, not production-hardened. For production
> use a maintained IdP (Keycloak, Authentik, ...). Read [Limitations](#limitations) first.

![demo: sign-in, SSO to a second app, single logout, and live attack demos](docs/media/demo.gif)

| Sign in | Consent | Create account |
|---|---|---|
| ![sign-in, dark](site/img/screens/login-password-dark.png) | ![consent, dark](site/img/screens/consent-dark.png) | ![register, dark](site/img/screens/register-dark.png) |
| ![sign-in, light](site/img/screens/login-password-light.png) | ![consent, light](site/img/screens/consent-light.png) | ![register, light](site/img/screens/register-light.png) |

A static landing page with a three.js hero lives in [`site/`](site/) (`make site`, then open http://localhost:8090). The `pages` workflow publishes it to GitHub Pages (https://ctrlaltdevelop.github.io/oauth2-identity-platform/) when `main` changes `site/`.

## What it implements

| Area | Standards |
|---|---|
| Core | OAuth 2.0 (RFC 6749), PKCE (7636, S256 only), Resource Indicators (8707), `iss` in responses (9207), Server Metadata (8414) |
| Tokens | JWT access tokens (9068, `typ=at+jwt`), opaque rotating refresh tokens, revocation (7009), introspection (7662) |
| OIDC | id_token, `/userinfo`, discovery, `nonce`, `acr`/`amr`/`auth_time`, RP-initiated and back-channel logout |
| Proof of possession | DPoP (9449) with server nonces, bound refresh tokens, per-client `require_dpop` |
| Request security | Pushed Authorization Requests (9126), per-client `require_par` |
| Delegation | Token Exchange (8693) with policies and an `act` chain; device authorization (8628) |
| Users | argon2id, TOTP + recovery codes, WebAuthn passkeys, e-mail verification and reset, progressive lockout, new-device alerts |
| Platform | mTLS (8705) and certificate-bound tokens, signed request objects (JAR) and `authorization_details` (RAR), `fapi2` client profile (subset), signed webhooks, upstream social login, risk-based sign-in, privacy export/erasure, tenant scoping, Vault Transit keystore |
| Registration | Dynamic Client Registration (7591) and management (7592), clients held `pending` until approved |
| Step-up | `acr_values=urn:idp:acr:mfa` and sensitive scopes force a second-factor sign-in; APIs answer `insufficient_user_authentication` |
| Operations | hash-chained audit log, two-person approvals, key rotation/revoke, app lifecycle (secret rotation, two-phase delete), Prometheus metrics, OpenTelemetry traces |

Decisions are recorded in [docs/adr](docs/adr/README.md); the design source of truth is
[PROJECT_SPEC.md](PROJECT_SPEC.md). Also: [architecture](docs/architecture.md),
[flows](docs/flows/README.md), [threat model](docs/threat-model.md),
[operations runbook](docs/operations.md), [attack/defense demos](docs/demo-attack-defense.md),
[benchmark](docs/benchmark.md), [testing](docs/testing.md), [OpenAPI](docs/api/openapi.json) (`make openapi`), [ASVS map](docs/asvs-mapping.md).

## Quick start

```bash
git clone <this repo> && cd oauth2-identity-platform
make install          # uv sync + pre-commit
make lite             # no Docker: SQLite; idp :8000, orders :8001, notify :8002, demo apps :3000/:3001
```

`make lite` seeds demo clients and prints each secret once. Then:

1. Open http://localhost:8000/register, create a user, then open http://localhost:3000 (`demo-web`) and sign in.
2. Turn on two-step verification at http://localhost:8000/account/security.
3. Try the attacks: `DEMO_SERVICE_SECRET=<printed secret> make demo-attack N=1` (token theft, with and without DPoP).

With Docker (Postgres, Redis, Mailpit, Prometheus, Grafana, Jaeger): `make up && make seed`.
`make up-prod` runs the production-like stack. First admin: `make create-admin EMAIL=you@example.com`,
then http://localhost:8000/panel. With `make lite` a demo admin and sample data are already seeded: run `make admin-code` for the login and current two-step code, sign in at http://localhost:8000/account/login, then open `/panel`.

## Layout

```
services/idp          the authorization server (api → services → domain/infra)
services/orders_api   sample resource server (also delegates to notify-api)
services/notify_api   resource server that accepts only delegated tokens
libs/idp_client       Python client (PKCE, DPoP, PAR); sdks/typescript is the JS twin
libs/resource_guard   token + DPoP verification and revocation checks for APIs
clients/demo_web      sample web client (PKCE, logout, back-channel receiver)
clients/demo_cli      device-flow CLI
deploy/               seed, demos, benchmark, observability config
docs/                 ADRs, threat model, runbook, flows
```

## Development

```bash
make check     # lint, mypy strict, tests (SQLite), bandit, pip-audit
make test-browser  # real browsers: flows, XSS, CSP, axe, passkeys, SDK, independent RP, fuzz, load
make test-pg-all   # the whole suite on real Postgres + Redis (needs Docker)
make test-stack    # the real compose stack, deployment files, gitleaks (make up && make seed first)
```

### Security review

A static review of phases 3 to 8 found three HIGH and several MEDIUM issues; all HIGH ones and
most others are fixed, the remainder are listed as open in
[docs/threat-model.md](docs/threat-model.md). It was not a penetration test.

### Tests

Four layers, all in [docs/testing.md](docs/testing.md): the default suite (about 300 tests, ~91%
coverage), the same suite on **real Postgres + Redis**, browser tests in **real Chrome and WebKit**
(axe accessibility scans, passkeys, an independent OpenID client library, fuzzing), and end-to-end
tests against the **real compose stack** (SMTP, Prometheus, Grafana, Jaeger, SSO and single logout).
The Vault keystore ran against a real Vault, mTLS through a real nginx, social login against a real
Dex, and the Helm chart and Terraform module were validated with the real tools. Every scenario
D1 to D15 in [docs/demo-attack-defense.md](docs/demo-attack-defense.md) has a test.

Not covered, plainly: the **OpenID conformance suite was not run** (the independent RP check is
evidence, not certification), Firefox could not launch on the development machine, screen readers
are untested, and nothing was deployed to a cloud.

### Security review

A static review of phases 3 to 8 found three HIGH and several MEDIUM issues; all HIGH ones and
most others are fixed, the remainder are listed as open in
[docs/threat-model.md](docs/threat-model.md). It was not a penetration test.

### Tests

Default suite: 294 tests, 90.8% coverage (gate 80%). Plus 12 browser tests in real Chrome (flows,
XSS, CSP, reflow, axe accessibility scans, a passkey ceremony), and the whole suite also runs on
real Postgres 16 + Redis 7 (`make test-pg-all`, 299 passing). Every scenario D1 to D15 in
[docs/demo-attack-defense.md](docs/demo-attack-defense.md) has a test. [docs/testing.md](docs/testing.md)
has the layout and, just as important, what is **not** covered: the Vault keystore, social login
and mTLS run against mocks only, the Helm/Terraform files and the TypeScript SDK have no automated
test, only Chrome is tested, and OpenID conformance has not been run.

### Security review

A static review of phases 3 to 8 found three HIGH and several MEDIUM issues; all HIGH ones and
most others are fixed, the remainder are listed as open in
[docs/threat-model.md](docs/threat-model.md). It was not a penetration test.

### Tests

231 tests, 88% coverage (gate 80%): unit, security (one test per attack or control, every
scenario D1 to D15 in [docs/demo-attack-defense.md](docs/demo-attack-defense.md)), integration on
Postgres, and an end-to-end flow. See [docs/testing.md](docs/testing.md) for the layout and, just as
important, for what is **not** covered: the Vault keystore, social login and mTLS run against mocks
only, the Helm/Terraform files and the TypeScript SDK have no automated test, there are no browser
or accessibility tests, and OpenID conformance has not been run.

### Security review

Three rounds of static review (not a penetration test) found issues that are fixed; what remains
is listed in [docs/threat-model.md](docs/threat-model.md). A rough ASVS map is in
[docs/asvs-mapping.md](docs/asvs-mapping.md).

## Limitations

- Educational and unaudited; OpenID conformance is prepared but **not run** ([docs/conformance](docs/conformance/README.md)).
- Single region, one Postgres, one Redis; lite mode rate limits and replay stores are per process.
- No SAML or LDAP/SCIM. Multi-tenancy is scoping only (users, clients), not per-tenant keys, branding or row-level security.
- Verified against real systems, with limits: Vault (a dev server), mTLS (nginx), social login (Dex only), the Helm chart and Terraform module (validated, never applied to a cluster).
- Admin plane is separated by Host/IP middleware, not by a second listener process.
- Anomaly detection is one heuristic (unknown device ⇒ e-mail), not risk scoring.
- Performance: about 40 token requests/s per process with `client_secret_basic`, bounded by Argon2 ([docs/benchmark.md](docs/benchmark.md)).
- Not done: a hosted demo (see [docs/deploy-online.md](docs/deploy-online.md)) and the official OpenID conformance run. The demo recording is [docs/media/demo.gif](docs/media/demo.gif) ([webm](docs/media/demo.webm), 52 s); the article draft is [docs/article.md](docs/article.md).

License: [AGPL-3.0-only](LICENSE). See [CHANGELOG.md](CHANGELOG.md) for what changed.
