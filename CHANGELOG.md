# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed
- Python 3.15.3 for Docker images, CI and local development; the packages accept Python 3.12 and newer again.
- Upgrade all Python dependencies and pre-commit hooks to their latest releases.

## [0.1.1] - 2026-12-02

### Changed
- Bump the workspace package version to `0.1.1`.
- Require Python 3.15 across the workspace, Docker images, CI, and development tools.
- Update locked Python dependencies and the GitHub Pages and security workflow actions.

### Fixed
- Generate mTLS test certificates with key identifiers and CA key usage for strict TLS
  verification on Python 3.15.
- Restore Pages deployments on pushes to `main`, release tags, and manual dispatch instead of
  pull requests, whose merge refs are rejected by the deployment environment.

## [0.1.0] - 2026-11-26

First release.

### Added
- **Authorization server** (FastAPI, SQLAlchemy 2, PostgreSQL, Redis; SQLite "lite" mode without
  Docker): authorization code with PKCE (S256 only), client credentials, rotating refresh tokens
  with reuse detection, Token Exchange, device authorization, PAR, DPoP with server nonces, JWT
  access tokens, ID tokens, `/userinfo`, discovery, revocation, introspection, RP-initiated and
  back-channel logout.
- **Users and sign-in:** argon2id passwords, TOTP with recovery codes, WebAuthn passkeys, e-mail
  verification and reset, progressive lockout, new-device alerts, step-up sign-in for sensitive
  scopes and `acr_values`.
- **Platform extensions:** mTLS client authentication and certificate-bound tokens, signed
  request objects (JAR), `authorization_details` (RAR), a `fapi2` profile (subset), signed
  webhooks, sign-in through an upstream OpenID provider, risk-based sign-in, privacy export and
  erasure, tenant scoping, a Vault Transit keystore, and dynamic client registration.
- **Admin plane:** admin API and server-rendered panel, a hash-chained audit log, two-person
  approvals, key rotation and revocation, and app lifecycle with secret rotation.
- **Samples and tooling:** `orders_api` and `notify_api` resource servers, the `resource_guard`
  verification library, Python and TypeScript SDKs, demo web and CLI clients, a seed script,
  attack and defence demos, observability, and Helm and Terraform examples.
- **Tests and CI:** unit, integration and security suites on SQLite and on real Postgres and
  Redis; real-browser tests with axe on Chrome and WebKit; an independent OpenID client check;
  fuzzing; and real-stack end-to-end tests.
- **Sign-in and account screens redesigned:** card layout, clear focus and error states, dark
  theme, a show/hide-password toggle and an "or" divider before passkey and upstream sign-in.
- **Admin panel redesigned** with a sidebar layout, dashboard cards, status badges, a tabbed apps
  filter, user search and a copy button for new client secrets.
- **Optional passkey offer** after a password sign-in, with "Skip for now" (remembered for 30
  days) and later set-up at `/account/security`. Off by default; enable with
  `IDP_PASSKEY_PROMPT=true` (on in `make lite`).
- **Demo data for `make lite`:** an admin with two-step verification, users, apps, sessions,
  approvals and audit entries (`deploy/scripts/seed_demo.py`); `make admin-code` prints the login
  and the current code.
- **Landing page** in `landing/` with a three.js hero, published to GitHub Pages by the `pages`
  workflow; `make landing` serves it locally. New light and dark screenshots.
- ADR-0015 records the license change.

### Changed
- **License is now AGPL-3.0-only** (was Apache-2.0). See ADR-0015.
- The `ci` and `security` workflows run only on pull requests to `main`; the push trigger and
  the weekly schedule are gone.

### Fixed
- The dev seed now grants `openid`, `profile` and `email` to the demo web clients, so signing in
  through the demo apps no longer fails with `invalid_scope`.
- A session's tokens end when a new sign-in replaces it.
- Paging values are bounded; genuine browser form posts are accepted; the sign-in page fits a
  320 px screen.

[Unreleased]: https://github.com/CtrlAltDevelop/oauth2-identity-platform/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/CtrlAltDevelop/oauth2-identity-platform/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/CtrlAltDevelop/oauth2-identity-platform/releases/tag/v0.1.0
