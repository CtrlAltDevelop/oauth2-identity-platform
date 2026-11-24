# ASVS 4.0 (level 2) mapping

A map from ASVS chapters to the controls and tests in this repository. **It is not an assessment
and not a certification:** it shows where to look, and says plainly where there is nothing.

| ASVS chapter | Where it is addressed | Test |
|---|---|---|
| V2 Authentication | argon2id, equalised timing, progressive lockout, TOTP with replay guard, passkeys, recovery codes hashed, breached-password check **not built** | `test_oidc_and_mfa`, `test_passkeys` |
| V3 Session management | new `sid` per login, `__Host-` cookies, idle + absolute expiry, revoke ⇒ `deny:sid`, logout (RP-initiated, back-channel) | `test_sessions_and_logout` |
| V4 Access control | scopes per endpoint, BOLA checks (own sessions/apps/orders), admin roles + two-person rule, step-up | `test_admin_plane`, `test_step_up`, `test_sessions_and_logout` |
| V5 Validation, encoding | exact `redirect_uri`, strict parameter parsing, Jinja autoescape, CSP, size caps | `test_authorize_and_ops`, `test_client_auth_and_token` |
| V6 Cryptography | ES256 default, AES-256-GCM at rest with AAD, no hand-rolled primitives, Vault option | `unit/crypto`, `test_extensions` |
| V7 Error handling, logging | OAuth error contract without internals, structured logs, hash-chained audit, no secrets in audit details | `test_admin_plane` (audit), `test_client_auth_and_token` |
| V8 Data protection | export and erasure, hashed identifiers in audit, `no-store` on token responses | `test_extensions` |
| V9 Communication | HSTS over https, https-only issuer outside localhost, TLS terminated by the proxy (not in this repo) | `unit/test_config` |
| V10 Malicious code | `pip-audit`, `bandit`, gitleaks in CI; no dynamic code | CI |
| V11 Business logic | single-use codes, refresh rotation, rate limits per IP/client/email | `test_refresh_and_codes` |
| V12 Files | no uploads; client logos are URLs, not fetched | n/a |
| V13 API | OpenAPI at `docs/api/openapi.json`; admin API ETag/If-Match, Idempotency-Key | `test_admin_plane` |
| V14 Configuration | secrets from env only, startup validation (master key, admin host needs allowlist, mTLS needs proxies) | `unit/test_config`, `test_extensions` |

Gaps worth knowing: no breached-password check, no CAPTCHA, no WAF/gateway layer in the repo, no
external audit anchor, single-node rate limiter in lite mode.
