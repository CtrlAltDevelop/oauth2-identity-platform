# Testing

```bash
make test          # unit, security, SDK, demo apps, e2e on SQLite lite mode; coverage gate 80%
make test-browser  # real Chrome (Playwright) against a live server: flows, XSS, CSP, reflow, axe, passkeys
make test-pg-all   # the whole suite on real Postgres 16 + Redis 7 (Alembic-built schema), needs Docker
make test-pg       # only the Postgres-specific tests (constraints, migrations)
make test-all      # all three of the above
make check         # lint, mypy strict, tests, bandit, pip-audit
```

Last full run: **default suite 294 tests at 90.8% coverage (gate 80%); browser suite 12 tests;
the same suite plus the 5 Postgres tests = 299 passing on real Postgres + Redis.** The browser
tests run separately because Playwright's sync mode keeps an event loop alive in the main thread,
which breaks async fixtures that run after it.

## Layout
| Path | What it proves |
|---|---|
| `libs/resource_guard/tests` | token verification (alg confusion, `aud`, `typ`, skew), JWKS cache behaviour, guard challenges |
| `libs/idp_client/tests` | the Python SDK: PKCE, DPoP proofs, nonce retry, PAR, error mapping |
| `services/idp/tests/unit` | config validation, crypto, token and JWKS endpoints |
| `services/idp/tests/security` | one file per area, each test is an attack or a control (see below) |
| `services/idp/tests/integration` | Postgres-only behaviour (constraints) on real Postgres |
| `services/idp/tests/browser` | real Chrome: sign-in with consent, XSS escaping, CSP headers, 320 px reflow, keyboard use, axe scans of every screen, a virtual-authenticator passkey ceremony |
| `services/orders_api/tests`, `services/notify_api/tests` | the resource servers, including delegation and step-up |
| `clients/demo_web/tests`, `clients/demo_cli/tests` | the demo apps: PKCE and state checks, back-channel logout verification, device polling |
| `tests_e2e` | service-to-service flow across the IdP and orders-api |

Security test files: `test_client_auth_and_token`, `test_refresh_and_codes`, `test_oidc_and_mfa`,
`test_dpop_and_par`, `test_exchange_and_device`, `test_sessions_and_logout`, `test_admin_plane`,
`test_panel_and_account`, `test_passkeys`, `test_step_up`, `test_authorize_and_ops`,
`test_login_ui_and_admin_api`, `test_extensions`.

## How the tests drive the system
They sign in through the real HTML pages (CSRF included) with `deploy/scripts/idp_flow.py`, mint
DPoP proofs with real keys, and run a software WebAuthn authenticator for passkeys. No endpoint is
called around its guards. `tests/world.py` seeds a small world (resources, clients, a user) and
`enrol_and_sign_in_with_mfa` produces a real `acr=mfa` session.

## What is NOT covered (be honest about it)
- **Against mocks only:** the Vault keystore (a stand-in for Transit's documented API), upstream
  social login (a mock provider), mTLS (a generated certificate, no TLS terminator).
- **Not tested at all:** the Helm chart and Terraform module, the TypeScript SDK (smoke-run by
  hand against a live server, not in CI), Grafana/Prometheus config, Mailpit delivery over real SMTP,
  the Docker images themselves (`docker compose up` was not run here).
- **Browser coverage is one browser:** Chrome only; no Firefox/Safari, no screen-reader testing.
  axe finds a subset of WCAG problems and only on the screens it scans.
- **No load or fuzz job in CI:** `deploy/scripts/bench.py` is manual; schemathesis against
  `docs/api/openapi.json` is a good next step.
- **OpenID conformance** has not been run (`docs/conformance/README.md`).
- Time-dependent behaviour (token expiry, idle session timeout, the 30 s TOTP step) is covered
  where it can be without sleeping; the device-flow test does sleep ~10 s on purpose.

## What the late tests found
Writing these found real defects, all fixed: sessions replaced by a new sign-in kept their tokens;
`create-admin` was emptied by a bad edit; demo-web's back-channel logout needed a package its image
does not ship; and, only in a real browser, the Origin check rejected every genuine form post
(`Referrer-Policy: no-referrer` makes Chrome send `Origin: null`) and the sign-in page overflowed
horizontally at 320 px.
