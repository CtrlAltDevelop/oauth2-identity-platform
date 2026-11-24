# Testing

```bash
make test        # unit + security + e2e on SQLite lite mode, coverage gate 80%
make test-pg     # integration tests against real Postgres (testcontainers, needs Docker)
make check       # lint, mypy strict, tests, bandit, pip-audit
```

Last full run: **231 tests, 88% coverage** (gate 80%).

## Layout
| Path | What it proves |
|---|---|
| `libs/resource_guard/tests` | token verification (alg confusion, `aud`, `typ`, skew), JWKS cache behaviour, guard challenges |
| `services/idp/tests/unit` | config validation, crypto, token and JWKS endpoints |
| `services/idp/tests/security` | one file per area, each test is an attack or a control (see below) |
| `services/idp/tests/integration` | the same code on real Postgres (marked `integration`) |
| `tests_e2e` | service-to-service flow across the IdP and orders-api |

Security test files: `test_client_auth_and_token` (client auth, grants), `test_refresh_and_codes`,
`test_oidc_and_mfa`, `test_dpop_and_par`, `test_exchange_and_device`, `test_sessions_and_logout`,
`test_admin_plane`, `test_panel_and_account`, `test_passkeys`, `test_step_up`,
`test_authorize_and_ops`, `test_extensions`.

## How the tests drive the system
They sign in through the real HTML pages (CSRF included) with `deploy/scripts/idp_flow.py`, mint
DPoP proofs with real keys, and run a software WebAuthn authenticator for passkeys. No endpoint is
called around its guards. `tests/world.py` seeds a small world (resources, clients, a user) and
`enrol_and_sign_in_with_mfa` produces a real `acr=mfa` session.

## What is NOT covered (be honest about it)
- **Against mocks only:** the Vault keystore (a stand-in for Transit's documented API), upstream
  social login (a mock provider), mTLS (a generated certificate, no TLS terminator).
- **Not tested at all:** the Helm chart and Terraform module, the TypeScript SDK (smoke-run by
  hand against a live server, not in CI), Grafana/Prometheus config, the demo apps' browser
  behaviour, Mailpit delivery over real SMTP.
- **No browser tests:** the JavaScript for passkeys (`web/static/webauthn.js`) is exercised only
  through the server endpoints it calls, and WCAG/accessibility scans are not automated.
- **No load or fuzz job in CI:** `deploy/scripts/bench.py` is manual; schemathesis against
  `docs/api/openapi.json` is a good next step.
- **OpenID conformance** has not been run (`docs/conformance/README.md`).
- Time-dependent behaviour (token expiry, idle session timeout, the 30 s TOTP step) is covered
  where it can be without sleeping; the device-flow test does sleep ~10 s on purpose.
