# Testing

```bash
make test          # unit, security, SDK, demo apps, e2e on SQLite lite mode; coverage gate 80%
make test-browser  # real browsers + live server: flows, XSS, CSP, reflow, axe, passkeys, TS SDK,
                   # an independent OpenID client, schemathesis fuzzing, a load smoke test
make test-pg-all   # the whole suite on real Postgres 16 + Redis 7 (Alembic-built schema)
make test-stack    # the REAL compose stack (make up && make seed first), deployment files, gitleaks
make test-all      # test + test-browser + test-stack + test-pg-all
make check         # lint, mypy strict, tests, bandit, pip-audit
```

## What runs against what
| Suite | Runs against | Notes |
|---|---|---|
| `make test` | the app in-process, SQLite | 294+ tests, ~91% coverage |
| `make test-pg-all` | the app in-process, **real Postgres + Redis** | same tests, 5 more; migrations 0001-0015 applied by Alembic |
| `integration/` | **real Vault** (dev server), **real nginx** terminating mTLS | real handshakes, real certificates |
| `browser/` | a live uvicorn + **real Chrome and WebKit** (Firefox where it can launch) | see below |
| `tests_stack/` | the **real compose stack**: images built, all containers, real SMTP (Mailpit), Prometheus, Grafana, Jaeger | plus Helm, Terraform, promtool and gitleaks in containers |

## Layout
| Path | What it proves |
|---|---|
| `libs/resource_guard/tests`, `libs/idp_client/tests` | token and DPoP verification, JWKS cache, the Python SDK |
| `services/idp/tests/unit`, `security` | one file per area; each test is an attack or a control (see `docs/demo-attack-defense.md`) |
| `services/idp/tests/integration` | Postgres constraints, Vault, mTLS through nginx |
| `services/idp/tests/browser` | sign-in with consent, XSS escaping, CSP, 320 px reflow, keyboard, axe scans, accessibility roles and names, a passkey ceremony (Chrome virtual authenticator), social login through a **real Dex**, the TypeScript SDK, an **independent OpenID RP** (panva `openid-client`), schemathesis fuzzing, a load smoke test |
| `services/orders_api/tests`, `services/notify_api/tests`, `clients/*/tests` | resource servers (delegation, step-up), demo apps, device polling |
| `tests_e2e`, `tests_stack` | service-to-service, and the whole stack |

## What the real-dependency runs found (all fixed)
Sessions replaced by a new sign-in kept their tokens; `create-admin` had been emptied by a bad
edit; demo-web's back-channel logout needed a package its image does not ship; the Origin check
rejected every genuine browser form post (`no-referrer` makes Chrome send `Origin: null`); the
sign-in page overflowed at 320 px; the SSRF guard blocked legitimate in-cluster logout targets
(now an explicit operator allowlist); the two demo apps shared one cookie across ports; two admin
endpoints overflowed the database integer on huge paging values (fuzzing).

## What is NOT covered (be honest about it)
- **OpenID Foundation conformance suite: not run.** It is a multi-GB Java build that also needs a
  publicly trusted https issuer. What exists instead is evidence from an independent strict RP
  library (`test_independent_rp.py`), which is not a certification. Steps: `docs/conformance/README.md`.
- **Firefox does not launch on the machine these tests were developed on** (the downloaded build
  exits at start-up on macOS 27); its tests skip with a reason, and CI installs and runs it.
- **Screen readers** (VoiceOver, NVDA, JAWS) are not automated and not tested. Role/name and axe
  checks cover a subset of WCAG; manual assistive-technology testing is still needed.
- **A hosted deployment** was not made (`docs/deploy-online.md`); the chart and module are
  validated, not applied to a cluster.
- Social login was verified against **Dex**, one provider; other providers (Google, Microsoft) differ.
- No penetration test; the security reviews were static.
- Time-dependent behaviour is covered where it can be without long sleeps; one device-flow test
  sleeps ~10 s on purpose.
