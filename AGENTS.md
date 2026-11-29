# AGENTS.md — oauth2-identity-platform

Canonical instructions for coding agents. `PROJECT_SPEC.md` is the design source of truth; read the relevant section before implementing a phase.

## Project
OAuth2/OIDC Authorization Server ("IdP") in Python 3.12+, FastAPI, SQLAlchemy 2 async, PostgreSQL 16, Redis 7. Layering: `api → services → domain/infra`, no reverse imports. Protocol logic must be testable without HTTP.

## Status
All phases and the optional extensions are built and verified against real systems where that was possible: real Postgres + Redis (whole suite), real Chrome and WebKit, the real compose stack, a real Vault, nginx (mTLS), Dex (federation), an independent OpenID RP library, schemathesis fuzzing, and the real Helm/Terraform/promtool/gitleaks tools. `docs/testing.md` is the honest list of what is not covered. Not done and not doable from a dev machine: the official OpenID conformance suite run, a hosted demo (`docs/deploy-online.md`), screen-reader testing; Firefox does not launch on the development Mac (its tests skip) but runs in CI. Open security items are in `docs/threat-model.md`. Track progress in `PROJECT_SPEC.md` §21.

## Commands
- `make install` — `uv sync` + pre-commit hooks
- `make check` — lint, mypy strict, pytest (cov ≥ 80%, SQLite lite mode), bandit, pip-audit
- `make test-pg` / `make test-pg-all` — Postgres-only tests / the whole suite on real Postgres + Redis (testcontainers, needs Docker); `make test-browser` — real browsers, axe, SDK, independent RP, fuzz, load; `make test-stack` — real compose stack (make up && make seed first); `make test-all` runs all
- `make landing` — serve the static landing page in `landing/` (vendored three.js, no build step) on :8090; screenshots in `landing/img/screens/`
- `make admin-code` — prints the demo admin's email, password and current 6-digit code (lite only; `deploy/scripts/seed_demo.py` seeds the admin, users, apps, sessions, approvals and audit entries and writes `.dev/admin-login.txt`)
- `make lite` — no Docker: SQLite, idp :8000, orders-api :8001, notify-api :8002, demo-web :3000, demo-partner :3001 (`.dev/` holds the generated master key)
- `make up` / `make down` — dev Docker stack (`docker-compose.yml` + `docker-compose.dev.yml`; creates `.env` with a generated `IDP_MASTER_KEY`); `make up-prod` runs the production-like stack; `make seed` loads demo clients into the dev stack; `make create-admin EMAIL=...` bootstraps the first admin; `make demo-attack N=1|2|5` runs attack/defense demos; `make openapi` regenerates `docs/api/openapi.json`
- `IDP_PASSKEY_PROMPT=true` (on in `make lite`, off by default) offers a skippable passkey set-up after a password sign-in; a skip is remembered for 30 days and passkeys can always be added at `/account/security`
- Run apps with `uvicorn idp.main:create_app --factory` (no import-time app; settings need `IDP_MASTER_KEY`)

## Rules
- TDD: write the failing test first, then the minimal implementation.
- Never write own crypto; JOSE/crypto via libraries. Fail closed on any validation error.
- No secrets in the repo; config via `IDP_*` env vars (`pydantic-settings`).
- Immutable data where practical; functions < 50 lines; files < 800 lines.
- CI: the `ci` and `security` workflows run only on pull requests to `main` (no push or schedule triggers). The `pages` workflow is a deployment, not a check, and the one exception: it publishes `landing/` to GitHub Pages on every push to `main`, on a `v*` tag, or by hand (the `github-pages` environment allows `main` and `v*` tags).
- Changelog: user-visible changes go under `[Unreleased]` in `CHANGELOG.md` (Keep a Changelog format) in the same pull request.
- Security-sensitive changes (auth, tokens, sessions, admin) need a security review before merge.
- Commits: `<emoji> <type>(<scope>): <subject>` (types add, fix, refactor, perf, style, test, document, build, ci, chore, ops, revert, release, remove, upgrade); table and rules in `docs/GIT_COMMIT_CONVENTIONS.md` and `.agents/skills/commit/SKILL.md`. No attribution lines. Commit only when asked.
- New project rules go here, not in pointer files.

## Agents and skills (`.agents/`, symlinked from `.claude/`)

| Name | Kind | Use for |
|------|------|---------|
| `start-phase` | skill | Implement a roadmap phase test-first from `PROJECT_SPEC.md` §21 |
| `commit` | skill | Logical emoji Conventional Commits, push only when asked |
| `code-reviewer` | agent | Read-only diff review (protocol and token security first) |
| `verifier` | agent | Run lint, types, tests, bandit, pip-audit, compose config |
| `test-writer` | agent | Write unit, integration and attack tests |
| `phase-auditor` | agent | Audit code against a phase's checklist and security scenarios |
| `docs-sync` | agent | Keep spec, README, ADRs and docs true after changes |

Ported and adapted from the sibling `taskforge` repo's `.agents` (not ported: `proto-regen`, there is no gRPC here).

## Docs

- `PROJECT_SPEC.md` — design source of truth and roadmap.
- `docs/adr/` — decisions. `docs/phase-template.md` — optional per-phase detail docs in `docs/phases/`.
- `docs/GIT_COMMIT_CONVENTIONS.md`, `docs/accessibility-checklist.md` (login and admin UI release gate).
- `CONTRIBUTING.md`, `SECURITY.md`, `.github/` templates and Dependabot.
