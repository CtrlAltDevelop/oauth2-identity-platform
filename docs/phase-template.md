# Phase document template

The roadmap lives in `PROJECT_SPEC.md` §21. When a phase needs more detail than the
checklist gives, write `docs/phases/phase-NN-<name>.md` with the sections below,
in this order. **Rule: one phase = one demonstrable outcome.**

0. **Status** — line under the title: `**Status:** TODO` or `DONE` (DONE only when every acceptance criterion is verified in code and tests).
1. **Outcome** — one sentence: what can be demonstrated at the end.
2. **Why it exists** — the problem or attack it addresses.
3. **How it works (plain words)** — an explanation a new teammate can follow.
4. **Standards** — RFC / OIDC sections implemented.
5. **Scope** — In / Out (what is deliberately left to other phases).
6. **Data model** — tables, columns, constraints, migrations.
7. **API surface** — endpoints, request/response shape, error codes.
8. **UI** (if any) — screens, states (loading/empty/error), accessibility notes.
9. **Rules and edge cases** — the tricky bits (replay, races, expiry, rotation).
10. **Security scenarios** — the attack tests this phase must add under `tests/security/`.
11. **Acceptance criteria** — checklist; the phase is done when all pass.
12. **Tests** — what must be covered at unit, integration and e2e level.
13. **ADRs** — decisions this phase must record.
14. **Depends on** — earlier phases.
