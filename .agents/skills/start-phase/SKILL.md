---
name: start-phase
description: Implement one roadmap phase of oauth2-identity-platform from PROJECT_SPEC.md §21, test-first. Use when the user says start/build/implement phase N (or the next phase).
---

# Start a phase

`AGENTS.md` wins over this file.

1. **Pick the phase** — the number given, else the first phase in `PROJECT_SPEC.md`
   §21 with unticked items whose dependencies (phase matrix) are done. Confirm
   the dependencies exist in code; if not, stop and say which.
2. **Read** the phase's checklist and Output line, then every section it points to
   (flows §10, tokens §8, endpoints §9, data model §7, security §13/§29, admin §31,
   login UI §32, tests §18). If `docs/phases/phase-NN-*.md` exists
   (`docs/phase-template.md`), it refines the spec.
3. **Plan** in ≤ 8 steps from the checklist; show it, then go. Anything not in
   the phase is out of scope — note it for a later phase instead.
4. **Reuse first** — look for an existing helper, model or pattern before writing
   one; use libraries for crypto/JOSE, never hand-rolled primitives.
5. **TDD** — `test-writer` style: failing test, minimal code, pass. Domain and
   services first, then routers. Write the attack test in `tests/security/`
   for each security control the phase adds.
6. **Verify** — `verifier` agent; then `code-reviewer` on the diff, plus
   `security-reviewer` for auth, token, session, crypto or admin code. Fix
   CRITICAL and HIGH findings.
7. **Audit** — `phase-auditor` on the phase; close gaps until READY.
8. **Docs** — write the ADRs the phase introduces (`docs/adr/`), run `docs-sync`
   if reality differed from the plan, tick the phase's items in `PROJECT_SPEC.md` §21
   and update the Status line in `AGENTS.md`.
9. Commit only when asked (use the `commit` skill).
