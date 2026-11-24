# Contributing

Thanks for helping. The full project rules live in [AGENTS.md](AGENTS.md); in short:

- Work on one phase at a time ([PROJECT_SPEC.md](PROJECT_SPEC.md) §21).
- Write tests first; new code needs 80%+ coverage, and every security control needs an attack test in `tests/security/`.
- Fail closed: any validation error rejects the request.
- Never store, log or return raw secrets, codes or tokens.
- Commits: `<emoji> <type>(<scope>): <subject>`, see
  [docs/GIT_COMMIT_CONVENTIONS.md](docs/GIT_COMMIT_CONVENTIONS.md).
- Record significant decisions as ADRs in [docs/adr/](docs/adr/).

Set up with `make install`, then check your change with `make check`.
Open a pull request against `main`.
