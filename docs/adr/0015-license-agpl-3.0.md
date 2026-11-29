# 0015. License: AGPL-3.0-only

Status: Accepted (supersedes the Apache-2.0 choice in `PROJECT_SPEC.md` §33.2)

## Context
The project began under Apache-2.0. An identity provider is normally run as a network service,
and a permissive license lets anyone host a modified copy without sharing the changes.

## Decision
License the project under **AGPL-3.0-only**. `LICENSE` holds the full text, every Python package
and the TypeScript SDK declare `AGPL-3.0-only` as their SPDX identifier, and the README and the
landing page say so. The vendored three.js in `landing/vendor/` stays MIT and keeps its own
`three.LICENSE`.

## Consequences
- Anyone who modifies this code and lets users interact with it over a network must offer those
  users the corresponding source of their version.
- Unchanged use, including running the IdP internally, carries no extra obligation.
- Dependencies under Apache-2.0, MIT and BSD licenses can be combined with AGPL-3.0 code.
  Dependencies under licenses that cannot be combined with it must not be added.
- The Python and TypeScript SDKs in this repository are AGPL-3.0-only like the rest. If they
  should be offered under other terms, that is a separate decision.
- Earlier commits were published under Apache-2.0 and remain available under those terms.
