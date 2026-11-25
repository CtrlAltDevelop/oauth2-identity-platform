# Architecture Decision Records

Template: Context → Decision → Alternatives → Consequences → Status.

| # | Title | Status |
|---|---|---|
| [0001](0001-implement-flows-manually.md) | Implement flows manually instead of Authlib | Accepted |
| [0002](0002-es256-default-algorithm.md) | ES256 as the default algorithm | Accepted |
| [0003](0003-drop-implicit-and-ropc.md) | Dropping Implicit and ROPC | Accepted |
| [0004](0004-access-token-jwt-refresh-opaque.md) | Access token = short-lived JWT; refresh = opaque | Accepted |
| [0005](0005-dpop-over-mtls.md) | DPoP rather than mTLS for public clients | Accepted |
| [0006](0006-revocation-strategy.md) | Revocation: short lifetime plus optional denylist | Accepted |
| [0007](0007-three-level-session.md) | Three-level session model | Accepted |
| [0008](0008-redis-short-lived-state.md) | Redis for short-lived state | Accepted |
| [0009](0009-key-rotation-and-jwks.md) | Key rotation and the JWKS | Accepted |
| [0010](0010-token-exchange-for-delegation.md) | Token Exchange for delegation | Accepted |
| [0011](0011-audit-hash-chain.md) | Audit log with a hash chain | Accepted |
| [0012](0012-monorepo-layout-and-resource-guard.md) | Monorepo layout and the `resource_guard` library | Accepted |
| [0013](0013-lite-mode-sqlite.md) | Lite mode: SQLite and in-memory replay store | Accepted |
| [0014](0014-optional-platform-extensions.md) | Optional platform extensions and how far each is verified | Accepted |
| [0015](0015-license-agpl-3.0.md) | License: AGPL-3.0-only | Accepted |

All ADRs listed in `PROJECT_SPEC.md` §23.2 are written.
