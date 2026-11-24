# 0014. Optional platform extensions and how far each is verified

Status: Accepted

## Context
PROJECT_SPEC §30 lists optional extensions. Building them without pretending they are more than
they are matters more than the count.

## Decision
Built, with the limits stated:

| Extension | Built as | Verified by |
|---|---|---|
| mTLS client auth (RFC 8705) | `tls_client_auth` with pinned certificate thumbprints from a header a trusted proxy sets; certificate-bound tokens for client_credentials and exchange; enforced in `resource_guard` | real handshakes through **nginx** verifying client certificates, forged-header defence, resource-server binding |
| `tenant_id` | users and clients carry a tenant; sign-in, code, refresh and device grants refuse a cross-tenant user; tokens carry `tenant` | a two-tenant smoke run |
| RAR (RFC 9396) | configured types only, confirmed on every consent, carried to access token and refresh chain | smoke run |
| JAR (RFC 9101) and a `fapi2` profile | signed request objects (also via PAR); the profile rejects weak client configs. A subset, not a FAPI certification | smoke run |
| Webhooks | signed (HMAC), queued transactionally, retried with backoff, delivered to a vetted IP | local receiver |
| Social login | one upstream OIDC provider; never links by e-mail alone | a mock provider, and a real **Dex** in a browser (new user, returning user, refused takeover) |
| Risk-based sign-in | two signals (new device, recent misses) | smoke run |
| Privacy tooling | export and erasure; audit keeps hashed identifiers | smoke run |
| Vault Transit keystore | signing inside Vault, rotation as key versions | a real **Vault** dev server (sign, verify, rotate, no local private key) |
| SDKs | Python and TypeScript clients | the TypeScript SDK on Node's runner and against a live IdP in CI; the Python SDK in unit tests and e2e |
| Helm / Terraform | example chart and module | `helm lint`, render + kubeconform, `terraform validate` and `fmt`, in containers; never applied to a cluster |

Not built: multi-tenancy beyond scoping (per-tenant keys, branding, row-level security, a
tenant-aware admin plane); e-mail uniqueness stays global.

## Consequences
Each extension is off or inert unless configured. Social login is verified against one provider
(Dex); the chart and module are validated but have not been applied to a cluster.
