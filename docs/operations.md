# Operations runbook

## Signing keys
- **Rotate** (planned): panel → Keys → Rotate, or `POST /admin/keys/rotate`. Needs a second admin
  to approve. The old key stays in the JWKS as `retired`; resource servers pick up the new one on
  their next JWKS refresh (≤ 10 min, or at once on an unknown `kid`).
- **Emergency revoke** (key suspected leaked): panel → Keys → Emergency revoke on that `kid`,
  second admin approves. The key leaves the JWKS immediately and a new active key is created
  first if it was the active one. Tokens signed by it fail verification as soon as a resource
  server refreshes its JWKS (at most 10 min; restart a service to force it). Then: find the
  cause, check `/admin/audit` for the window, and revoke affected sessions.
- Drill it: do a rotate and a revoke on a staging stack every quarter.

## Master key (`IDP_MASTER_KEY`)
Encrypts signing keys and TOTP seeds (AES-256-GCM). Keep it in a secret manager, never in the repo.
**Rotation is not automated.** Procedure: read each `signing_keys.private_key_enc` and
`totp_credentials.secret_enc` with the old key (`idp.infra.crypto.keystore.unseal` /
`load_private_key`), re-encrypt with the new key in one transaction, restart with the new key.
Losing the master key means generating new signing keys (every token becomes invalid) and every
user re-enrolling TOTP. Passkeys and passwords are unaffected.

## Backup and restore
Back up Postgres (`pg_dump`, or WAL archiving). Redis needs no backup: losing it loses only
rate-limit counters, the denylist (minutes of relevance) and in-flight challenges. Restore drill:
restore the dump to a scratch database, start the app against it with the production master
key, run `GET /admin/audit/verify`, sign in.

## Audit chain
`GET /admin/audit/verify` (scope `idp:admin:read`) or the panel's "Verify chain". Run it nightly
from cron and alert on `ok: false`; a broken chain means a row was changed, deleted or inserted.

## Incident quick reference
| Signal | Meaning | Do |
|---|---|---|
| `idp_security_events_total{event="refresh_reuse"}` rises | a spent refresh token was replayed | the family and session are already revoked; contact the user, check the client |
| Login failure spike alert | credential stuffing | lockout and rate limits are on; consider blocking at the edge |
| `Chain BROKEN` | audit tampering or a restore mix-up | stop, preserve the database, investigate before anything else |
| An app leaks its client secret | attacker can mint tokens as the app | Rotate secret (old one dies in 24 h), or suspend/delete the app (its tokens die at once) |

## Admin plane
Set `IDP_ADMIN_HOST` and `IDP_ADMIN_ALLOWED_IPS` to make `/panel` and `/admin` answer only on a
separate host and from your network; the public listener then returns a plain 404 for them.
Destructive panel actions need a sign-in from the last 5 minutes.

## Create the first admin
`make create-admin EMAIL=you@example.com` prints a one-time link to set a password. Sign in at
`/account/login`, set up an authenticator (the panel requires `acr=mfa`), then use `/panel`.
Another admin needs `--force` and a typed confirmation. Both are audited.

## Metrics and traces
`IDP_METRICS_TOKEN` enables `/metrics` (bearer). `IDP_OTEL_ENDPOINT` enables OTLP/HTTP tracing.
The dev stack runs Prometheus (9090), Grafana (3300, dashboard "IdP overview"), Jaeger (16686)
and Mailpit (8025). Alert rule examples: `deploy/observability/alerts.yml`.

## Behind a proxy
uvicorn honours `X-Forwarded-For` only from addresses in `FORWARDED_ALLOW_IPS` (default
`127.0.0.1`). Set it to your proxy's address, never `*` on a listener that is also reachable
directly: rate limits, audit IPs and the admin allowlist all trust that header. Setting
`IDP_ADMIN_HOST` now requires `IDP_ADMIN_ALLOWED_IPS` (the Host header alone is not access control).

## Dynamic registration
`POST /oidc/register` with an admin bearer token (scope `idp:admin:clients`) creates a client in
status `pending`; approve it in the panel before it works. The response carries a
`registration_access_token` (shown once) for `GET/PUT/DELETE /oidc/register/{client_id}`.

## Optional features and their settings
| Feature | Settings | Notes |
|---|---|---|
| Vault keystore | `IDP_KEYSTORE=vault`, `IDP_VAULT_ADDR`, `IDP_VAULT_TOKEN`, `IDP_VAULT_KEY` | an `ecdsa-p256` transit key; rotate/revoke in the panel map to Vault key versions; give the token only `read` on `transit/keys/<key>`, `update` on `sign` and `rotate` |
| mTLS | `IDP_MTLS_CERT_HEADER`, `IDP_MTLS_PROXY_IPS` | the proxy must strip any client-sent copy of the header; register the client with `token_endpoint_auth_method=tls_client_auth` and `mtls_thumbprints`; resource servers need `*_MTLS_CERT_HEADER` too |
| RAR | `IDP_RAR_TYPES=payment_initiation,...` | empty turns it off |
| Webhooks | `POST /admin/webhooks` | events `user.created`, `user.deleted`, `session.revoked`, `client.deleted`, `key.rotated`; verify `X-IdP-Signature` (HMAC-SHA256 of `t.body`, reject old `t`) |
| Social login | `IDP_UPSTREAM_ISSUER`, `IDP_UPSTREAM_CLIENT_ID`, `IDP_UPSTREAM_CLIENT_SECRET`, `IDP_UPSTREAM_NAME` | redirect URI to register upstream: `<issuer>/login/upstream/callback` |
| Risk blocking | `IDP_RISK_BLOCK_SCORE` (default 60, 0 off) | new device = 35, each recent miss = 10 (max 4) |
| Tenants | `tenant_id` on client create | users get a tenant from `add_user`/federation; self-registration is `default` |
| Privacy | `/account/privacy` | erasure keeps an inert row and hashed identifiers in audit |

## Egress allowlist
Back-channel logout and webhooks go only to public addresses (SSRF protection). If your apps are
on private addresses (a cluster or compose network), list those networks in
`IDP_EGRESS_ALLOWED_NETWORKS` (comma separated CIDRs). Empty means public only. The dev overlay
sets the private ranges; do not copy that into production unchanged.

## Running a second stack
`make up ENV_FILE=.dev/stack.env PROJECT=idp-e2e` starts a stack with its own env file, containers
and volumes, so it never touches another stack's data. `make down` removes that project's volumes.
