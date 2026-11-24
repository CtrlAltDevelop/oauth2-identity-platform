# Putting a demo online

**Status: not deployed.** Hosting needs an account, a domain and money that only you control, so
nothing here is live. This is the checklist for doing it, and what is already proven locally.

## What is proven without a cloud
- The images build and the whole stack comes up healthy from scratch (`make up`), seeds, and
  passes `make test-stack` (services, delegation, SMTP, metrics, traces, SSO and single logout).
- The Helm chart lints, renders valid Kubernetes objects and the Terraform module validates
  (`tests_stack/test_deploy_artifacts.py`).

## What a real deployment adds
1. **TLS and a real issuer.** `IDP_ISSUER` must be `https://…` (the setting refuses plain http
   off localhost). Terminate TLS at an ingress/CDN. Set `FORWARDED_ALLOW_IPS` to the proxy's address.
2. **Managed Postgres 16 and Redis 7**, passed as `IDP_DATABASE_URL` and `IDP_REDIS_URL` in a
   Kubernetes Secret (or your platform's secret store). Migrations run in the chart's init container.
3. **Secrets**: `IDP_MASTER_KEY` (`openssl rand -base64 32`, back it up: losing it invalidates
   signing keys and TOTP seeds), SMTP settings for real mail (Mailpit is dev only).
4. **Public URLs for the demo apps**: build the demo-web image with `DEMO_ISSUER`, `DEMO_REDIRECT_URI`,
   `DEMO_POST_LOGOUT_REDIRECT_URI` set to your hostnames and register matching clients (`make seed`
   is dev-only: it prints secrets and uses localhost URLs; use the Admin API in production).
5. **Admin plane**: set `IDP_ADMIN_HOST` and `IDP_ADMIN_ALLOWED_IPS`; create the first admin with
   `make create-admin` against the production database.
6. **Observability**: scrape `/metrics` with `IDP_METRICS_TOKEN`, point `IDP_OTEL_ENDPOINT` at a collector.
7. **Egress**: leave `IDP_EGRESS_ALLOWED_NETWORKS` empty unless your apps are on private addresses.

## Cheapest path
A single small VM with the production compose file (`make up-prod`) behind Caddy or Traefik for
automatic TLS. Expect to need about 1 GB of RAM (Argon2 uses 64 MiB per concurrent hash, four at a time).

## Before sharing the link
Run `make test-all`, rotate every seeded secret, and remember the README's limitations: this is an
educational project, not a hardened product.
