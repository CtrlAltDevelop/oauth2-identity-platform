# Security policy

This is an educational identity platform and has not been audited. Do not use it to protect real users or data.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private
reporting: **Security → Report a vulnerability** on this repository.

Include what you found, how to reproduce it, and the commit you tested.
Expect an acknowledgement within a few days.

## Scope

In scope: token forgery or acceptance of invalid tokens, authorization-code or
refresh-token replay, PKCE or `redirect_uri` bypass, DPoP bypass, session or
consent handling, admin plane access control, account takeover, secret leakage in
responses or logs.

Out of scope: the development-only insecure demo mode (`DEMO_INSECURE_MODE`), the
placeholder values in `.env.example`, and denial of service by volume against a local compose stack.

## Deploying safely

Set your own secrets (database, Redis, master key) from `.env.example`; the placeholder values are
not safe. Never expose the admin listener publicly.
