# Threat model

Method: STRIDE over the trust boundaries below. "Built" means the control exists in this repo
and was exercised by a manual smoke run; the automated security test suite is still to be
written (see the README).

## Assets
User credentials and second factors · refresh tokens · signing keys and the master key ·
client secrets · the audit trail · the admin plane.

## Trust boundaries
Browser ↔ IdP · client app ↔ IdP (`/token`, `/par`) · resource server ↔ IdP (JWKS,
introspection) · IdP ↔ Postgres/Redis · IdP ↔ client (back-channel logout) · operator ↔ admin plane.

## Threats and controls
| # | Threat | Control (where) | Status |
|---|---|---|---|
| T1 | Authorization-code interception | PKCE S256 mandatory, single-use codes ≤ 60 s, `redirect_uri` exact match, reuse revokes derived tokens (`authorize.py`, `token.py`) | Built |
| T2 | Open redirect / mix-up | Unknown client or `redirect_uri` ⇒ error page, never a redirect; `iss` in every response (RFC 9207) | Built |
| T3 | Access-token theft | 5 min lifetime; DPoP binding with proof, `ath`, replay store, server nonce (`resource_guard.dpop`) | Built (opt-in per client) |
| T4 | Refresh-token theft | Opaque, hashed at rest, rotated every use; reuse ⇒ family and session revoked; DPoP binding | Built |
| T5 | Token for API A replayed at API B | `aud` check in `resource_guard`; RFC 8707 `resource` ⇒ `aud` | Built |
| T6 | JWT attacks (`alg=none`, HS256 confusion, `jku`/`jwk` injection, wrong `typ`) | `alg` allowlist, `typ=at+jwt`, forbidden headers, `kid` required (`verifier.py`) | Built |
| T7 | Credential stuffing / brute force | Argon2id, equalised timing, per-IP/email rate limits, progressive lockout | Built |
| T8 | User enumeration | Identifier-first flow always continues; same message and timing for unknown/wrong/locked; `/forgot` always the same answer | Built |
| T9 | Phishing of the second factor | Passkeys (origin-bound) available; TOTP step used once; recovery codes hashed | Built |
| T10 | Session fixation / hijack | New `sid` per login; cookie `HttpOnly`, `SameSite=Lax`, `__Host-` over https; revoke ⇒ `deny:sid` | Built |
| T11 | CSRF on HTML forms | Double-submit token on every form, `Origin`/`Referer` check, `frame-ancestors 'none'` | Built |
| T12 | XSS via client-supplied names | Jinja2 autoescape; no client HTML/CSS/JS; CSP `default-src 'self'` | Built |
| T13 | SSRF via back-channel logout URI | URIs validated at registration (https or loopback http); 3 s timeout, no redirects | Partly: no private-IP block at send time |
| T14 | Signing-key compromise | Keys encrypted at rest (AES-GCM); rotate and emergency revoke, two-person | Built; no KMS/HSM backend |
| T15 | Rogue or compromised admin | Admin needs MFA; destructive actions need a fresh sign-in; key/policy/MFA-reset need a second admin; every action audited | Built |
| T16 | Audit tampering | Hash chain, verify endpoint | Built; tail rewrite by a DB-write attacker not covered (ADR 0011) |
| T17 | Leaked client secret | Prefix `idp_cs_` for scanners; rotation with 24 h grace; old-secret use logged | Built |
| T18 | Zombie app keeps tokens | Delete ⇒ refresh revoked, client sessions ended, `deny:client`, introspection inactive | Built |
| T22 | Sensitive action with a password-only token | `acr_values` / sensitive scopes force MFA; APIs demand `acr` and answer `insufficient_user_authentication` | Built |
| T19 | Over-broad service delegation | Token exchange policies, scope intersection, short TTL, `act` chain depth limit | Built |
| T20 | Device-code phishing/brute force | Unambiguous code alphabet, 8 chars, per-user rate limit, confirmation page with client card | Built |
| T21 | Denial of service | Body size caps, per-IP and per-client rate limits, bounded Argon2 pool | Partly: single-node limiter, no gateway |

## Known residual risks
- Resource servers in `none` revocation mode accept a revoked access token until it expires.
- Rate limiting and replay stores are per-process in lite mode.
- The master key is a single point of compromise (no envelope encryption per row).
- Email is the recovery channel; a compromised mailbox defeats password reset for accounts
  without a second factor.
- No external pen test, no formal verification, OpenID conformance not run.

## Final review (static, by a separate reviewer agent) and what was done
Fixed: admin scopes can no longer be assigned through the Admin API (one admin could create a
second "person" and defeat the two-person rule); `create-admin` on an existing account wipes
its factors and sessions; adding or swapping TOTP/passkeys needs a sign-in from the last 5
minutes and TOTP cannot be replaced while active; the lockout counter is no longer cleared by a
correct password before MFA finishes; token exchange keeps a subject token's DPoP binding;
resetting an unverified account wipes its second factors, and a weak new password no longer burns
the reset token; `initiate_login_uri` is parsed properly and literal private addresses are refused
for the back-channel logout URI.

Second round, fixed: introspection and exchange subject tokens now require an explicit
resource-server binding (`clients.audiences_served`) instead of "holds a scope on the API";
back-channel logout resolves the host at send time and refuses private/link-local addresses;
primary passkey sign-in no longer reveals which emails have passkeys (discoverable credentials,
empty allow list); `/device/decision` is rate limited; `IDP_ADMIN_HOST` requires an IP allowlist;
orders-api can use a shared (Redis) DPoP replay store; the reset audit row names the user.

Open (not fixed):
- Resource servers other than orders-api use per-process DPoP replay stores unless wired to Redis.

Third round, fixed: exchange policies can require scopes on the subject token
(`requires_subject_scopes`); back-channel logout and webhooks connect to the vetted IP (no DNS
rebinding window); sign-up and reset answer the same for known and unknown addresses and send
mail in the background; wrong device codes count toward a lockout; password reset ends sessions
through the session service (apps get back-channel logout); failed-login audit rows carry a hashed
identifier instead of the address.

New surface and its limits: mTLS trusts a header from configured proxy addresses only (a
mis-set proxy list is a bypass; the proxy must overwrite the header, which nginx does and a test
proves); federation never links by e-mail and requires the upstream to vouch for it (exercised
against Dex); risk blocking can lock out a real user on a
new device after wrong passwords (they get an e-mail and can reset); webhooks send to a vetted
IP and sign every body but the receiver must verify the signature and timestamp; the Vault
backend trusts Vault for the public key and the signature, and checks the signature length.

Still open after this round: resource servers other than orders-api use per-process DPoP
replay stores unless wired to Redis; the audit chain has no external anchor (ADR 0011).

Fourth round (found by running real systems and fuzzing, all fixed): the SSRF guard blocked
legitimate in-cluster logout targets, so it now has an explicit operator allowlist
(`IDP_EGRESS_ALLOWED_NETWORKS`, empty by default); two admin endpoints returned 500 on huge paging
values (bounded); the Origin check mis-handled real browsers (Fetch Metadata first); the demo apps
shared a cookie across ports (per-app names).
