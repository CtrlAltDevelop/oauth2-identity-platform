# OpenID conformance

**Status: the official OpenID Foundation conformance suite has NOT been run.** No certification
exists or is claimed. What exists instead is independent evidence.

## Independent evidence (automated, in CI)
`services/idp/tests/browser/test_independent_rp.py` drives the IdP with **panva/openid-client v6**,
a strict relying-party library that shares none of our code or assumptions. It checks, with its own
implementation of the specs:

| Check | What the library validates |
|---|---|
| discovery | the document and issuer match exactly; required endpoints present |
| code flow + PKCE S256 + nonce | the ID token (signature via JWKS, `iss`, `aud`, `exp`, `nonce`) |
| state | a wrong `state` is refused client-side |
| UserInfo | `sub` equals the ID token's `sub` |
| refresh rotation and revocation | a new refresh token each time; a revoked one is refused |
| PAR (RFC 9126) | the request is pushed and only `request_uri` is sent to `/authorize` |
| DPoP (RFC 9449) | the library's own proof and nonce handling yield a `cnf.jkt`-bound token |

It found nothing wrong with the server; it did make two of *our* test assumptions explicit
(the server advertises `client_secret_basic` only, and `token_type` is case-insensitive).

## Running the official suite (what is missing)
The suite (https://gitlab.com/openid/conformance-suite) is a Java application built with Maven and
run with MongoDB and nginx; it needs your issuer reachable over **publicly trusted https**
(or its local `localhost.emobix.co.uk` setup with a certificate it accepts). To do it:
1. Put the IdP behind TLS (`docs/deploy-online.md`), set `IDP_ISSUER` to that URL.
2. Run the suite locally (its `docker compose -f builder-compose.yml run builder` then
   `docker compose up`) or use https://www.certification.openid.net.
3. Create the plan "OpenID Connect Core: Basic Certification Profile Authorization server test".
4. Register the two clients it asks for (Admin API or `/oidc/register`), `authorization_code`,
   scopes `openid profile email`.
5. Run the modules and save the exported results in this directory with each failure explained.

Known gaps likely to show up: only `response_mode=query`, no `claims` parameter, no
`id_token_hint` handling at `/authorize`, `login_hint` ignored, and request objects are accepted
only for clients with registered keys.
