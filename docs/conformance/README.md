# OpenID conformance

**Status: prepared, not run.** No conformance result exists for this project.

The IdP publishes `/.well-known/openid-configuration`, issues ES256 id_tokens with `nonce`,
`at_hash`, `auth_time`, `acr`, `amr`, serves `/userinfo`, supports `prompt`, `max_age`,
PKCE S256 (mandatory), and response type `code` only (Basic OP profile surface).

To run the OpenID Foundation suite (https://www.certification.openid.net) against a local stack:
1. `make lite`, and expose `:8000` through a tunnel with a public `https` URL; set `IDP_ISSUER`
   to it (the suite needs https and a reachable issuer).
2. Create the plan "OpenID Connect Core: Basic Certification Profile Authorization server test".
3. Register two clients for the suite with its redirect URIs (Admin API), grant `authorization_code`,
   scopes `openid profile email`.
4. Run the modules, save the exported results here, and list failures with the reasons.

Known gaps likely to show up: only `response_mode=query`, no `request` objects (JAR), no
`claims` parameter, no `id_token_hint` handling at `/authorize`, and `login_hint` is ignored.
