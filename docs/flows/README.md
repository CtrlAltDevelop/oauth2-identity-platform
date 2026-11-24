# Flows

```mermaid
sequenceDiagram
  participant App
  participant B as Browser
  participant IdP
  App->>IdP: POST /par (client auth, PKCE challenge, resource)  [optional]
  App->>B: redirect to /authorize (client_id + request_uri, or full query)
  B->>IdP: GET /authorize
  IdP-->>B: login (+MFA) + consent pages
  IdP-->>B: redirect to redirect_uri?code&state&iss
  B->>App: callback
  App->>IdP: POST /token (code, code_verifier) + DPoP proof [optional]
  IdP-->>App: access token (+ refresh, id_token)
```

```mermaid
sequenceDiagram
  participant O as orders-api
  participant IdP
  participant N as notify-api
  O->>IdP: POST /token grant=token-exchange, subject_token=user token, audience=notify-api
  IdP->>IdP: policy (orders-api-svc → notify-api, notify:send)
  IdP-->>O: token aud=notify-api, act.sub=orders-api, 120 s
  O->>N: POST /notify (Bearer)
  N->>N: requires act claim
```

```mermaid
sequenceDiagram
  participant CLI
  participant IdP
  participant U as User browser
  CLI->>IdP: POST /device_authorization
  IdP-->>CLI: device_code, user_code, interval
  U->>IdP: /device → sign in → enter code → Allow
  loop every interval
    CLI->>IdP: POST /token device_code
    IdP-->>CLI: authorization_pending | slow_down | tokens
  end
```

```mermaid
sequenceDiagram
  participant App
  participant B as Browser
  participant IdP
  participant API as orders-api
  App->>B: redirect to /authorize (scope orders:write is sensitive, or acr_values=mfa)
  B->>IdP: GET /authorize
  IdP-->>B: sign in again, password then second factor
  alt user has no second factor
    IdP-->>App: error=unmet_authentication_requirements
  else
    IdP-->>App: code, then a token with acr=urn:idp:acr:mfa
    App->>API: DELETE /orders/{id}
    API-->>App: 204 (a password-level token gets 401 insufficient_user_authentication)
  end
```

```mermaid
sequenceDiagram
  participant App
  participant IdP
  participant App2 as Other app
  App->>IdP: POST /token grant=refresh_token (spent token replayed)
  IdP->>IdP: revoke family + session, deny:sid
  IdP-->>App: invalid_grant
  IdP->>App2: POST logout_token (back-channel, vetted IP)
```
