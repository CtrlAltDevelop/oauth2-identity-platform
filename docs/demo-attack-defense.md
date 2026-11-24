# Attack and defense demos

Scripts: `make demo-attack N=<n>`. They need a running, seeded stack (`make up && make seed`, or
`make lite`).

| # | Attack | Without defense | With defense | How to run |
|---|---|---|---|---|
| D1 | Stolen access token used from another device | Plain Bearer token: **200** | DPoP-bound token: **401** (as Bearer, or with a proof from another key) | `make demo-attack N=1` |
| D2 | Replay of a captured proof | n/a | Second use: **401** (`jti` remembered) | `make demo-attack N=2` |
| D4 | Reuse of an authorization code | n/a | Rejected, tokens minted from it revoked | automated by the flow (see the code-reuse path in `TokenService`) |
| D5 | Refresh-token theft | n/a | Spent token replayed ⇒ family and session revoked | `make demo-attack N=5` |
| D6 | Token for one API sent to another | n/a | Rejected (`aud`) | any call of an `orders-api` token to `notify-api` |
| D10 | Password brute force | n/a | Progressive lockout + rate limit | repeat wrong passwords at `/login` |
| D11 | Session hijack, then global revoke | n/a | `deny:sid` makes the access token fail at once (with `denylist`/`introspect`) | sign out at `/account/sessions` |
| D13 | Removed app keeps using its tokens | works until expiry | Rejected at once (`deny:client`, refresh revoked) | panel → Apps → Delete |
| D14 | Leaked client secret | attacker mints tokens | Rotate: old secret dies after 24 h; use of the old secret is logged | panel → Apps → Rotate secret |

Not implemented as scripted demos: D3 (PKCE interception), D7, D8, D9, D12, D15. The controls
exist (PKCE S256 only, `alg` allowlist, exact `redirect_uri`, RFC 9207 `iss`, held-`pending` apps),
the scripts do not. There is no `DEMO_INSECURE_MODE` flag: "without defense" is shown by using an
unbound token, which needs no flag.
