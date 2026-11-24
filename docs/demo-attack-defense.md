# Attack and defense demos

Scripts: `make demo-attack N=<n>`. They need a running, seeded stack (`make up && make seed`, or
`make lite`).

| # | Attack | Without defense | With defense | Script | Automated test |
|---|---|---|---|---|---|
| D1 | Stolen access token used from another device | plain Bearer: **200** | DPoP-bound: **401** | `make demo-attack N=1` | `test_dpop_and_par` |
| D2 | Replay of a captured proof | n/a | second use **401** (`jti`) | `make demo-attack N=2` | `test_a_proof_works_once` |
| D3 | Authorization code intercepted and exchanged | succeeds without PKCE | rejected (`code_verifier`) | | `test_wrong_code_verifier_is_rejected` |
| D4 | Authorization code reused | n/a | rejected, derived tokens revoked | | `test_authorization_code_reuse_revokes_tokens_minted_from_it` |
| D5 | Refresh-token theft | n/a | reuse ⇒ family and session revoked | `make demo-attack N=5` | `test_reusing_a_spent_refresh_token_revokes_the_family_and_session` |
| D6 | Token for one API sent to another | n/a | rejected (`aud`) | | `test_token_for_another_service_is_unauthorized` |
| D7 | Algorithm confusion (`none`, HS256) | n/a | rejected | | `test_alg_none_is_rejected`, `test_hs256_signed_with_the_public_key_is_rejected` |
| D8 | Open redirect via `redirect_uri` | n/a | error page, never a redirect | | `test_unregistered_redirect_uri_never_redirects` |
| D9 | Mix-up | n/a | `iss` on every response | | `test_bad_authorize_requests_return_an_error_to_the_client_with_iss` |
| D10 | Password brute force | n/a | lockout + rate limit | | `test_five_wrong_passwords_lock_the_account_even_for_the_right_one` |
| D11 | Session hijack, then global revoke | n/a | `deny:sid` ⇒ immediate effect | | `test_logout_ends_session_refresh_and_access_tokens` |
| D12 | Step-up bypass for a sensitive scope | n/a | refused / `insufficient_user_authentication` | | `test_step_up` (all) |
| D13 | Removed app keeps using tokens | works until expiry | rejected at once (`deny:client`) | | `test_deleting_an_app_stops_its_tokens_and_can_be_undone` |
| D14 | Leaked client secret | attacker mints tokens | rotation, old secret dies after 24 h | | `test_secret_rotation_keeps_the_old_secret_for_a_grace_period` |
| D15 | Rogue app registration | accepted silently | held `pending` until approved | | `test_dynamic_registration_holds_clients_pending_and_guards_management` |

All fifteen are covered by automated tests; three are also scripted (`make demo-attack`) for a
live stack. There is no `DEMO_INSECURE_MODE` flag: "without defense" is shown by using an unbound
token, which needs none. Recorded GIF/video of the scripted demos has not been made.
