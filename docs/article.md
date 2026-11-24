# Building an identity provider to learn what the standards are for

*Draft for a blog post.*

I built an OAuth 2.0 / OIDC server from scratch, not because the world needs another one, but
because reading RFC 9700 is different from watching a stolen refresh token get caught. Five
decisions shaped it.

**1. Short JWT access tokens, opaque refresh tokens.** Resource servers verify a JWT locally
with no call to the IdP. The cost is that revocation is not instant, so refresh tokens are
opaque, stored hashed, and rotated on every use. Replaying a spent one is the theft signal:
the whole family and the session die. (ADR 0004, 0006)

**2. Bind tokens to keys.** A bearer token is a password with a timer. With DPoP the token is
bound to a key the client holds and every request carries a one-time proof. The demo is eight
lines of output: the same stolen token returns 200 as a Bearer and 401 as a DPoP token.
Verification lives in one library used by the IdP and every API. (ADR 0005)

**3. Park the authorization request on the server.** The login pages never see `client_id` or
`redirect_uri` from a form. A cookie holds a handle to the request `/authorize` already
validated, so nothing can be tampered with after validation.

**4. Make dangerous admin actions need two people.** Rotating a signing key, changing an exchange
policy or resetting someone's MFA creates an approval; the requester cannot approve it. Every
admin action lands in a hash-chained audit log you can verify with one request. (ADR 0011)

**5. Be honest about what was verified.** Phases 2 to 8 were checked by smoke runs, not a
test suite, by choice of order. The README says so, and the threat model marks what is built,
what is partial and what is missing. That list is more useful than a clean-looking claim.

What surprised me: the unglamorous parts took the longest: lockout that does not leak whether
an account exists, an atomic "mark used" so two refreshes cannot both win, and a SQLite quirk
where naive and aware datetimes disagree inside a bulk update.
