# 0005. DPoP rather than mTLS for public clients

Status: Accepted

## Context
Bearer access and refresh tokens are usable by anyone who steals them. Browser, mobile and CLI
clients cannot hold a client certificate the way a server can.

## Decision
Support DPoP (RFC 9449): the token is bound to a key the client holds (`cnf.jkt`), every call
carries a proof (`htm`, `htu`, `iat`, `jti`, `ath`), the token endpoint demands a server nonce,
and refresh tokens are bound to the same key. `resource_guard` refuses a bound token used as a
Bearer and verifies the proof on every request. Verification lives once, in `resource_guard.dpop`.

## Alternatives
- mTLS (RFC 8705): strong, but needs certificate handling that public clients do not have, and
  terminating proxies complicate it. Left as a possible extension for confidential clients.
- Short lifetimes only: limits the window, does not stop use inside it.

## Consequences
Clients need a signing key and a nonce retry. Resource servers need a proof replay store
(in memory per process; Redis for several replicas). A proof's `htu` depends on the public URL,
hence the `public_url` setting behind a proxy.
