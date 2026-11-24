# 0010. Token Exchange for delegation, not token pass-through

Status: Accepted

## Decision
When `orders-api` must call `notify-api` for a user, it trades the user's token (RFC 8693) for
one aimed at `notify-api`. An `exchange_policies` row says which client may ask for which
audience and scopes; the result is short (120 s), narrower, carries `act` (nested for chains,
depth-limited) and keeps the user's `sid` so revoking the session kills it. Every exchange is
audited. `notify-api` accepts only tokens that carry `act`.

## Alternatives
Forwarding the user's token (breaks `aud`, over-broad), or calling as the service alone (loses
who the user is).

## Consequences
A compromised service can only reach what its policies allow. Policy changes need two admins.
