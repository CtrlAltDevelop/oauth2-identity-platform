from dataclasses import dataclass


@dataclass(frozen=True)
class Principal:
    sub: str
    client_id: str
    scopes: frozenset[str]
    roles: frozenset[str]
    sid: str | None
    acr: str | None
    is_machine: bool
    jti: str | None = None
    actor: str | None = None  # RFC 8693 `act.sub`: who is acting on behalf of `sub`
    x5t: str | None = None  # RFC 8705: certificate thumbprint the token is bound to
    jkt: str | None = None  # RFC 9449: the key the token is bound to, if any
