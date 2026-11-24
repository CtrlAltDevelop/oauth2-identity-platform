"""Access-token verification per RFC 9068 + RFC 8725 (JWT BCP). Fails closed."""

from joserfc import jws, jwt
from joserfc.errors import JoseError

from resource_guard.jwks import JwksCache
from resource_guard.principal import Principal

ACCESS_TOKEN_TYP = "at+jwt"  # noqa: S105  # nosec B105 - JWT media type, not a secret
DEFAULT_ALGS = ("ES256", "RS256")
CLOCK_SKEW = 30  # seconds, spec §14.1
MAX_TOKEN_LIFETIME = 900  # spec §8.1 cap (15 min); a longer-lived token is not ours
FORBIDDEN_HEADERS = ("jku", "x5u", "jwk", "x5c")  # never trust key material named by the token


class InvalidTokenError(Exception):
    """The token is not acceptable. The reason is deliberately not exposed to callers."""


class TokenVerifier:
    def __init__(
        self,
        issuer: str,
        audience: str,
        jwks: JwksCache,
        algorithms: tuple[str, ...] = DEFAULT_ALGS,
    ) -> None:
        self._issuer = issuer
        self._audience = audience
        self._jwks = jwks
        self._algorithms = list(algorithms)

    async def verify(self, token: str) -> Principal:
        header = self._read_header(token)
        try:
            keyset = await self._jwks.key_set_for(header["kid"])
            decoded = jwt.decode(token, keyset, algorithms=self._algorithms)
            self._claims_registry().validate(decoded.claims)
        except (JoseError, LookupError, ValueError, KeyError) as exc:
            raise InvalidTokenError from exc
        _check_sanity(decoded.claims)
        return _to_principal(decoded.claims)

    def _read_header(self, token: str) -> dict[str, str]:
        try:
            header = jws.extract_compact(token.encode()).protected
        except (JoseError, ValueError, UnicodeError) as exc:
            raise InvalidTokenError from exc
        typ = header.get("typ")
        if not isinstance(typ, str) or typ.lower() != ACCESS_TOKEN_TYP:
            raise InvalidTokenError
        if header.get("alg") not in self._algorithms or not header.get("kid"):
            raise InvalidTokenError
        if any(name in header for name in FORBIDDEN_HEADERS):
            raise InvalidTokenError
        return {"kid": str(header["kid"])}

    def _claims_registry(self) -> jwt.JWTClaimsRegistry:
        required: jwt.ClaimsOption = {"essential": True}
        return jwt.JWTClaimsRegistry(
            leeway=CLOCK_SKEW,
            iss={"essential": True, "value": self._issuer},
            aud={"essential": True, "value": self._audience},
            sub=required,
            exp=required,
            iat=required,
            jti=required,
            client_id=required,
            nbf={"essential": False},
        )


def _check_sanity(claims: dict[str, object]) -> None:
    exp, iat = claims["exp"], claims["iat"]
    numeric = all(isinstance(v, int | float) and not isinstance(v, bool) for v in (exp, iat))
    if not numeric or exp - iat > MAX_TOKEN_LIFETIME + CLOCK_SKEW:  # type: ignore[operator]
        raise InvalidTokenError
    if not all(isinstance(claims[name], str) for name in ("sub", "client_id")):
        raise InvalidTokenError
    cnf = claims.get("cnf")
    if "cnf" in claims:
        bound = isinstance(cnf, dict) and any(
            isinstance(cnf.get(k), str) for k in ("jkt", "x5t#S256")
        )
        if not bound:
            raise InvalidTokenError  # a confirmation claim we cannot honour must not be ignored


def _to_principal(claims: dict[str, object]) -> Principal:
    raw = claims.get("authorization_details")
    raw_details: list[object] = raw if isinstance(raw, list) else []
    cnf = claims.get("cnf")
    jkt = cnf.get("jkt") if isinstance(cnf, dict) else None
    x5t = cnf.get("x5t#S256") if isinstance(cnf, dict) else None
    act = claims.get("act")
    actor = act.get("sub") if isinstance(act, dict) else None
    scope = claims.get("scope", "")
    roles = claims.get("roles", [])
    return Principal(
        sub=str(claims["sub"]),
        client_id=str(claims["client_id"]),
        scopes=frozenset(scope.split()) if isinstance(scope, str) else frozenset(),
        roles=frozenset(str(r) for r in roles) if isinstance(roles, list) else frozenset(),
        sid=str(claims["sid"]) if "sid" in claims else None,
        acr=str(claims["acr"]) if "acr" in claims else None,
        is_machine=claims.get("sub_type") == "client",
        jti=str(claims["jti"]) if "jti" in claims else None,
        actor=actor if isinstance(actor, str) else None,
        jkt=jkt if isinstance(jkt, str) else None,
        x5t=x5t if isinstance(x5t, str) else None,
        details=tuple(d for d in raw_details if isinstance(d, dict)),
    )
