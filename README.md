# oauth2-identity-platform

An OAuth2 / OpenID Connect Authorization Server built in Python to demonstrate modern token security (PKCE, DPoP, PAR, token exchange, passkeys). Educational project, not production-hardened; see `PROJECT_SPEC.md` §33 for limitations.

**Status:** Phase 0 (foundation). The full design is in [PROJECT_SPEC.md](PROJECT_SPEC.md).

## Quick start

```bash
make up                           # starts postgres, redis, idp
curl localhost:8000/healthz       # {"status":"ok"}
```

## Development

```bash
make install   # uv sync + pre-commit
make check     # lint, types, tests, security
```

License: Apache-2.0.
