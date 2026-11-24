"""Write docs/api/openapi.json from the running app definition (spec §23.1, §14.5).

Usage: uv run python deploy/scripts/export_openapi.py [output]
No server, database or secret is needed: the schema is read from the routes.
"""

import base64
import json
import os
import sys
from pathlib import Path

from idp.config import Settings
from idp.main import create_app
from pydantic import SecretStr

DESCRIPTION = (
    "OAuth 2.0 / OpenID Connect authorization server. Protocol endpoints take form bodies; HTML "
    "pages (login, consent, account, panel) are listed for completeness. The admin API needs a "
    "bearer token with `idp:admin:*` scopes. Educational project, see the repository README."
)


def build() -> dict[str, object]:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        issuer="https://idp.example.com",
        database_url="sqlite+aiosqlite://",
        master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()),
        redis_url="",
    )
    spec = create_app(settings).openapi()
    spec["info"] = {"title": "IdP", "version": "0.1.0", "description": DESCRIPTION}
    spec["servers"] = [{"url": "https://idp.example.com"}]
    spec.setdefault("components", {})["securitySchemes"] = {
        "bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
        "dpop": {
            "type": "apiKey",
            "in": "header",
            "name": "DPoP",
            "description": "RFC 9449 proof JWT, sent with `Authorization: DPoP <token>`.",
        },  # fmt: skip
        "clientBasic": {"type": "http", "scheme": "basic"},
    }
    return dict(spec)


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/api/openapi.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(build(), indent=2, sort_keys=True) + "\n")
    sys.stdout.write(f"wrote {target}\n")
