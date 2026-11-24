from fastapi import FastAPI

from idp.api import health
from idp.config import get_settings
from idp.logging import configure_logging


def create_app() -> FastAPI:
    configure_logging(get_settings().log_level)
    app = FastAPI(title="IdP", docs_url=None, redoc_url=None)  # docs exposed later, admin-only
    app.include_router(health.router)
    return app


app = create_app()
