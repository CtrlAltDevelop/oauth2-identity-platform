FROM python:3.15.3-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH="/app/.venv/bin:$PATH"
RUN pip install --no-cache-dir uv==0.13.15
WORKDIR /app
# Install exactly what uv.lock pins (workspace members only need their pyproject for resolution).
COPY pyproject.toml uv.lock ./
COPY services/idp/pyproject.toml services/idp/pyproject.toml
COPY services/orders_api/pyproject.toml services/orders_api/pyproject.toml
COPY services/notify_api/pyproject.toml services/notify_api/pyproject.toml
COPY clients/demo_cli/pyproject.toml clients/demo_cli/pyproject.toml
COPY libs/idp_client/pyproject.toml libs/idp_client/pyproject.toml
COPY libs/resource_guard/pyproject.toml libs/resource_guard/pyproject.toml
COPY clients/demo_web/pyproject.toml clients/demo_web/pyproject.toml
COPY libs/resource_guard/src libs/resource_guard/src
COPY services/idp/src services/idp/src
RUN uv sync --frozen --no-dev --no-editable --package idp
COPY services/idp/alembic.ini services/idp/alembic.ini
COPY services/idp/alembic services/idp/alembic
RUN useradd --system --uid 10001 idp
USER idp
WORKDIR /app/services/idp
EXPOSE 8000
# ponytail: migrations run on every start with the app's DB role; split into a migrator job
# with DDL-only credentials when scaling out (spec §29.5).
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn idp.main:create_app --factory --host 0.0.0.0 --port 8000 --limit-concurrency 100"]
