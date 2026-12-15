FROM python:3.15.3-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH="/app/.venv/bin:$PATH"
RUN pip install --no-cache-dir uv==0.13.15
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY services/idp/pyproject.toml services/idp/pyproject.toml
COPY services/orders_api/pyproject.toml services/orders_api/pyproject.toml
COPY services/notify_api/pyproject.toml services/notify_api/pyproject.toml
COPY clients/demo_cli/pyproject.toml clients/demo_cli/pyproject.toml
COPY libs/idp_client/pyproject.toml libs/idp_client/pyproject.toml
COPY libs/resource_guard/pyproject.toml libs/resource_guard/pyproject.toml
COPY clients/demo_web/pyproject.toml clients/demo_web/pyproject.toml
COPY libs/resource_guard/src libs/resource_guard/src
COPY services/orders_api/src services/orders_api/src
RUN uv sync --frozen --no-dev --no-editable --package orders-api
RUN useradd --system --uid 10002 orders
USER orders
EXPOSE 8001
CMD ["uvicorn", "orders_api.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8001", "--limit-concurrency", "100"]
