FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
RUN pip install --no-cache-dir uv==0.5.*
COPY services/idp/pyproject.toml services/idp/pyproject.toml
COPY services/idp/src services/idp/src
RUN uv pip install --system ./services/idp
RUN useradd --system --uid 10001 idp
USER idp
EXPOSE 8000
CMD ["uvicorn", "idp.main:app", "--host", "0.0.0.0", "--port", "8000"]
