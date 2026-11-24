.PHONY: help install up up-prod down logs lint type test test-pg lite seed security check create-admin demo-attack openapi

help:
	@grep -E '^[a-z]+:' Makefile | cut -d: -f1

install:
	uv sync
	uv run pre-commit install

.env:
	cp .env.example .env
	printf '\n' >> .env
	perl -pi \
		-e 's|^IDP_MASTER_KEY=.*|IDP_MASTER_KEY=$(shell openssl rand -base64 32)|;' \
		-e 's|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(shell openssl rand -hex 24)|;' \
		-e 's|^REDIS_PASSWORD=.*|REDIS_PASSWORD=$(shell openssl rand -hex 24)|;' \
		-e 's|^ORDERS_CLIENT_SECRET=.*|ORDERS_CLIENT_SECRET=$(shell openssl rand -hex 24)|;' \
		-e 's|^DEMO_SESSION_SECRET=.*|DEMO_SESSION_SECRET=$(shell openssl rand -hex 32)|' .env

DEV = docker compose -f docker-compose.yml -f docker-compose.dev.yml

up: .env  ## development stack (published DB ports, reload)
	mkdir -p .dev
	printf "dev-metrics-token" > .dev/metrics-token
	$(DEV) up -d --build --wait

up-prod: .env  ## production-like stack (no overlay)
	docker compose up -d --build --wait

lite:  ## no Docker: SQLite, idp :8000 + orders-api :8001
	deploy/scripts/lite.sh

seed:  ## seed demo resources/clients into the dev stack
	set -a; . ./.env; set +a; \
	SEED_INTERNAL_URLS=docker IDP_DATABASE_URL=postgresql+asyncpg://$$POSTGRES_USER:$$POSTGRES_PASSWORD@127.0.0.1:$${POSTGRES_PORT:-5432}/$$POSTGRES_DB \
	uv run python deploy/scripts/seed.py

create-admin:  ## usage: make create-admin EMAIL=you@example.com
	uv run python -m idp.cli create-admin $(EMAIL)

demo-attack:  ## usage: make demo-attack N=1 (1 token theft, 2 replay, 5 refresh theft)
	@case "$(N)" in \
		5) uv run python deploy/scripts/demo_refresh_theft.py ;; \
		*) uv run python deploy/scripts/demo_attacks.py $(N) ;; \
	esac

openapi:  ## regenerate docs/api/openapi.json
	uv run python deploy/scripts/export_openapi.py

down:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml down

logs:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml logs -f idp

lint:
	uv run ruff check . && uv run ruff format --check .

type:
	uv run mypy services libs

test:
	uv run pytest

test-pg:
	uv run pytest -m integration --no-cov -o addopts=""

security:
	uv run bandit -q -r services/idp/src services/orders_api/src libs/resource_guard/src
	uv run pip-audit

check: lint type test security
