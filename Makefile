.PHONY: help install up up-prod down logs lint type test test-pg test-pg-all test-browser test-stack test-all lite landing admin-code seed security check create-admin demo-attack openapi

help:
	@grep -E '^[a-z]+:' Makefile | cut -d: -f1

install:
	uv sync
	uv run pre-commit install

ENV_FILE ?= .env  # `make up ENV_FILE=.dev/stack.env` keeps a throwaway stack apart from your .env

$(ENV_FILE):
	mkdir -p $(dir $@)
	cp .env.example $@
	printf '\n' >> $@
	perl -pi \
		-e 's|^IDP_MASTER_KEY=.*|IDP_MASTER_KEY=$(shell openssl rand -base64 32)|;' \
		-e 's|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(shell openssl rand -hex 24)|;' \
		-e 's|^REDIS_PASSWORD=.*|REDIS_PASSWORD=$(shell openssl rand -hex 24)|;' \
		-e 's|^ORDERS_CLIENT_SECRET=.*|ORDERS_CLIENT_SECRET=$(shell openssl rand -hex 24)|;' \
		-e 's|^DEMO_SERVICE_SECRET=.*|DEMO_SERVICE_SECRET=$(shell openssl rand -hex 24)|;' \
		-e 's|^ADMIN_BOOTSTRAP_SECRET=.*|ADMIN_BOOTSTRAP_SECRET=$(shell openssl rand -hex 24)|;' \
		-e 's|^SEED_USER_PASSWORD=.*|SEED_USER_PASSWORD=$(shell openssl rand -hex 12)|;' \
		-e 's|^DEMO_SESSION_SECRET=.*|DEMO_SESSION_SECRET=$(shell openssl rand -hex 32)|' $@

PROJECT ?= oauth2-identity-platform  # a different PROJECT gets its own volumes and containers
DEV = docker compose -p $(PROJECT) --env-file $(ENV_FILE) -f docker-compose.yml -f docker-compose.dev.yml

up: $(ENV_FILE)  ## development stack (published DB ports, reload)
	mkdir -p .dev
	printf "dev-metrics-token" > .dev/metrics-token
	$(DEV) up -d --build --wait

up-prod: $(ENV_FILE)  ## production-like stack (no overlay)
	docker compose -p $(PROJECT) --env-file $(ENV_FILE) up -d --build --wait

landing:  ## serve the landing page (landing/) on :8090
	python3 -m http.server 8090 -d landing

lite:  ## no Docker: SQLite, idp :8000 + orders-api :8001
	deploy/scripts/lite.sh

seed:  ## seed demo resources/clients into the dev stack
	set -a; . ./$(ENV_FILE); set +a; \
	SEED_INTERNAL_URLS=docker IDP_DATABASE_URL=postgresql+asyncpg://$$POSTGRES_USER:$$POSTGRES_PASSWORD@127.0.0.1:$${POSTGRES_PORT:-5432}/$$POSTGRES_DB \
	uv run python deploy/scripts/seed.py

admin-code:  ## current 6-digit code for the lite demo admin (.dev/admin-login.txt)
	@uv run python -c "import pyotp, pathlib; v = dict(l.split('=', 1) for l in pathlib.Path('.dev/admin-login.txt').read_text().split()); print(v['email'], v['password']); print(pyotp.TOTP(v['totp_secret']).now())"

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
	$(DEV) down -v

logs:
	$(DEV) logs -f idp

lint:
	uv run ruff check . && uv run ruff format --check .

type:
	uv run mypy services libs

test:
	uv run pytest

test-browser:  ## real browsers (Chrome, WebKit, Firefox if it can launch), axe, passkeys, TS SDK, independent RP, fuzz, load
	uv run pytest -m browser --no-cov -o addopts="" services/idp/tests/browser

test-stack:  ## the real compose stack (make up, make seed first) + deployment-file checks + gitleaks
	uv run pytest -m stack --no-cov -o addopts="" tests_stack

test-all:  ## everything: default suite, browser, and the whole suite on Postgres
	$(MAKE) test test-browser test-pg-all

test-pg:  ## the Postgres-specific tests (constraints, migrations) on real Postgres + Redis
	uv run pytest -m integration --no-cov -o addopts=""

test-pg-all:  ## the WHOLE suite on real Postgres + Redis (needs Docker)
	IDP_TEST_BACKEND=postgres uv run pytest --no-cov -o addopts="" -m "not browser"

security:
	uv run bandit -q -r services/idp/src services/orders_api/src services/notify_api/src libs/resource_guard/src libs/idp_client/src clients/demo_web/src clients/demo_cli/src
	uv run pip-audit

check: lint type test security
