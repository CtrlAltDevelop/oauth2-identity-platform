.PHONY: help install up down logs lint type test security check

help:
	@grep -E '^[a-z]+:' Makefile | cut -d: -f1

install:
	uv sync
	uv run pre-commit install

.env:
	cp .env.example .env

up: .env
	docker compose up -d --build --wait

down:
	docker compose down

logs:
	docker compose logs -f idp

lint:
	uv run ruff check . && uv run ruff format --check .

type:
	uv run mypy services

test:
	uv run pytest

security:
	uv run bandit -q -r services/idp/src
	uv run pip-audit

check: lint type test security
