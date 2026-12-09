# odin monorepo task runner. Run `make help` for targets.
SHELL := /bin/bash
FORGE_DIR := apps/forge
UI_DIR := $(FORGE_DIR)/static/main-custom-ui
FORGE_ENV ?= development

.PHONY: help up down test lint migrate openapi demo-collision demo-reset demo-drift demo-drift-reset forge-build forge-deploy tunnel-url

help:
	@grep -E '^[a-z-]+:' Makefile | cut -d: -f1

up:            ## Start db + api (add the dev tunnel with: make up PROFILE=dev)
	docker compose $(if $(PROFILE),--profile $(PROFILE)) up -d --build

down:
	docker compose --profile dev down

test:
	uv run pytest

lint:
	uv run ruff check .
	uv run ruff format --check .

migrate:       ## Apply Alembic migrations using the owner role
	docker compose --profile tools run --rm migrate

openapi:       ## Export OpenAPI schema to docs/api/openapi.json
	uv run python -m services.api.export_openapi docs/api/openapi.json

demo-collision: ## Run the KAN-1 agent collision demo and verify audit chain
	PYTHONPATH=. uv run python scripts/demo_collision.py

demo-reset:    ## Remove only the demo agents, executions, and leases
	PYTHONPATH=. uv run python scripts/demo_collision.py --reset

demo-drift:    ## Run the KAN-1 decision drift & release readiness demo
	PYTHONPATH=. uv run python scripts/demo_drift.py

demo-drift-reset: ## Remove only the seeded drift decisions, releases, and observations
	PYTHONPATH=. uv run python scripts/demo_drift.py --reset

tunnel-url:    ## Print the current Cloudflare quick-tunnel URL (profile dev)
	@docker compose logs tunnel 2>&1 | grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' | tail -1

forge-deploy:  ## Deploy apps/forge (needs REMOTE_BASE_URL in the environment)
	@test -n "$$REMOTE_BASE_URL" || (echo "REMOTE_BASE_URL is not set (see docs/architecture/environments.md)"; exit 1)
	cd $(FORGE_DIR) && forge deploy --non-interactive -e $(FORGE_ENV)

forge-build:   ## Build the Custom UI, then deploy to development
	cd $(UI_DIR) && npm run build
	$(MAKE) forge-deploy FORGE_ENV=development
