# odin monorepo task runner. Run `make help` for targets.
SHELL := /bin/bash
FORGE_DIR := apps/forge
UI_DIR := $(FORGE_DIR)/static/main-custom-ui
FORGE_ENV ?= development

.PHONY: help up down test lint audit migrate openapi demo-collision demo-reset demo-drift demo-drift-reset demo-graph demo-graph-reset smoke-prod prod-check build-prod-multiarch forge-build forge-deploy tunnel-url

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

audit:         ## Dependency & secret audit (pip-audit, npm audit, git/repo secret scan)
	uv export --frozen --no-hashes --no-emit-workspace --no-dev | uvx pip-audit -r /dev/stdin
	cd $(FORGE_DIR) && npm audit --omit=dev
	cd $(UI_DIR) && npm audit --omit=dev
	uv run python scripts/secret_scan.py

smoke-prod:    ## Smoke-test deployed endpoint: make smoke-prod PUBLIC_URL=https://...
	PYTHONPATH=. uv run python scripts/smoke_prod.py "$(PUBLIC_URL)"

prod-check:    ## Run automated production readiness checks
	uv run python scripts/check_manifest.py
	PYTHONPATH=. uv run python scripts/prod_check.py $(PROD_CHECK_ARGS)

check-inventory: ## Verify capability-inventory.json against real tests, docs, and targets
	uv run python scripts/check_inventory.py

check-manifest: ## Verify apps/forge/manifest.yml scopes and remotes
	uv run python scripts/check_manifest.py

build-prod-multiarch: ## Build multi-arch (amd64+arm64) production images via docker buildx
	docker buildx build --platform linux/amd64,linux/arm64 -f infra/docker/api.Dockerfile -t odin-api:prod .
	docker buildx build --platform linux/amd64,linux/arm64 -f infra/docker/worker.Dockerfile -t odin-worker:prod .
	docker buildx build --platform linux/amd64,linux/arm64 -f infra/docker/mcp.Dockerfile -t odin-mcp:prod .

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

demo-graph:    ## Run the KAN-1 dependency graph, hidden dep & violation demo
	PYTHONPATH=. uv run python scripts/demo_graph.py

demo-graph-reset: ## Remove only the seeded graph demo data
	PYTHONPATH=. uv run python scripts/demo_graph.py --reset

demo-trace:    ## Run the KAN-1 requirements, ambiguity & traceability demo
	PYTHONPATH=. uv run python scripts/demo_trace.py

demo-trace-reset: ## Remove only the seeded requirements/traceability demo data
	PYTHONPATH=. uv run python scripts/demo_trace.py --reset

demo-outcome:  ## Run the KAN-1 outcomes, calibration & risk radar demo
	PYTHONPATH=. uv run python scripts/demo_outcome.py

demo-outcome-reset: ## Remove only the seeded outcome/calibration demo data
	PYTHONPATH=. uv run python scripts/demo_outcome.py --reset

demo-all:      ## Run collision, drift, graph, and trace demos in sequence
	PYTHONPATH=. uv run python scripts/demo_all.py

demo-all-reset: ## Reset all seeded demo records
	PYTHONPATH=. uv run python scripts/demo_all.py --reset

tunnel-url:    ## Print the current Cloudflare quick-tunnel URL (profile dev)
	@docker compose logs tunnel 2>&1 | grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' | tail -1

forge-deploy:  ## Deploy apps/forge (needs REMOTE_BASE_URL in the environment)
	@test -n "$$REMOTE_BASE_URL" || (echo "REMOTE_BASE_URL is not set (see docs/architecture/environments.md)"; exit 1)
	cd $(FORGE_DIR) && forge deploy --non-interactive -e $(FORGE_ENV)

forge-build:   ## Build the Custom UI, then deploy to development
	cd $(UI_DIR) && npm run build
	$(MAKE) forge-deploy FORGE_ENV=development
