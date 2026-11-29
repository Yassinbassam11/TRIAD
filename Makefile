# TRIAD common commands. Run from the repository root.
.PHONY: help check lint contracts pm test up down reset preflight e2e eval

help:            ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-12s %s\n",$$1,$$2}'

check: lint contracts pm test  ## Run all CI checks locally

lint:            ## Ruff lint
	ruff check .

contracts:       ## Validate contract schemas and examples
	python scripts/validate_contracts.py

pm:              ## Regenerate TASKS/PROGRESS/member files/requirements matrix
	python scripts/pm/generate.py

test:            ## Unit + contract tests
	pytest -m "unit or contract" -q || [ $$? -eq 5 ]

up:              ## Start everything (integrated). Use PROFILE=grc|red|blue|targets|mocks for one part
	docker compose --profile $${PROFILE:-all} up -d

down:            ## Stop containers
	docker compose --profile all down

reset:           ## Stop and delete volumes (DANGER: wipes lab DB)
	docker compose --profile all down -v

preflight:       ## Lab isolation checks (INF-08) - run before every session
	python scripts/preflight.py

e2e:             ## Purple scenario (INT-08)
	python scripts/purple_run.py

eval:            ## Re-run evaluation scripts (QA-02..QA-06)
	pytest -m eval -q
